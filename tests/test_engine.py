"""
test_engine.py

Automated test suite for the Threat Intelligence Correlation Engine.

Covers the five required edge cases:
    1. Duplicate events (content-hash idempotency)
    2. Late / out-of-order events (temporal reconciliation)
    3. Conflicting risk scores (same vendor+timestamp, same type)
    4. Conflicting event types (same vendor+timestamp, same score)
    5. Repeated processing (running the full pipeline twice is idempotent)

Plus additional coverage for: ambiguous conflicts, malformed-row handling,
and risk-drift alerting.

Author: Jaivin Vachhani <jaivinvachhani@gmail.com>

Run with:
    pytest tests/ -v
or:
    python -m unittest discover tests
"""

import csv
import json
import logging
import os
import shutil
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from engine import (  # noqa: E402
    CorrelationEngine,
    Ingestor,
    ThreatEvent,
    parse_timestamp,
    score_to_level,
    write_outputs,
)


def make_event(vendor_id, timestamp, event_type, event_data, risk_score,
                source_file="test.csv", source_line=1) -> ThreatEvent:
    return ThreatEvent(
        vendor_id=vendor_id,
        timestamp=parse_timestamp(timestamp),
        event_type=event_type,
        event_data=event_data,
        risk_score=risk_score,
        source_file=source_file,
        source_line=source_line,
    )


def silent_logger() -> logging.Logger:
    logger = logging.getLogger("test_threat_intel_engine")
    logger.handlers.clear()
    logger.addHandler(logging.NullHandler())
    logger.setLevel(logging.CRITICAL)
    logger.propagate = False
    return logger


class TestScoreToLevel(unittest.TestCase):
    def test_boundaries(self):
        self.assertEqual(score_to_level(0), "Low")
        self.assertEqual(score_to_level(33), "Low")
        self.assertEqual(score_to_level(34), "Medium")
        self.assertEqual(score_to_level(66), "Medium")
        self.assertEqual(score_to_level(67), "High")
        self.assertEqual(score_to_level(100), "High")


class TestDuplicateEvents(unittest.TestCase):
    """Edge case 1: duplicate events must not double-apply or double-log."""

    def test_exact_duplicate_ignored(self):
        engine = CorrelationEngine(silent_logger())
        e1 = make_event("VEND-A", "2026-01-01T10:00:00Z", "EDR", "proc_exec", 40, source_line=1)
        e2 = make_event("VEND-A", "2026-01-01T10:00:00Z", "EDR", "proc_exec", 40, source_line=2)  # exact dup
        results = engine.run([e1, e2])

        vendor = results["VEND-A"]
        self.assertEqual(vendor["final_risk_score"], 40)
        self.assertEqual(vendor["final_risk_level"], "Medium")
        self.assertEqual(vendor["duplicates_ignored"], 1)
        # Only one timeline entry should exist - the duplicate never entered processing.
        self.assertEqual(len(vendor["timeline"]), 1)
        # One "updated" audit entry (+ a drift_alert entry since 0->40 crosses
        # the default threshold) - the duplicate contributes no extra entries.
        update_entries = [a for a in vendor["audit_trail"] if a["action"] == "updated"]
        self.assertEqual(len(update_entries), 1)

    def test_duplicate_across_many_copies(self):
        engine = CorrelationEngine(silent_logger())
        events = [
            make_event("VEND-A", "2026-01-01T10:00:00Z", "EDR", "proc_exec", 40, source_line=i)
            for i in range(5)
        ]
        results = engine.run(events)
        vendor = results["VEND-A"]
        self.assertEqual(vendor["duplicates_ignored"], 4)
        self.assertEqual(len(vendor["timeline"]), 1)


class TestLateOutOfOrderEvents(unittest.TestCase):
    """Edge case 2: events must be reconstructed in correct temporal order
    regardless of the order they were supplied in."""

    def test_out_of_order_input_reconstructs_timeline(self):
        engine = CorrelationEngine(silent_logger())
        early = make_event("VEND-B", "2026-01-01T08:00:00Z", "DNS", "recon", 10)
        late = make_event("VEND-B", "2026-01-01T09:00:00Z", "EDR", "alert", 60)
        latest = make_event("VEND-B", "2026-01-01T10:00:00Z", "EDR", "alert2", 90)

        # Deliberately supplied out of chronological order.
        results = engine.run([latest, early, late])
        vendor = results["VEND-B"]

        timestamps = [entry["timestamp"] for entry in vendor["timeline"]]
        self.assertEqual(timestamps, sorted(timestamps))
        self.assertEqual(vendor["final_risk_score"], 90)
        self.assertEqual(vendor["final_risk_level"], "High")

    def test_late_arriving_event_updates_state_after_ingestion(self):
        """A 'late-arriving' event (older timestamp, arrives last in the
        event stream) must still be placed correctly in the timeline and
        not corrupt the already-processed later state incorrectly."""
        engine = CorrelationEngine(silent_logger())
        first_seen = make_event("VEND-C", "2026-01-02T12:00:00Z", "EDR", "alert", 80)
        # This event has an earlier timestamp but is appended to the list last,
        # simulating network delay / late arrival.
        late_arrival = make_event("VEND-C", "2026-01-02T11:00:00Z", "DNS", "recon", 20)

        results = engine.run([first_seen, late_arrival])
        vendor = results["VEND-C"]

        self.assertEqual(vendor["timeline"][0]["event_type"], "DNS")
        self.assertEqual(vendor["timeline"][1]["event_type"], "EDR")
        # Final state reflects the chronologically-latest event.
        self.assertEqual(vendor["final_risk_score"], 80)


class TestConflictingRiskScores(unittest.TestCase):
    """Edge case 3: same vendor+timestamp, same event_type, differing score
    -> the higher score wins."""

    def test_higher_score_wins(self):
        engine = CorrelationEngine(silent_logger())
        e1 = make_event("VEND-D", "2026-01-03T10:00:00Z", "EDR", "alert_a", 35)
        e2 = make_event("VEND-D", "2026-01-03T10:00:00Z", "EDR", "alert_b", 72)
        results = engine.run([e1, e2])
        vendor = results["VEND-D"]

        self.assertEqual(vendor["final_risk_score"], 72)
        self.assertEqual(vendor["final_risk_level"], "High")
        applied = [t for t in vendor["timeline"] if t["applied"]]
        self.assertEqual(len(applied), 1)
        self.assertEqual(applied[0]["risk_score"], 72)
        self.assertEqual(vendor["audit_trail"][0]["action"], "reconciled")

    def test_score_conflict_is_deterministic_regardless_of_order(self):
        engine = CorrelationEngine(silent_logger())
        e1 = make_event("VEND-D", "2026-01-03T10:00:00Z", "EDR", "alert_a", 35)
        e2 = make_event("VEND-D", "2026-01-03T10:00:00Z", "EDR", "alert_b", 72)

        result_ab = CorrelationEngine(silent_logger()).run([e1, e2])["VEND-D"]
        result_ba = CorrelationEngine(silent_logger()).run([e2, e1])["VEND-D"]
        self.assertEqual(result_ab["final_risk_score"], result_ba["final_risk_score"])
        self.assertEqual(result_ab["final_risk_level"], result_ba["final_risk_level"])


class TestConflictingEventTypes(unittest.TestCase):
    """Edge case 4: same vendor+timestamp, same score, differing event_type
    -> EDR is prioritized."""

    def test_edr_prioritized_over_dns(self):
        engine = CorrelationEngine(silent_logger())
        dns_event = make_event("VEND-E", "2026-01-04T10:00:00Z", "DNS", "recon", 50)
        edr_event = make_event("VEND-E", "2026-01-04T10:00:00Z", "EDR", "alert", 50)
        results = engine.run([dns_event, edr_event])
        vendor = results["VEND-E"]

        applied = [t for t in vendor["timeline"] if t["applied"]][0]
        self.assertEqual(applied["event_type"], "EDR")
        self.assertEqual(vendor["final_risk_score"], 50)

    def test_both_score_and_type_conflict_is_ambiguous(self):
        """When both score AND type differ at the same timestamp, the
        engine must retain the previous state and log 'Ambiguous'."""
        engine = CorrelationEngine(silent_logger())
        baseline = make_event("VEND-F", "2026-01-05T09:00:00Z", "EDR", "baseline", 45)
        conflict_a = make_event("VEND-F", "2026-01-05T10:00:00Z", "DNS", "recon", 30)
        conflict_b = make_event("VEND-F", "2026-01-05T10:00:00Z", "TTP", "feed", 85)

        results = engine.run([baseline, conflict_a, conflict_b])
        vendor = results["VEND-F"]

        # Previous state (45 / Medium) must be retained.
        self.assertEqual(vendor["final_risk_score"], 45)
        self.assertEqual(vendor["final_risk_level"], "Medium")
        ambiguous_entries = [t for t in vendor["timeline"] if t["decision"] == "ambiguous"]
        self.assertEqual(len(ambiguous_entries), 2)


class TestRepeatedProcessingIdempotency(unittest.TestCase):
    """Edge case 5: running the full CLI pipeline twice on identical input
    must produce byte-identical JSON output and audit trail."""

    def setUp(self):
        self.tmp_dir = tempfile.mkdtemp()
        self.csv_path = os.path.join(self.tmp_dir, "events.csv")
        with open(self.csv_path, "w", newline="") as fh:
            writer = csv.writer(fh)
            writer.writerow(["vendor_id", "timestamp", "event_type", "event_data", "risk_score"])
            writer.writerow(["VEND-G", "2026-01-06T09:00:00Z", "DNS", "recon", 20])
            writer.writerow(["VEND-G", "2026-01-06T10:00:00Z", "EDR", "alert", 60])
            writer.writerow(["VEND-G", "2026-01-06T10:00:00Z", "EDR", "alert", 60])  # duplicate

    def tearDown(self):
        shutil.rmtree(self.tmp_dir, ignore_errors=True)

    def _run_pipeline(self, out_subdir):
        logger = silent_logger()
        ingestor = Ingestor(logger)
        events = ingestor.load([self.csv_path])
        engine = CorrelationEngine(logger)
        results = engine.run(events)
        out_dir = os.path.join(self.tmp_dir, out_subdir)
        write_outputs(results, out_dir, logger)
        return out_dir

    def test_two_runs_produce_identical_output(self):
        out1 = self._run_pipeline("run1")
        out2 = self._run_pipeline("run2")

        with open(os.path.join(out1, "VEND-G.json")) as f:
            data1 = json.load(f)
        with open(os.path.join(out2, "VEND-G.json")) as f:
            data2 = json.load(f)

        self.assertEqual(data1, data2)
        self.assertEqual(data1["final_risk_score"], 60)
        self.assertEqual(data1["duplicates_ignored"], 1)

    def test_replaying_same_events_third_time_still_idempotent(self):
        results_snapshots = []
        for i in range(3):
            out_dir = self._run_pipeline(f"run_{i}")
            with open(os.path.join(out_dir, "VEND-G.json")) as f:
                results_snapshots.append(json.load(f))
        self.assertTrue(all(r == results_snapshots[0] for r in results_snapshots))


class TestMalformedRowHandling(unittest.TestCase):
    """Malformed CSV rows must be logged and skipped, not crash the engine."""

    def setUp(self):
        self.tmp_dir = tempfile.mkdtemp()
        self.csv_path = os.path.join(self.tmp_dir, "malformed.csv")
        rows = [
            ["vendor_id", "timestamp", "event_type", "event_data", "risk_score"],
            ["", "2026-01-01T10:00:00Z", "EDR", "no_vendor", "50"],
            ["VEND-H", "not-a-date", "EDR", "bad_ts", "50"],
            ["VEND-H", "2026-01-01T11:00:00Z", "", "no_type", "50"],
            ["VEND-H", "2026-01-01T12:00:00Z", "EDR", "no_score", ""],
            ["VEND-H", "2026-01-01T13:00:00Z", "EDR", "score_too_high", "999"],
            ["VEND-H", "2026-01-01T14:00:00Z", "EDR", "valid_row", "40"],
        ]
        with open(self.csv_path, "w", newline="") as fh:
            writer = csv.writer(fh)
            writer.writerows(rows)

    def tearDown(self):
        shutil.rmtree(self.tmp_dir, ignore_errors=True)

    def test_only_valid_row_survives(self):
        ingestor = Ingestor(silent_logger())
        events = ingestor.load([self.csv_path])
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0].vendor_id, "VEND-H")
        self.assertEqual(events[0].risk_score, 40)


class TestRiskDriftDetection(unittest.TestCase):
    def test_large_jump_triggers_alert(self):
        engine = CorrelationEngine(silent_logger(), drift_threshold=25)
        e1 = make_event("VEND-I", "2026-01-07T09:00:00Z", "OSINT", "baseline", 5)
        e2 = make_event("VEND-I", "2026-01-07T10:00:00Z", "EDR", "spike", 95)
        results = engine.run([e1, e2])
        vendor = results["VEND-I"]
        # baseline (0 -> 5) delta=5 is below threshold; spike (5 -> 95) delta=90 fires.
        self.assertEqual(len(vendor["alerts"]), 1)
        spike_alert = vendor["alerts"][0]
        self.assertEqual(spike_alert["new_score"], 95)
        self.assertEqual(spike_alert["delta"], 90)

    def test_small_change_does_not_trigger_alert(self):
        engine = CorrelationEngine(silent_logger(), drift_threshold=25)
        e1 = make_event("VEND-J", "2026-01-08T09:00:00Z", "EDR", "baseline", 40)
        e2 = make_event("VEND-J", "2026-01-08T10:00:00Z", "EDR", "small_change", 45)
        results = engine.run([e1, e2])
        vendor = results["VEND-J"]
        drift_alerts = [a for a in vendor["alerts"] if a["new_score"] == 45]
        self.assertEqual(len(drift_alerts), 0)


if __name__ == "__main__":
    unittest.main()
