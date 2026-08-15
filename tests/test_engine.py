"""
test_engine.py

Automated test suite for the Threat Intelligence Correlation Engine.
"""

import csv
import json
import logging
import os
import shutil
import sys
import tempfile
import unittest
from datetime import datetime, timezone

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from engine import (  # noqa: E402
    CorrelationEngine,
    Ingestor,
    ThreatEvent,
    parse_timestamp,
    score_to_level,
    write_outputs,
    main,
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
    def test_exact_duplicate_ignored(self):
        engine = CorrelationEngine(silent_logger())
        e1 = make_event("VEND-A", "2026-01-01T10:00:00Z", "EDR", "proc_exec", 40, source_line=1)
        e2 = make_event("VEND-A", "2026-01-01T10:00:00Z", "EDR", "proc_exec", 40, source_line=2)
        results = engine.run([e1, e2])

        vendor = results["VEND-A"]
        self.assertEqual(vendor["final_risk_score"], 40)
        self.assertEqual(vendor["final_risk_level"], "Medium")
        self.assertEqual(vendor["duplicates_ignored"], 1)
        self.assertEqual(len(vendor["timeline"]), 1)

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

    def test_duplicates_ignored_per_vendor(self):
        engine = CorrelationEngine(silent_logger())
        e1 = make_event("VEND-A", "2026-01-01T10:00:00Z", "EDR", "proc_exec", 40)
        e2 = make_event("VEND-A", "2026-01-01T10:00:00Z", "EDR", "proc_exec", 40)
        e3 = make_event("VEND-A", "2026-01-01T10:00:00Z", "EDR", "proc_exec", 40)
        e4 = make_event("VEND-B", "2026-01-01T10:00:00Z", "EDR", "proc_exec", 50)
        e5 = make_event("VEND-B", "2026-01-01T10:00:00Z", "EDR", "proc_exec", 50)
        
        results = engine.run([e1, e2, e3, e4, e5])
        self.assertEqual(results["VEND-A"]["duplicates_ignored"], 2)
        self.assertEqual(results["VEND-B"]["duplicates_ignored"], 1)


class TestLateOutOfOrderEvents(unittest.TestCase):
    def test_out_of_order_input_reconstructs_timeline(self):
        engine = CorrelationEngine(silent_logger())
        early = make_event("VEND-B", "2026-01-01T08:00:00Z", "DNS", "recon", 10)
        late = make_event("VEND-B", "2026-01-01T09:00:00Z", "EDR", "alert", 60)
        latest = make_event("VEND-B", "2026-01-01T10:00:00Z", "EDR", "alert2", 90)

        results = engine.run([latest, early, late])
        vendor = results["VEND-B"]
        timestamps = [entry["timestamp"] for entry in vendor["timeline"]]
        self.assertEqual(timestamps, sorted(timestamps))
        self.assertEqual(vendor["final_risk_score"], 90)

    def test_late_arriving_event_updates_state_after_ingestion(self):
        engine = CorrelationEngine(silent_logger())
        first_seen = make_event("VEND-C", "2026-01-02T12:00:00Z", "EDR", "alert", 80)
        late_arrival = make_event("VEND-C", "2026-01-02T11:00:00Z", "DNS", "recon", 20)

        results = engine.run([first_seen, late_arrival])
        vendor = results["VEND-C"]
        self.assertEqual(vendor["timeline"][0]["event_type"], "DNS")
        self.assertEqual(vendor["timeline"][1]["event_type"], "EDR")
        self.assertEqual(vendor["final_risk_score"], 80)


class TestConflictingRiskScores(unittest.TestCase):
    def test_higher_score_wins(self):
        engine = CorrelationEngine(silent_logger())
        e1 = make_event("VEND-D", "2026-01-03T10:00:00Z", "EDR", "alert_a", 35)
        e2 = make_event("VEND-D", "2026-01-03T10:00:00Z", "EDR", "alert_b", 72)
        results = engine.run([e1, e2])
        self.assertEqual(results["VEND-D"]["final_risk_score"], 72)

    def test_score_conflict_is_deterministic_regardless_of_order(self):
        e1 = make_event("VEND-D", "2026-01-03T10:00:00Z", "EDR", "alert_a", 35)
        e2 = make_event("VEND-D", "2026-01-03T10:00:00Z", "EDR", "alert_b", 72)
        result_ab = CorrelationEngine(silent_logger()).run([e1, e2])["VEND-D"]
        result_ba = CorrelationEngine(silent_logger()).run([e2, e1])["VEND-D"]
        self.assertEqual(result_ab["final_risk_score"], result_ba["final_risk_score"])


class TestConflictingEventTypes(unittest.TestCase):
    def test_edr_prioritized_over_dns(self):
        engine = CorrelationEngine(silent_logger())
        dns_event = make_event("VEND-E", "2026-01-04T10:00:00Z", "DNS", "recon", 50)
        edr_event = make_event("VEND-E", "2026-01-04T10:00:00Z", "EDR", "alert", 50)
        results = engine.run([dns_event, edr_event])
        applied = [t for t in results["VEND-E"]["timeline"] if t["applied"]][0]
        self.assertEqual(applied["event_type"], "EDR")

    def test_both_score_and_type_conflict_is_ambiguous(self):
        engine = CorrelationEngine(silent_logger())
        baseline = make_event("VEND-F", "2026-01-05T09:00:00Z", "EDR", "baseline", 45)
        conflict_a = make_event("VEND-F", "2026-01-05T10:00:00Z", "DNS", "recon", 30)
        conflict_b = make_event("VEND-F", "2026-01-05T10:00:00Z", "TTP", "feed", 85)

        results = engine.run([baseline, conflict_a, conflict_b])
        vendor = results["VEND-F"]
        self.assertEqual(vendor["final_risk_score"], 45)
        ambiguous_entries = [t for t in vendor["timeline"] if t["decision"] == "ambiguous"]
        self.assertEqual(len(ambiguous_entries), 2)

    def test_ambiguous_retains_previous_state(self):
        engine = CorrelationEngine(silent_logger())
        e1 = make_event("VEND-X", "2026-01-01T10:00:00Z", "EDR", "baseline", 40)
        e2_a = make_event("VEND-X", "2026-01-01T11:00:00Z", "DNS", "ambig_1", 20)
        e2_b = make_event("VEND-X", "2026-01-01T11:00:00Z", "OSINT", "ambig_2", 80)
        e3 = make_event("VEND-X", "2026-01-01T12:00:00Z", "EDR", "clean", 60)
        
        results = engine.run([e1, e2_a, e2_b, e3])
        vendor = results["VEND-X"]
        self.assertEqual(vendor["final_risk_score"], 60)
        self.assertEqual(len(vendor["timeline"]), 4)


class TestRepeatedProcessingIdempotency(unittest.TestCase):
    def setUp(self):
        self.tmp_dir = tempfile.mkdtemp()
        self.csv_path = os.path.join(self.tmp_dir, "events.csv")
        with open(self.csv_path, "w", newline="") as fh:
            writer = csv.writer(fh)
            writer.writerow(["vendor_id", "timestamp", "event_type", "event_data", "risk_score"])
            writer.writerow(["VEND-G", "2026-01-06T09:00:00Z", "DNS", "recon", 20])
            writer.writerow(["VEND-G", "2026-01-06T10:00:00Z", "EDR", "alert", 60])
            writer.writerow(["VEND-G", "2026-01-06T10:00:00Z", "EDR", "alert", 60])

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

    def test_replaying_same_events_third_time_still_idempotent(self):
        results_snapshots = []
        for i in range(3):
            out_dir = self._run_pipeline(f"run_{i}")
            with open(os.path.join(out_dir, "VEND-G.json")) as f:
                results_snapshots.append(json.load(f))
        self.assertTrue(all(r == results_snapshots[0] for r in results_snapshots))


class TestMalformedRowHandling(unittest.TestCase):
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
            ["VEND-H", "2026-01-01T13:00:00Z", "EDR", "score_too_low", "-1"],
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
        self.assertEqual(events[0].risk_score, 40)


class TestRiskDriftDetection(unittest.TestCase):
    def test_large_jump_triggers_alert(self):
        engine = CorrelationEngine(silent_logger(), drift_threshold=25)
        e1 = make_event("VEND-I", "2026-01-07T09:00:00Z", "OSINT", "baseline", 5)
        e2 = make_event("VEND-I", "2026-01-07T10:00:00Z", "EDR", "spike", 95)
        results = engine.run([e1, e2])
        self.assertEqual(len(results["VEND-I"]["alerts"]), 1)
        self.assertEqual(results["VEND-I"]["alerts"][0]["delta"], 90)

    def test_small_change_does_not_trigger_alert(self):
        engine = CorrelationEngine(silent_logger(), drift_threshold=25)
        e1 = make_event("VEND-J", "2026-01-08T09:00:00Z", "EDR", "baseline", 40)
        e2 = make_event("VEND-J", "2026-01-08T10:00:00Z", "EDR", "small_change", 45)
        results = engine.run([e1, e2])
        vendor = results["VEND-J"]
        # The first event (0 -> 40) triggers a drift alert (delta=40 >= 25).
        # The second event (40 -> 45) does NOT trigger one (delta=5 < 25).
        # So we expect exactly 1 alert, and it must be the initial jump.
        drift_alerts_for_small_change = [a for a in vendor["alerts"] if a["new_score"] == 45]
        self.assertEqual(len(drift_alerts_for_small_change), 0)

    def test_drift_alert_threshold_exact(self):
        engine = CorrelationEngine(silent_logger(), drift_threshold=20)
        e1 = make_event("VEND-Z", "2026-01-01T10:00:00Z", "EDR", "b", 20)
        e2 = make_event("VEND-Z", "2026-01-01T11:00:00Z", "EDR", "b", 39)
        e3 = make_event("VEND-Z", "2026-01-01T12:00:00Z", "EDR", "b", 59)
        results = engine.run([e1, e2, e3])
        # 20 to 39 -> delta 19 < 20 (no alert)
        # 39 to 59 -> delta 20 == 20 (alert)
        vendor = results["VEND-Z"]
        # one alert for the initial 0 to 20 jump
        # one alert for 39 to 59
        self.assertEqual(len(vendor["alerts"]), 2)
        self.assertEqual(vendor["alerts"][1]["delta"], 20)


class TestMiscellaneous(unittest.TestCase):
    def test_empty_input(self):
        engine = CorrelationEngine(silent_logger())
        results = engine.run([])
        self.assertEqual(results, {})

    def test_single_event(self):
        engine = CorrelationEngine(silent_logger())
        e = make_event("VEND-1", "2026-01-01T10:00:00Z", "EDR", "x", 10)
        results = engine.run([e])
        self.assertIn("VEND-1", results)
        self.assertEqual(results["VEND-1"]["final_risk_score"], 10)
        self.assertEqual(len(results["VEND-1"]["timeline"]), 1)

    def test_multiple_vendors_cross_file_isolation(self):
        engine = CorrelationEngine(silent_logger())
        e1 = make_event("V-1", "2026-01-01T10:00:00Z", "EDR", "a", 10)
        e2 = make_event("V-2", "2026-01-01T10:00:00Z", "EDR", "b", 20)
        e3 = make_event("V-3", "2026-01-01T10:00:00Z", "EDR", "c", 30)
        results = engine.run([e1, e2, e3])
        self.assertEqual(results["V-1"]["final_risk_score"], 10)
        self.assertEqual(results["V-2"]["final_risk_score"], 20)
        self.assertEqual(results["V-3"]["final_risk_score"], 30)

    def test_score_exactly_at_boundary(self):
        engine = CorrelationEngine(silent_logger())
        e0 = make_event("V-0", "2026-01-01T10:00:00Z", "EDR", "a", 0)
        e33 = make_event("V-33", "2026-01-01T10:00:00Z", "EDR", "a", 33)
        e34 = make_event("V-34", "2026-01-01T10:00:00Z", "EDR", "a", 34)
        e66 = make_event("V-66", "2026-01-01T10:00:00Z", "EDR", "a", 66)
        e67 = make_event("V-67", "2026-01-01T10:00:00Z", "EDR", "a", 67)
        e100 = make_event("V-100", "2026-01-01T10:00:00Z", "EDR", "a", 100)
        results = engine.run([e0, e33, e34, e66, e67, e100])
        self.assertEqual(results["V-0"]["final_risk_level"], "Low")
        self.assertEqual(results["V-33"]["final_risk_level"], "Low")
        self.assertEqual(results["V-34"]["final_risk_level"], "Medium")
        self.assertEqual(results["V-66"]["final_risk_level"], "Medium")
        self.assertEqual(results["V-67"]["final_risk_level"], "High")
        self.assertEqual(results["V-100"]["final_risk_level"], "High")

    def test_content_hash_determinism(self):
        e1 = make_event("V", "2026-01-01T10:00:00Z", "EDR", "x", 10)
        e2 = make_event("V", "2026-01-01T10:00:00Z", "EDR", "x", 10)
        self.assertEqual(e1.content_hash, e2.content_hash)

    def test_timestamp_parsing_variants(self):
        dt1 = parse_timestamp("2026-01-01T10:00:00Z")
        dt2 = parse_timestamp("2026-01-01T10:00:00+00:00")
        dt3 = parse_timestamp("2026-01-01T10:00:00-00:00")
        self.assertEqual(dt1, dt2)
        self.assertEqual(dt1, dt3)

    def test_replay_with_superset(self):
        engine = CorrelationEngine(silent_logger())
        e1 = make_event("VEND-SS", "2026-01-01T10:00:00Z", "EDR", "a", 10)
        e2 = make_event("VEND-SS", "2026-01-01T11:00:00Z", "EDR", "b", 20)
        e3 = make_event("VEND-SS", "2026-01-01T12:00:00Z", "EDR", "c", 30)
        
        res1 = engine.run([e1, e2])
        res2 = engine.run([e1, e2, e3])
        
        t1 = res1["VEND-SS"]["timeline"]
        t2 = res2["VEND-SS"]["timeline"]
        self.assertEqual(t1[0]["content_hash"], t2[0]["content_hash"])
        self.assertEqual(t1[1]["content_hash"], t2[1]["content_hash"])

    def test_full_pipeline_end_to_end(self):
        tmp_dir = tempfile.mkdtemp()
        csv_path = os.path.join(tmp_dir, "input.csv")
        out_dir = os.path.join(tmp_dir, "output")
        with open(csv_path, "w", newline="") as fh:
            writer = csv.writer(fh)
            writer.writerow(["vendor_id", "timestamp", "event_type", "event_data", "risk_score"])
            writer.writerow(["VEND-E2E", "2026-01-06T09:00:00Z", "DNS", "recon", 20])
        try:
            exit_code = main(["--input", csv_path, "--output", out_dir])
            self.assertEqual(exit_code, 0)
            self.assertTrue(os.path.exists(os.path.join(out_dir, "VEND-E2E.json")))
            self.assertTrue(os.path.exists(os.path.join(out_dir, "summary.json")))
            self.assertTrue(os.path.exists(os.path.join(out_dir, "alerts.json")))
            self.assertTrue(os.path.exists(os.path.join(out_dir, "audit_trail.jsonl")))
        finally:
            shutil.rmtree(tmp_dir, ignore_errors=True)

if __name__ == "__main__":
    unittest.main()
