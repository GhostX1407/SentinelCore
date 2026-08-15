#!/usr/bin/env python3
"""
engine.py
Threat Intelligence Correlation Engine with Stateful Reconciliation
and Temporal Evidence Resolution.

Author:  Jaivin Vachhani <jaivinvachhani@gmail.com>
License: MIT

A dependency-free (stdlib only) CLI tool that ingests asynchronous,
multi-source threat telemetry (EDR alerts, external recon data, and
threat-intel feeds) delivered as CSV files, reconciles conflicting or
duplicate signals, resolves temporal inconsistencies, and produces a
deterministic, replayable, auditable per-vendor risk timeline.

Usage:
    python engine.py --input fixtures/*.csv --output output/
    python engine.py --input fixtures/events.csv --output output/ --drift-threshold 25
"""

from __future__ import annotations

import argparse
import csv
import glob
import hashlib
import json
import logging
import os
import sys
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from typing import Optional

# --------------------------------------------------------------------------
# Constants
# --------------------------------------------------------------------------

REQUIRED_COLUMNS = ["vendor_id", "timestamp", "event_type", "event_data", "risk_score"]

# Lower priority number == higher precedence when breaking ties between
# events that share the same (vendor_id, timestamp) and whose event_type
# differs. Per the PRD, EDR alerts take precedence over recon/OSINT signals.
EVENT_TYPE_PRIORITY = {
    "EDR": 0,
    "IOC": 1,
    "TTP": 1,
    "OSINT": 1,
    "DNS": 2,
    "SSL": 2,
    "SSL/TLS": 2,
}
DEFAULT_TYPE_PRIORITY = 3  # unknown event types sort after known ones, alphabetically

RISK_LOW_MAX = 33      # 0-33   -> Low
RISK_MEDIUM_MAX = 66   # 34-66  -> Medium
                        # 67-100 -> High

DEFAULT_DRIFT_THRESHOLD = 25  # absolute risk_score delta that triggers a drift alert

TIMESTAMP_FORMATS = ("%Y-%m-%dT%H:%M:%SZ", "%Y-%m-%dT%H:%M:%S%z")


# --------------------------------------------------------------------------
# Logging
# --------------------------------------------------------------------------

def build_logger(log_path: str) -> logging.Logger:
    logger = logging.getLogger("threat_intel_engine")
    logger.setLevel(logging.DEBUG)
    logger.handlers.clear()

    fh = logging.FileHandler(log_path, mode="w", encoding="utf-8")
    fh.setLevel(logging.DEBUG)
    fh.setFormatter(logging.Formatter("%(asctime)s | %(levelname)-8s | %(message)s"))

    sh = logging.StreamHandler(sys.stdout)
    sh.setLevel(logging.INFO)
    sh.setFormatter(logging.Formatter("%(levelname)-8s | %(message)s"))

    logger.addHandler(fh)
    logger.addHandler(sh)
    return logger


# --------------------------------------------------------------------------
# Domain model
# --------------------------------------------------------------------------

def score_to_level(score: int) -> str:
    if score <= RISK_LOW_MAX:
        return "Low"
    if score <= RISK_MEDIUM_MAX:
        return "Medium"
    return "High"


def type_priority(event_type: str) -> int:
    return EVENT_TYPE_PRIORITY.get(event_type.upper(), DEFAULT_TYPE_PRIORITY)


def parse_timestamp(raw: str) -> datetime:
    """Parse an ISO-8601 'Z'-suffixed timestamp into a tz-aware UTC datetime."""
    raw = raw.strip()
    for fmt in TIMESTAMP_FORMATS:
        try:
            dt = datetime.strptime(raw, fmt)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            return dt.astimezone(timezone.utc)
        except ValueError:
            continue
    # Fall back to fromisoformat (handles e.g. offsets like +00:00)
    dt = datetime.fromisoformat(raw.replace("Z", "+00:00"))
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


@dataclass(frozen=True)
class ThreatEvent:
    vendor_id: str
    timestamp: datetime
    event_type: str
    event_data: str
    risk_score: int
    source_file: str
    source_line: int

    @property
    def timestamp_iso(self) -> str:
        return self.timestamp.strftime("%Y-%m-%dT%H:%M:%SZ")

    @property
    def content_hash(self) -> str:
        """Fingerprint used for exact-duplicate detection (idempotency)."""
        payload = "|".join(
            [self.vendor_id, self.timestamp_iso, self.event_type.upper(),
             self.event_data, str(self.risk_score)]
        )
        return hashlib.sha256(payload.encode("utf-8")).hexdigest()

    def to_dict(self) -> dict:
        return {
            "vendor_id": self.vendor_id,
            "timestamp": self.timestamp_iso,
            "event_type": self.event_type,
            "event_data": self.event_data,
            "risk_score": self.risk_score,
            "source": f"{self.source_file}:{self.source_line}",
            "content_hash": self.content_hash,
        }


@dataclass
class VendorState:
    vendor_id: str
    current_risk_level: str = "Low"
    current_risk_score: int = 0
    last_updated: Optional[str] = None

    def snapshot(self) -> dict:
        return {
            "current_risk_level": self.current_risk_level,
            "current_risk_score": self.current_risk_score,
            "last_updated": self.last_updated,
        }


# --------------------------------------------------------------------------
# Ingestion / normalization
# --------------------------------------------------------------------------

class Ingestor:
    """Parses and validates CSV telemetry files, skipping malformed rows."""

    def __init__(self, logger: logging.Logger, max_bytes: int = 10 * 1024 * 1024):
        self.logger = logger
        self.max_bytes = max_bytes

    def load(self, paths: list[str]) -> list[ThreatEvent]:
        events: list[ThreatEvent] = []
        for path in paths:
            events.extend(self._load_file(path))
        return events

    def _load_file(self, path: str) -> list[ThreatEvent]:
        events: list[ThreatEvent] = []

        size = os.path.getsize(path)
        if size > self.max_bytes:
            self.logger.error(
                "SKIP FILE %s: exceeds max size of %d bytes (got %d)",
                path, self.max_bytes, size,
            )
            return events

        with open(path, newline="", encoding="utf-8-sig") as fh:
            reader = csv.DictReader(fh)
            missing = [c for c in REQUIRED_COLUMNS if c not in (reader.fieldnames or [])]
            if missing:
                self.logger.error(
                    "SKIP FILE %s: missing required column(s) %s", path, missing
                )
                return events

            for line_no, row in enumerate(reader, start=2):  # header is line 1
                event = self._parse_row(path, line_no, row)
                if event is not None:
                    events.append(event)

        self.logger.info("Ingested %d valid event(s) from %s", len(events), path)
        return events

    def _parse_row(self, path: str, line_no: int, row: dict) -> Optional[ThreatEvent]:
        def fail(reason: str):
            self.logger.warning("SKIP MALFORMED ROW %s:%d (%s) -> %s", path, line_no, reason, row)

        vendor_id = (row.get("vendor_id") or "").strip()
        raw_ts = (row.get("timestamp") or "").strip()
        event_type = (row.get("event_type") or "").strip()
        event_data = (row.get("event_data") or "").strip()
        raw_score = (row.get("risk_score") or "").strip()

        if not vendor_id:
            fail("missing vendor_id")
            return None
        if not event_type:
            fail("missing event_type")
            return None
        if not raw_ts:
            fail("missing timestamp")
            return None
        if raw_score == "":
            fail("missing risk_score")
            return None

        try:
            timestamp = parse_timestamp(raw_ts)
        except (ValueError, TypeError):
            fail(f"invalid timestamp '{raw_ts}'")
            return None

        try:
            risk_score = int(float(raw_score))
        except (ValueError, TypeError):
            fail(f"invalid risk_score '{raw_score}'")
            return None

        if not (0 <= risk_score <= 100):
            fail(f"risk_score out of range [0,100]: {risk_score}")
            return None

        return ThreatEvent(
            vendor_id=vendor_id,
            timestamp=timestamp,
            event_type=event_type,
            event_data=event_data,
            risk_score=risk_score,
            source_file=os.path.basename(path),
            source_line=line_no,
        )


# --------------------------------------------------------------------------
# Correlation / reconciliation engine
# --------------------------------------------------------------------------

class CorrelationEngine:
    """
    Stateful risk engine with temporal reconciliation, conflict resolution,
    content-hash deduplication, and risk-drift detection.
    """

    def __init__(self, logger: logging.Logger, drift_threshold: int = DEFAULT_DRIFT_THRESHOLD):
        self.logger = logger
        self.drift_threshold = drift_threshold

    def run(self, events: list[ThreatEvent]) -> dict:
        """
        Returns a dict keyed by vendor_id with:
          { vendor_id, timeline[], audit_trail[], alerts[],
            final_risk_level, final_risk_score,
            duplicates_ignored (count) }
        Deterministic: identical input -> identical output, regardless of
        the order events were supplied in.
        """
        deduped, duplicate_log = self._deduplicate(events)

        by_vendor: dict[str, list[ThreatEvent]] = {}
        for ev in deduped:
            by_vendor.setdefault(ev.vendor_id, []).append(ev)

        results: dict[str, dict] = {}
        for vendor_id, vendor_events in by_vendor.items():
            results[vendor_id] = self._process_vendor(vendor_id, vendor_events, duplicate_log)

        return results

    # ---- deduplication -----------------------------------------------

    def _deduplicate(self, events: list[ThreatEvent]):
        """
        Removes exact-duplicate events (same content hash) so that
        replaying an identical event twice has no effect on state or
        the audit trail (idempotency). Deterministic ordering is used
        so re-running on the same input always keeps the same
        representative event.
        """
        ordered = sorted(
            events,
            key=lambda e: (e.timestamp, e.vendor_id, type_priority(e.event_type),
                            e.event_type, e.source_file, e.source_line),
        )
        seen: dict[str, ThreatEvent] = {}
        duplicate_log: dict[str, tuple[int, str]] = {}
        deduped: list[ThreatEvent] = []
        for ev in ordered:
            h = ev.content_hash
            if h in seen:
                prev_count, _ = duplicate_log.get(h, (0, ev.vendor_id))
                duplicate_log[h] = (prev_count + 1, ev.vendor_id)
                self.logger.info(
                    "DUPLICATE IGNORED (content_hash=%s): %s @ %s from %s:%d",
                    h[:12], ev.vendor_id, ev.timestamp_iso, ev.source_file, ev.source_line,
                )
                continue
            seen[h] = ev
            deduped.append(ev)
        return deduped, duplicate_log

    # ---- per-vendor processing -----------------------------------------

    def _process_vendor(self, vendor_id: str, events: list[ThreatEvent], duplicate_log: dict) -> dict:
        state = VendorState(vendor_id=vendor_id)
        timeline: list[dict] = []
        audit_trail: list[dict] = []
        alerts: list[dict] = []

        # Sort by timestamp first (temporal reconciliation handles
        # out-of-order / late-arriving events correctly), then by a
        # deterministic tie-break (event-type priority, then type name)
        # for events that share an identical timestamp.
        events_sorted = sorted(
            events,
            key=lambda e: (e.timestamp, type_priority(e.event_type), e.event_type),
        )

        # Group consecutive events that share the same timestamp so that
        # simultaneous, possibly-conflicting signals are reconciled together.
        groups: list[list[ThreatEvent]] = []
        for ev in events_sorted:
            if groups and groups[-1][0].timestamp == ev.timestamp:
                groups[-1].append(ev)
            else:
                groups.append([ev])

        for group in groups:
            previous_state = state.snapshot()
            decision, reason, chosen = self._resolve_group(group)

            if decision == "ambiguous":
                # Retain previous state; still record every input event on
                # the timeline for full auditability.
                for ev in group:
                    timeline.append(self._timeline_entry(ev, state, decision, reason))
                audit_trail.append({
                    "action": "reconciled",
                    "input_event": [e.to_dict() for e in group],
                    "previous_state": previous_state,
                    "new_state": state.snapshot(),
                    "timestamp": group[0].timestamp_iso,
                    "detail": reason,
                })
                continue

            # Apply the chosen event to state.
            new_level = score_to_level(chosen.risk_score)
            state.current_risk_score = chosen.risk_score
            state.current_risk_level = new_level
            state.last_updated = chosen.timestamp_iso

            action = "updated" if len(group) == 1 else "reconciled"
            for ev in group:
                is_chosen = ev is chosen
                ev_decision = decision if is_chosen else f"superseded_by_{decision}"
                ev_reason = reason if is_chosen else f"lost tie-break to {chosen.event_type} @ score {chosen.risk_score}"
                timeline.append(self._timeline_entry(ev, state, ev_decision, ev_reason, applied=is_chosen))

            audit_trail.append({
                "action": action,
                "input_event": [e.to_dict() for e in group],
                "previous_state": previous_state,
                "new_state": state.snapshot(),
                "timestamp": chosen.timestamp_iso,
                "detail": reason,
            })

            # Risk drift detection.
            prev_score = previous_state["current_risk_score"] or 0
            delta = abs(state.current_risk_score - prev_score)
            if delta >= self.drift_threshold:
                alert = {
                    "vendor_id": vendor_id,
                    "timestamp": chosen.timestamp_iso,
                    "previous_score": prev_score,
                    "new_score": state.current_risk_score,
                    "delta": delta,
                    "previous_level": previous_state["current_risk_level"],
                    "new_level": state.current_risk_level,
                    "message": (
                        f"Risk drift of {delta} points detected for {vendor_id} "
                        f"({previous_state['current_risk_level']} -> {state.current_risk_level})"
                    ),
                }
                alerts.append(alert)
                audit_trail.append({
                    "action": "drift_alert",
                    "input_event": chosen.to_dict(),
                    "previous_state": previous_state,
                    "new_state": state.snapshot(),
                    "timestamp": chosen.timestamp_iso,
                    "detail": alert["message"],
                })
                self.logger.warning(alert["message"])

        return {
            "vendor_id": vendor_id,
            "timeline": timeline,
            "audit_trail": audit_trail,
            "alerts": alerts,
            "final_risk_level": state.current_risk_level,
            "final_risk_score": state.current_risk_score,
            "last_updated": state.last_updated,
            "duplicates_ignored": sum(count for h, (count, vid) in duplicate_log.items() if vid == vendor_id),
        }

    # ---- conflict resolution -----------------------------------------

    @staticmethod
    def _resolve_group(group: list[ThreatEvent]):
        """
        Given events sharing the same (vendor_id, timestamp), decide which
        event (if any) is applied to state.

        Returns (decision, reason, chosen_event_or_None)
        """
        if len(group) == 1:
            ev = group[0]
            return "applied", f"single event, no conflict ({ev.event_type})", ev

        scores = {e.risk_score for e in group}
        types = {e.event_type.upper() for e in group}

        if len(scores) == 1 and len(types) == 1:
            # Same score & type at the same timestamp -> not a true
            # conflict, just redundant signals; apply the first
            # deterministically-ordered one.
            chosen = group[0]
            return "applied", "concurrent identical signals, no conflict", chosen

        if len(scores) > 1 and len(types) > 1:
            return "ambiguous", (
                "conflicting risk_score AND conflicting event_type at identical "
                "timestamp; previous state retained pending analyst review"
            ), None

        if len(scores) > 1:
            chosen = max(group, key=lambda e: e.risk_score)
            return "score_conflict_resolved", (
                f"differing risk_score at same timestamp; higher score "
                f"({chosen.risk_score}) preferred"
            ), chosen

        # len(types) > 1, single score
        edr_events = [e for e in group if e.event_type.upper() == "EDR"]
        if edr_events:
            chosen = edr_events[0]
            return "type_conflict_resolved", (
                "differing event_type at same timestamp; EDR alert prioritized"
            ), chosen

        # No EDR present among differing types -> fall back to
        # deterministic type priority ordering.
        chosen = sorted(group, key=lambda e: (type_priority(e.event_type), e.event_type))[0]
        return "type_conflict_resolved", (
            f"differing event_type at same timestamp; '{chosen.event_type}' "
            f"selected by priority order"
        ), chosen

    @staticmethod
    def _timeline_entry(ev: ThreatEvent, state: VendorState, decision: str, reason: str, applied: bool = True) -> dict:
        return {
            "timestamp": ev.timestamp_iso,
            "event_type": ev.event_type,
            "event_data": ev.event_data,
            "risk_score": ev.risk_score,
            "risk_level": score_to_level(ev.risk_score),
            "decision": decision,
            "reason": reason,
            "applied": applied,
            "vendor_risk_score_after": state.current_risk_score,
            "vendor_risk_level_after": state.current_risk_level,
            "source": f"{ev.source_file}:{ev.source_line}",
            "content_hash": ev.content_hash,
        }


# --------------------------------------------------------------------------
# Output writer
# --------------------------------------------------------------------------

def write_outputs(results: dict, output_dir: str, logger: logging.Logger) -> None:
    os.makedirs(output_dir, exist_ok=True)

    combined_audit_path = os.path.join(output_dir, "audit_trail.jsonl")
    summary = {
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "vendor_count": len(results),
        "vendors": [],
    }
    all_alerts = []

    with open(combined_audit_path, "w", encoding="utf-8") as audit_fh:
        for vendor_id in sorted(results.keys()):
            data = results[vendor_id]
            out_path = os.path.join(output_dir, f"{vendor_id}.json")
            with open(out_path, "w", encoding="utf-8") as fh:
                json.dump(data, fh, indent=2, sort_keys=False)
            logger.info("Wrote %s (final_risk_level=%s, final_risk_score=%d)",
                        out_path, data["final_risk_level"], data["final_risk_score"])

            for entry in data["audit_trail"]:
                audit_fh.write(json.dumps({"vendor_id": vendor_id, **entry}, sort_keys=False) + "\n")

            all_alerts.extend(data["alerts"])
            summary["vendors"].append({
                "vendor_id": vendor_id,
                "final_risk_level": data["final_risk_level"],
                "final_risk_score": data["final_risk_score"],
                "last_updated": data["last_updated"],
                "event_count": len(data["timeline"]),
                "alert_count": len(data["alerts"]),
                "duplicates_ignored": data["duplicates_ignored"],
            })

    summary_path = os.path.join(output_dir, "summary.json")
    with open(summary_path, "w", encoding="utf-8") as fh:
        json.dump(summary, fh, indent=2)

    alerts_path = os.path.join(output_dir, "alerts.json")
    with open(alerts_path, "w", encoding="utf-8") as fh:
        json.dump(all_alerts, fh, indent=2)

    logger.info("Summary written to %s", summary_path)
    logger.info("Combined audit trail written to %s", combined_audit_path)
    logger.info("Risk-drift alerts written to %s (%d alert(s))", alerts_path, len(all_alerts))


# --------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------

def expand_inputs(patterns: list[str]) -> list[str]:
    paths: list[str] = []
    for pattern in patterns:
        matches = sorted(glob.glob(pattern))
        if not matches and os.path.isfile(pattern):
            matches = [pattern]
        paths.extend(matches)
    # de-duplicate while preserving order
    seen = set()
    unique_paths = []
    for p in paths:
        if p not in seen:
            seen.add(p)
            unique_paths.append(p)
    return unique_paths


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="engine.py",
        description="Threat Intelligence Correlation Engine with Stateful "
                     "Reconciliation and Temporal Evidence Resolution.",
    )
    parser.add_argument("--input", "-i", nargs="+", required=True,
                         help="One or more CSV file paths or glob patterns.")
    parser.add_argument("--output", "-o", default="output",
                         help="Output directory for JSON results (default: output/).")
    parser.add_argument("--drift-threshold", type=int, default=DEFAULT_DRIFT_THRESHOLD,
                         help=f"Absolute risk_score delta that triggers a drift alert "
                              f"(default: {DEFAULT_DRIFT_THRESHOLD}).")
    parser.add_argument("--log-file", default=None,
                         help="Path to write the processing log (default: <output>/engine.log).")
    args = parser.parse_args(argv)

    os.makedirs(args.output, exist_ok=True)
    log_path = args.log_file or os.path.join(args.output, "engine.log")
    logger = build_logger(log_path)

    input_paths = expand_inputs(args.input)
    if not input_paths:
        logger.error("No input files matched: %s", args.input)
        return 1

    logger.info("Threat Intelligence Correlation Engine starting")
    logger.info("Input files: %s", input_paths)
    logger.info("Drift threshold: %d", args.drift_threshold)

    ingestor = Ingestor(logger)
    events = ingestor.load(input_paths)
    logger.info("Total valid events ingested: %d", len(events))

    if not events:
        logger.warning("No valid events to process. Exiting.")
        write_outputs({}, args.output, logger)
        return 0

    engine = CorrelationEngine(logger, drift_threshold=args.drift_threshold)
    results = engine.run(events)

    write_outputs(results, args.output, logger)
    logger.info("Done. Processed %d vendor(s).", len(results))
    return 0


if __name__ == "__main__":
    sys.exit(main())
