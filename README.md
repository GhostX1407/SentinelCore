# SentinelCore Threat-intel-engine

**Threat Intelligence Correlation Engine with Stateful Reconciliation and Temporal Evidence Resolution**

Built for: MyOnsite Ascend Hackathon 2026 — Slot 3
Author: Jaivin Vachhani (jaivinvachhani@gmail.com)
Stack: Python 3.10+ (standard library only) · HTML/CSS/JS dashboard · pytest

A dependency-free CLI engine that ingests asynchronous, multi-source threat
telemetry (EDR alerts, DNS/SSL recon, OSINT/threat feeds) as CSV files,
reconciles conflicting or duplicate signals, resolves out-of-order and
late-arriving events, and produces a **deterministic, replayable, fully
audited** per-vendor risk timeline in JSON.

---

## 1. What's in this repo

```
threat-intel-engine/
├── engine.py                 # main CLI application (ingest -> reconcile -> output)
├── fixtures/                 # sample CSVs covering 5+ interacting edge cases
│   ├── edr_alerts.csv
│   ├── recon_data.csv
│   ├── threat_feed.csv
│   ├── duplicates_and_late.csv
│   └── malformed_rows.csv
├── output/                   # generated JSON output + audit trail (checked in as a sample run)
├── tests/
│   └── test_engine.py        # pytest/unittest suite covering all required edge cases
├── dashboard/
│   └── index.html            # zero-dependency HTML/JS dashboard to visualize output
├── README.md
└── LICENSE
```

## 2. Quick start

```bash
# 1. Clone
git clone https://github.com/<your-username>/threat-intel-engine.git
cd threat-intel-engine

# 2. No install step required — stdlib only. (Optional, for running tests:)
python3 -m pip install pytest --break-system-packages   # or use a venv

# 3. Run the engine against the bundled fixtures
python3 engine.py --input fixtures/*.csv --output output

# 4. Inspect results
cat output/VEND-DELTA.json | python3 -m json.tool
cat output/summary.json | python3 -m json.tool
cat output/alerts.json | python3 -m json.tool

# 5. Run the test suite
python3 -m pytest tests/ -v
# or, without pytest installed:
python3 -m unittest discover tests -v
```

### CLI options

```
python3 engine.py --input <files-or-globs...> [--output DIR] [--drift-threshold N] [--log-file PATH]
```

| Flag | Default | Description |
|---|---|---|
| `--input`, `-i` | *(required)* | One or more CSV paths or glob patterns, e.g. `fixtures/*.csv` |
| `--output`, `-o` | `output` | Directory to write per-vendor JSON, `summary.json`, `alerts.json`, `audit_trail.jsonl`, and `engine.log` |
| `--drift-threshold` | `25` | Absolute risk-score delta that triggers a "risk drift" alert |
| `--log-file` | `<output>/engine.log` | Where to write the processing log |

Every run is self-contained: point `--input` at any CSV set and `--output`
at a fresh directory to get a clean, deterministic result.

## 3. Viewing the dashboard

`dashboard/index.html` is a static, dependency-free page — open it directly
in a browser (double-click, or `open dashboard/index.html`). Either:

- Click **"Load sample data"** to preview it instantly with bundled sample
  output, or
- Drag-and-drop (or choose) one or more `output/VEND-*.json` files produced
  by `engine.py` to inspect real results: final risk state, a score-over-time
  chart, the reconciled timeline (with every decision and its reason), the
  full audit trail, and any risk-drift alerts.

No server, build step, or network access is required — all data stays in
the browser tab.

## 4. Data model

**Input CSV columns** (required, per row): `vendor_id, timestamp, event_type, event_data, risk_score`
Timestamps must be ISO-8601 UTC: `YYYY-MM-DDTHH:MM:SSZ`.

**Per-vendor state**: `current_risk_level` (`Low` / `Medium` / `High`),
`current_risk_score` (0–100), `last_updated`.

**Risk level thresholds** (score → level): `0–33 = Low`, `34–66 = Medium`,
`67–100 = High`.

**Per-vendor JSON output** (`output/<VENDOR_ID>.json`):

```json
{
  "vendor_id": "VEND-BETA",
  "timeline": [
    {
      "timestamp": "2026-01-02T12:00:00Z",
      "event_type": "EDR",
      "event_data": "lateral_movement:smb_admin_share_v2",
      "risk_score": 70,
      "risk_level": "High",
      "decision": "score_conflict_resolved",
      "reason": "differing risk_score at same timestamp; higher score (70) preferred",
      "applied": true,
      "vendor_risk_score_after": 70,
      "vendor_risk_level_after": "High",
      "source": "edr_alerts.csv:3",
      "content_hash": "..."
    }
  ],
  "audit_trail": [ { "action": "reconciled", "input_event": [...], "previous_state": {...}, "new_state": {...}, "timestamp": "...", "detail": "..." } ],
  "alerts": [ { "vendor_id": "VEND-BETA", "delta": 70, "message": "Risk drift of 70 points detected..." } ],
  "final_risk_level": "High",
  "final_risk_score": 70,
  "last_updated": "2026-01-02T12:00:00Z",
  "duplicates_ignored": 0
}
```

`output/summary.json` gives a roll-up across all vendors; `output/alerts.json`
collects every drift alert; `output/audit_trail.jsonl` is one audit entry per
line across all vendors, suitable for streaming/ingestion elsewhere.

## 5. Conflict resolution logic

Events are first **deduplicated** by a SHA-256 content hash of
`(vendor_id, timestamp, event_type, event_data, risk_score)` — an exact
repeat of a previously-seen event is dropped before any state change is
computed. This is what makes replay and re-runs idempotent.

Surviving events are grouped **per vendor**, sorted by timestamp (this is
the temporal reconciliation step — it's what makes out-of-order and
late-arriving events land in the correct place regardless of the order they
were read from disk), and events that share an *identical* timestamp for the
same vendor are reconciled as a group:

| Scenario | Resolution | `decision` value |
|---|---|---|
| Single event, no conflict | Applied as-is | `applied` |
| Same score & type, multiple identical-ish rows | Treated as redundant, first (deterministically ordered) copy applied | `applied` |
| **Risk score differs**, event type same | **Higher score wins** | `score_conflict_resolved` |
| **Event type differs**, risk score same | **EDR is prioritized** over recon/OSINT/feed types | `type_conflict_resolved` |
| **Both** score and type differ | Logged as **`ambiguous`**; previous state is retained untouched | `ambiguous` |

Every event in a conflicting group appears in the `timeline` (not just the
winner), each carrying its own `decision`/`reason`, so no evidence is
silently discarded — you can always see what was submitted and why it did
or didn't change vendor state. Losing events are marked
`superseded_by_<decision>` with `applied: false`.

Deterministic tie-breaking when multiple event types are present uses a
fixed priority order (`EDR` > `IOC`/`TTP`/`OSINT` > `DNS`/`SSL`), so replaying
the same conflicting group in a different input order always resolves the
same way.

## 6. Temporal reconciliation & idempotency

- **Out-of-order / late-arriving events**: all events for a vendor are
  sorted by timestamp before any state is computed, so it doesn't matter
  what order they were read from CSV files or how many files they're spread
  across — the reconstructed timeline and final state are the same.
- **Replay**: running `engine.py` again on the same inputs (or a superset
  that includes previously-seen rows) reproduces byte-identical JSON output,
  because dedup + deterministic sorting + pure functions mean there is no
  hidden mutable state carried between runs.
- **Idempotency**: an event's content hash is computed from its full
  payload. Seeing the same row twice (in one file, across files, or across
  runs) never changes `final_risk_score`/`final_risk_level` or adds a
  duplicate audit-trail entry — the repeat is logged as "duplicate ignored"
  and otherwise has zero effect.

This is verified directly in `tests/test_engine.py`
(`TestRepeatedProcessingIdempotency`, `TestDuplicateEvents`).

## 7. Risk drift detection (bonus)

After each state-changing event is applied, the engine compares the new
`current_risk_score` to the pre-event score. If the absolute delta is
`>= --drift-threshold` (default `25`), a drift alert is appended to that
vendor's `alerts[]` and to `output/alerts.json`, and an additional
`drift_alert` entry is written to the audit trail.

## 8. Malformed row handling

Rows missing `vendor_id`, `timestamp`, `event_type`, or `risk_score`; rows
with an unparseable timestamp; and rows with a `risk_score` outside
`[0, 100]` or non-numeric are logged as a `WARNING` (with file, line number,
and reason) and skipped — they never reach the correlation engine and never
crash a run. See `fixtures/malformed_rows.csv` and
`tests/test_engine.py::TestMalformedRowHandling`.

## 9. Performance

`engine.py` processes 1000+ synthetic events across 50 vendors in well under
5 seconds on a typical laptop (single-threaded, pure Python, no I/O beyond
reading the CSVs and writing JSON once at the end).

## 10. Test coverage

`tests/test_engine.py` (14 tests) covers the five required edge cases plus
supporting scenarios:

1. **Duplicate events** — exact repeats are ignored, state and audit trail
   unaffected (`TestDuplicateEvents`).
2. **Late / out-of-order events** — timeline is reconstructed correctly
   regardless of input order (`TestLateOutOfOrderEvents`).
3. **Conflicting risk scores** — higher score wins, deterministically
   (`TestConflictingRiskScores`).
4. **Conflicting event types** — EDR is prioritized; a combined score+type
   conflict is marked ambiguous and retains prior state
   (`TestConflictingEventTypes`).
5. **Repeated processing** — running the full pipeline multiple times on the
   same input yields byte-identical output (`TestRepeatedProcessingIdempotency`).

Plus: malformed-row handling and risk-drift alerting.

## 11. Design notes / constraints honored

- Pure Python standard library (`csv`, `argparse`, `hashlib`, `json`,
  `logging`, `dataclasses`, `datetime`) — no external DB, no network calls,
  no third-party packages required to run the engine itself (`pytest` is
  only needed to run the test suite; `unittest` works with zero installs).
- All processing is local, in-memory, and file-based. Output is plain JSON
  and JSONL on disk.
- The dashboard is static HTML/CSS/JS with no build step and no CDN
  dependency — it reads locally-selected JSON files via the browser's
  `FileReader` API.

## 12. License

MIT — see `LICENSE`.
