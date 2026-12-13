# CloudGuard AI — Build Progress

## Current Phase
- **Phase 2: Scanning** — **COMPLETE** (on branch `phase-2`, awaiting merge approval)

## Phase 0: Setup (merged to `main`)
- Initialized Git repo, `docs/BUILD_PLAN.md`, `AGENTS.md`, `.agents/skills/finish-phase/SKILL.md`, `.env.example`, `.gitignore`, Python 3.12 venv (`C:\venvs\cloudguard`), React + TypeScript + Vite app, frozen shared contracts, 8 test templates, draft `samples/expected.json`, and raw scanner JSON outputs in `samples/scan_output/`.

## Phase 1: Upload and parse (merged to `main`)
- Built FastAPI-independent `CloudFormationParser` (`cfnlint.decode.decode_str`), SQLite persistence (`scans`, `findings`, `remediations`), upload validation API (`POST /api/scans`, `GET /api/scans/{id}`, `GET /api/scans/{id}/findings`, `GET /api/samples/{sample_name}`), and React upload + resource summary UI.

## Phase 2: Scanning
### Done
- Added custom severity & category map (`backend/app/scanners/severity_map.json`): maps security rules to `CRITICAL`/`HIGH`/`MEDIUM`, best-practice rules (`CKV_AWS_18`, `CKV_AWS_21`, `CKV_AWS_118`, `CKV_AWS_157`, `CKV_AWS_161`) to `LOW`, `cfn-lint` `W2501` and `W1011` as `security` findings, unmapped `cfn-lint` rules as `correctness` (`UNRATED`), and unmapped Checkov rules as `UNRATED`.
- Built FastAPI-independent subprocess scanner runner (`backend/app/scanners/runner.py`) that resolves scanner binaries dynamically from `Path(sys.executable).parent` and prepends it to `PATH`, enforces timeouts, and raises `ScannerExecutionError` on crash, timeout, empty stdout, corrupt JSON, or Checkov parsing errors.
- Built Checkov and cfn-lint JSON parsers (`backend/app/scanners/parsers.py`) directly from real JSON outputs in `samples/scan_output/`, plus finding deduplication/merging (`backend/app/scanners/merger.py`) by `(resource_id, category, finding_kind)` keeping all `rule_ids` and `sources`.
- Built FastAPI-independent scan service (`backend/app/services/scan_service.py`), added `save_findings` in `backend/app/db/database.py`, and wired `POST /api/scans` so failed scans are persisted and returned with `status="failed"` and a clear `error` (never a clean result).
- Built Phase 2 frontend (`frontend/src/App.tsx`, `frontend/src/api/client.ts`, `frontend/src/App.css`) with vulnerable & clean sample links, prominent Scan Failed banner, Severity Counts summary bar, Severity/Kind/Scanner filters, and Findings Table showing all merged rule IDs and separating Security vs. Correctness findings.
- Verified all 26 backend `pytest` tests pass (including `test_all_seven_expected_targets_detected_through_api` detecting 7/7 target issues through `POST /api/scans` + `GET /api/scans/{id}/findings`, plus parser/merger and failure tests) and `npm --prefix frontend run build` succeeds.

### Notes for Phase 3 & Later Phases
- `cfn-lint` `W2501` and `W1011` are security findings; other `cfn-lint` rules (`E3045`, `W3045`, `W3691`, etc.) are correctness findings.
- Empty or unreadable scanner output is always a scan failure (`status="failed"`), never a clean result.
- Scanner binaries are resolved from `Path(sys.executable).parent` (never hard-coded to `C:\venvs\cloudguard`).
- Never send sample filenames to the LLM.

### Broken / Blocked
- None.

## Next
- User tests Phase 2 in the browser and approves merging `phase-2` into `main`.
- Start **Phase 3: Retrieval and AI analysis** in a fresh conversation.
