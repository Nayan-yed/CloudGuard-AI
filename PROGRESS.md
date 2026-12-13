# CloudGuard AI — Build Progress

## Current Phase
- **Phase 1: Upload and parse** — **COMPLETE** (on branch `phase-1`, awaiting merge approval)

## Phase 0: Setup
### Done
- Initialized Git repo on `main` and connected `origin` (`https://github.com/Nayan-yed/CloudGuard-AI.git`).
- Created `.gitignore`, `docs/BUILD_PLAN.md` (updated with unencrypted EBS volume), `AGENTS.md`, `.agents/skills/finish-phase/SKILL.md`, `PROGRESS.md`, `.env.example`, and repo folders (`backend/`, `frontend/`, `samples/`, `knowledge/`, `docs/`, `.agents/`).
- Created Python 3.12 virtual environment outside OneDrive at `C:\venvs\cloudguard` with FastAPI, Uvicorn, Pydantic, Checkov (`3.4.14`), cfn-lint (`1.63.0`), pytest, and httpx pinned in UTF-8 `backend/requirements.txt`.
- Scaffolded React + TypeScript + Vite app in `frontend/` and verified `npm --prefix frontend run build`.
- Froze shared `Finding` schema and API types in `backend/app/schemas/contracts.py` and `frontend/src/types/api.ts`, covered by unit tests in `backend/tests/test_schemas.py`.
- Created 8 CloudFormation test templates (2 clean, 6 vulnerable, fake secrets only, no answer-revealing comments) and hand-authored `samples/expected.json` (`other_scanner_findings` left empty before scanning).
- Ran Checkov and cfn-lint on all 8 samples and saved raw JSON outputs under `samples/scan_output/` for Phase 2.

## Phase 1: Upload and parse
### Done
- Added FastAPI-independent `TemplateParser` interface (`backend/app/parsers/base.py`) and `CloudFormationParser` (`backend/app/parsers/cloudformation.py`) using `cfnlint.decode.decode_str` to support YAML intrinsic tags (`!Ref`, `!Sub`, `!GetAtt`, etc.), JSON templates, 1-based line numbers, inter-resource references, and clear syntax errors with line numbers.
- Added SQLite persistence (`backend/app/db/database.py`) for `scans`, `findings`, and `remediations`, storing parsed `resources` in SQLite so `GET /api/scans/{id}` returns resources across restarts.
- Implemented `POST /api/scans` (1 MB limit, `.yaml`/`.yml`/`.json` validation, empty/malformed/non-CloudFormation rejection), `GET /api/scans/{id}`, `GET /api/scans/{id}/findings` (Phase 1 stub), and allow-listed `GET /api/samples/{sample_name}` with CORS enabled for Vite dev origins.
- Installed `python-multipart==0.0.34` into `C:\venvs\cloudguard` and updated UTF-8 `backend/requirements.txt`.
- Built React upload screen (`frontend/src/App.tsx`, `frontend/src/api/client.ts`, `frontend/src/App.css`) with drag-and-drop/file picker, sample-template links, clear validation error display, and a parsed resource summary table (Logical ID, Resource Type, Line, References).
- Verified all 16 backend `pytest` tests pass (covering valid YAML with `!Ref`/`!Sub`, valid JSON, malformed file with line number, oversized >1 MB file, missing `Resources` section, empty/unsupported file, and SQLite reload persistence) and `npm --prefix frontend run build` succeeds.

### Notes for Phase 2 & Later Phases
- `cfn-lint` `W2501` and `W1011` are **security findings**, not correctness errors.
- Empty or unreadable scanner output is a **scan failure**, never a clean result.
- Do **not** hard-code `C:\venvs\cloudguard`. Resolve the scanner directory dynamically from the running Python interpreter (`Path(sys.executable).parent`) and prepend it to `PATH` when launching `checkov` / `cfn-lint` subprocesses so it works on every teammate's computer.
- Never send sample filenames to the LLM.

### Broken / Blocked
- None.

## Next
- User verifies upload and resource listing in the browser and approves merging `phase-1` into `main`.
- Start **Phase 2: Scanning** in a fresh conversation.
