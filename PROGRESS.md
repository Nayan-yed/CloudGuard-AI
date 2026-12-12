# CloudGuard AI — Build Progress

## Current Phase
- **Phase 0: Setup** — **COMPLETE**

## Phase 0: Setup
### Done
- Initialized Git repo on `main` and connected `origin` (`https://github.com/Nayan-yed/CloudGuard-AI.git`).
- Created `.gitignore`, `docs/BUILD_PLAN.md` (updated with unencrypted EBS volume), `AGENTS.md`, `.agents/skills/finish-phase/SKILL.md`, `PROGRESS.md`, `.env.example`, and repo folders (`backend/`, `frontend/`, `samples/`, `knowledge/`, `docs/`, `.agents/`).
- Created Python 3.12 virtual environment outside OneDrive at `C:\venvs\cloudguard` with FastAPI, Uvicorn, Pydantic, Checkov (`3.4.14`), cfn-lint (`1.63.0`), pytest, and httpx pinned in UTF-8 `backend/requirements.txt`.
- Scaffolded React + TypeScript + Vite app in `frontend/` and verified `npm --prefix frontend run build`.
- Froze shared `Finding` schema and API types in `backend/app/schemas/contracts.py` and `frontend/src/types/api.ts`, covered by unit tests in `backend/tests/test_schemas.py`.
- Created 8 CloudFormation test templates (2 clean, 6 vulnerable, fake secrets only, no answer-revealing comments) and hand-authored `samples/expected.json` (`other_scanner_findings` left empty before scanning).
- Ran Checkov (`C:\venvs\cloudguard\Scripts\checkov.cmd` with `C:\venvs\cloudguard\Scripts` on `PATH`) and `cfn-lint` on all 8 samples and saved raw JSON outputs under `samples/scan_output/` for Phase 2.
- Verified Phase 0 exit tests: both scanners run on vulnerable samples (all 7/7 target issues detected across Checkov + cfn-lint), backend FastAPI `/health` starts and stops cleanly, frontend Vite dev server starts and stops cleanly, and all backend tests + frontend build pass.

### Notes for Later Phases
- When invoking `C:\venvs\cloudguard\Scripts\checkov.cmd` from a non-activated shell or subprocess, prepend `C:\venvs\cloudguard\Scripts` to `PATH` so `checkov.cmd` resolves the venv Python 3.12 interpreter instead of system Python 3.14.
- Never send sample filenames to the LLM.

### Broken / Blocked
- None.

## Next
- Start **Phase 1: Upload and parse** in a fresh conversation, working on separate `backend` and `frontend` branches (do not merge into `main` without user approval).
