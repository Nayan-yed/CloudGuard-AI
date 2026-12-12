# CloudGuard AI — Build Progress

## Current Phase
- **Phase 0: Setup** (in progress)

## Phase 0: Setup
### Done
- Initialized Git repo on `main` and connected `origin` (`https://github.com/Nayan-yed/CloudGuard-AI.git`).
- Created `.gitignore`, `docs/BUILD_PLAN.md`, `AGENTS.md`, `.agents/skills/finish-phase/SKILL.md`, `PROGRESS.md`, and `.env.example`.

### In Progress / Pending
- Python 3.12 virtual environment (`C:\venvs\cloudguard`) with FastAPI, Checkov, and cfn-lint pinned in UTF-8 `backend/requirements.txt`.
- React + TypeScript + Vite frontend app.
- Frozen shared `Finding` schema and API types.
- 8 CloudFormation test templates and draft `samples/expected.json` (awaiting manual review before scanning).
- Phase 0 exit test (both scanners run on a vulnerable sample; both apps start and stop cleanly).

### Broken / Blocked
- None.

## Next
- Complete Phase 0 setup and pass Phase 0 exit test.
- Proceed to Phase 1 (Upload and parse) on separate `backend` and `frontend` branches.
