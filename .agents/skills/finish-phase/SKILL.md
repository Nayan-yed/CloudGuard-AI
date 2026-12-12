---
name: finish-phase
description: Verify and close the current build phase.
---
1. Run all backend tests (`C:\venvs\cloudguard\Scripts\pytest.exe backend/tests`) and frontend build/tests (`npm --prefix frontend run build`).
2. Check each exit test for the current phase in `docs/BUILD_PLAN.md`.
3. Report pass or fail for each exit test with real command output as evidence.
4. Update `PROGRESS.md` with Done, Broken/Blocked, and Next sections.
5. Check all staged files for real API keys, tokens, passwords, and `.env` files (fake secrets in `samples/` are allowed). If any real secret is found, stop and notify the user immediately.
6. Do NOT commit if any test fails. When all tests pass, commit with a conventional commit message (e.g., `docs(progress): mark Phase 0 complete`) and push to the active branch (`main` for Phase 0; `backend` or `frontend` from Phase 1 onward). Never force push, rewrite history, delete branches, or run `git reset --hard`.
