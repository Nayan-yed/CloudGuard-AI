# CloudGuard AI — Build Progress

## Current Phase
- **Phase 4: Fix and validate** — **COMPLETE** (on branch `phase-4`, awaiting merge approval)

## Phase 0: Setup (merged to `main`)
- Initialized Git repo, `docs/BUILD_PLAN.md`, `AGENTS.md`, `.agents/skills/finish-phase/SKILL.md`, `.env.example`, `.gitignore`, Python 3.12 venv (`C:\venvs\cloudguard`), React + TypeScript + Vite app, frozen shared contracts, 8 test templates, draft `samples/expected.json`, and raw scanner JSON outputs in `samples/scan_output/`.

## Phase 1: Upload and parse (merged to `main`)
- Built FastAPI-independent `CloudFormationParser` (`cfnlint.decode.decode_str`), SQLite persistence (`scans`, `findings`, `remediations`), upload validation API, and React upload + resource summary UI.

## Phase 2: Scanning & UI Polish (merged to `main`)
- Built Checkov + cfn-lint subprocess runner, real-output JSON parsers, `severity_map.json`, finding deduplication/merger, scan service, dark security-dashboard UI (`ui-polish`), findings-first layout, plain category titles, and "Show details" toggle.

## Phase 3: Retrieval and AI analysis (merged to `main`)
- Added 14 paraphrased official AWS documentation notes in `knowledge/`, Qdrant Cloud ingestion (`scripts/ingest_knowledge.py`, 14 points, FastEmbed running `BAAI/bge-small-en-v1.5`, 384-dim cosine), retrieval with local fallback, secret masking, single-call LLM analyzer, 4-mode LangGraph scan workflow (`scanner_only`, `llm_only`, `llm_rag`, `hybrid`), and frontend detail panel with badges, explanations, AWS links, and notices.

## Phase 4: Fix and validate
### Done
- **Small fixes & scan speedup (`adapter.py`, `retriever.py`, `scan_graph.py`):**
  - Added Gemini `HTTP 503` retry-twice backoff (`1.5s`, `3.0s`), per-call `max_output_tokens` (`2048` analysis / `8192` remediation), and `MAX_TOKENS` / `length` truncation rejection.
  - Batched Qdrant queries via `query_batch_points` + pre-warmed FastEmbed in parallel with scanners, cutting full hybrid scan time on `vuln_public_s3.yaml` from **`30.24s` to `25.46s`** (under 30s, with Qdrant + Gemini succeeding).
- **Remediation Validator written & tested FIRST (`backend/app/remediation/validator.py`, `backend/tests/test_remediation_validator.py`):**
  - Enforces all 4 resolution rules (valid syntax & no new cfn-lint errors, original check cleared, no deleted or renamed resources, no new security findings).
  - Returns `needs_manual_review` for AI-only findings and treats scanner failures/timeouts during validation as `unresolved` (never resolved).
  - Verified with 7 unit tests including deleted-resource and renamed-resource tests.
- **Local Secret Restoration (`backend/app/security/masking.py`):**
  - Restores non-hardcoded placeholders locally, fails safely (`SecretRestorationError`) if any placeholder is missing/changed/unknown, and enforces CloudFormation dynamic references without ever restoring hardcoded passwords.
- **LLM Remediation Generator, Reports & API (`generator.py`, `report.py`, `database.py`, `scans.py`):**
  - Requests the smallest minimal change, rejects truncated/unparseable templates, computes unified diffs on masked templates (including removed password lines), never overwrites original uploaded templates in SQLite, appends a prerequisite note that dynamic-reference secrets must exist in AWS before deployment, and exports masked Markdown & JSON reports.
  - Wired `POST /api/scans/{id}/remediate`, `POST /api/scans/{id}/validate-remediation`, and `GET /api/scans/{id}/report`.
- **Frontend Fix, Diff, Validation, Approval & Export (`App.tsx`, `App.css`, `client.ts`):**
  - Added finding selection checkboxes, **Propose Fix**, dark-themed masked unified diff viewer, **Validate Fix** with **Resolved** / **Unresolved** / **Needs manual review** badges, mandatory validation + approval checkbox before **Download Patched Template** (with clear warning if anything is unresolved/needs review, and automatic clearing when proposal changes), and **Export Markdown** / **Export JSON** buttons.
- **Verification:**
  - All 47 mocked backend tests pass (`6.98s`), `npm --prefix frontend run build` passes (`509ms`).
  - Real end-to-end exit test on `samples/vuln_public_s3.yaml`: `scan=25.46s` (Qdrant + Gemini, `notices=[]`), `propose=4.31s` (minimal 5-line diff), `validate=7.20s` (`valid_syntax=True`, `resources_preserved=True`, `new_findings=0`, `s3_public_access -> resolved`), Markdown & JSON reports exported.

### Broken / Blocked
- None.

## Next
- User tests Phase 4 in the browser and approves merging `phase-4` into `main`.
- Start **Phase 5: Evaluate and polish** in a fresh conversation.
