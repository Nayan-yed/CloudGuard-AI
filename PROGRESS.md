# CloudGuard AI — Build Progress

## Current Phase
- **Phase 5: Evaluate and polish** — **COMPLETE** (on branch `phase-5`, awaiting merge approval)

## Phase 0: Setup (merged to `main`)
- Repo setup, `docs/BUILD_PLAN.md`, `AGENTS.md`, `.agents/skills/finish-phase/SKILL.md`, Python 3.12 venv (`C:\venvs\cloudguard`), Vite React-TS app, frozen shared contracts, 8 original samples, draft `samples/expected.json`, and raw scanner JSON outputs.

## Phase 1: Upload and parse (merged to `main`)
- FastAPI-independent `CloudFormationParser` (`cfnlint.decode.decode_str`), SQLite storage, upload validation API, and upload + resource summary UI.

## Phase 2: Scanning & UI Polish (merged to `main`)
- Checkov + cfn-lint parallel runner, real-output JSON parsers, `severity_map.json`, finding merger, scan service, dark security-dashboard UI (`ui-polish`), findings-first layout, plain category titles, and "Show details" toggle.

## Phase 3: Retrieval and AI analysis (merged to `main`)
- 14 paraphrased official AWS documentation notes in `knowledge/`, Qdrant Cloud ingestion (`scripts/ingest_knowledge.py`, 14 points, FastEmbed running `BAAI/bge-small-en-v1.5`, 384-dim cosine), retrieval with local fallback, secret masking, single-call LLM analyzer, 4-mode LangGraph scan workflow (`scanner_only`, `llm_only`, `llm_rag`, `hybrid`), and frontend detail panel with badges, explanations, AWS links, and notices.

## Phase 4: Fix and validate (merged to `main`)
- Gemini 503 retry-twice backoff, batched Qdrant queries + FastEmbed warm-up (`25.46s` hybrid scan), 4-rule remediation validator written and tested first (including deleted-resource & renamed-resource guards), safe local secret restoration, minimal-change LLM patch generator (`max_output_tokens=8192`), masked unified diff & Markdown/JSON reports, and approval-gated frontend download UI.

## Phase 5: Evaluate and polish
### Done
- Added 3 harder samples (`vuln_iam_passrole_privesc.yaml`, `vuln_iam_public_trust_policy.yaml`, `vuln_sg_db_port_open.yaml`), updated `samples/expected.json` (`suite: "original"` vs `"harder"`), and froze pre-run matching rules in `evaluation/matching_rules.json` before running evaluation.
- Built resumable, paced `scripts/evaluate.py` using a single fixed `LLM_MODEL` (`gemini-3.5-flash-lite`, no fallback model), marking failed calls as `not_run` instead of `missed`, comparing modes only on samples completed across all 4 modes, splitting Original 8 vs. Harder 3, and routing unmatched LLM findings to `evaluation/review.md`.
- Ran full 44-run evaluation (`11 samples × 4 modes`, `44/44 completed`, `0 not_run`, `0 unmatched LLM findings`):
  - `scanner_only`: `9/10` correct (7/7 original, 2/3 harder — missed PostgreSQL port `5432`), `0` false alarms, `14.58s` avg.
  - `llm_only`: `10/10` correct (7/7 original, 3/3 harder), `0` false alarms, `3.86s` avg.
  - `llm_rag`: `9/10` correct (6/7 original — missed SSH port `22`, 3/3 harder), `0` false alarms, `7.44s` avg.
  - `hybrid`: `10/10` correct (7/7 original, 3/3 harder), `0` false alarms, `13` extra valid scanner checks, `23.26s` avg.
- Saved raw outputs in `evaluation/raw_results.json`, summary tables in `evaluation/results.md`, and manual review file in `evaluation/review.md`.
- Added **Before vs. After Severity Summary** table to the frontend validation panel (`frontend/src/App.tsx`, `frontend/src/App.css`).
- Wrote `README.md` with setup, PowerShell commands, real evaluation results, masked-secret limitation note, and screenshot placeholders.

### Broken / Blocked
- None.

## Next
- User reviews `evaluation/results.md`, `evaluation/review.md`, and `README.md`, adds screenshots to `docs/screenshots/`, and approves merging `phase-5` into `main`.
