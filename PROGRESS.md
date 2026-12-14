# CloudGuard AI — Build Progress

## Current Phase
- **Phase 3: Retrieval and AI analysis** — **COMPLETE** (on branch `phase-3`, awaiting merge approval)

## Phase 0: Setup (merged to `main`)
- Initialized Git repo, `docs/BUILD_PLAN.md`, `AGENTS.md`, `.agents/skills/finish-phase/SKILL.md`, `.env.example`, `.gitignore`, Python 3.12 venv (`C:\venvs\cloudguard`), React + TypeScript + Vite app, frozen shared contracts, 8 test templates, draft `samples/expected.json`, and raw scanner JSON outputs in `samples/scan_output/`.

## Phase 1: Upload and parse (merged to `main`)
- Built FastAPI-independent `CloudFormationParser` (`cfnlint.decode.decode_str`), SQLite persistence (`scans`, `findings`, `remediations`), upload validation API, and React upload + resource summary UI.

## Phase 2: Scanning & UI Polish (merged to `main`)
- Built Checkov + cfn-lint subprocess runner, real-output JSON parsers, `severity_map.json`, finding deduplication/merger, scan service, dark security-dashboard UI (`ui-polish`), findings-first layout, plain category titles, and "Show details" toggle.

## Phase 3: Retrieval and AI analysis
### Done
- **Scanner speedup (`backend/app/scanners/runner.py`):** Parallelized Checkov and cfn-lint execution (`ThreadPoolExecutor`) with Checkov `--skip-download` and `BC_SKIP_MAPPING=TRUE`, reducing full 8-sample `test_expected_targets.py` runtime from `326.66s` to `66.78s` (~8.3s avg/scan) with all 7/7 targets still detected. Hardened `_resolve_binary` so `.env` overrides fall back to `Path(sys.executable).parent` if a configured path does not exist.
- **Official AWS guidance (`knowledge/`):** Opened 14 official `docs.aws.amazon.com` pages (all HTTP 200) and wrote 14 paraphrased guidance notes with exact URLs, `accessed_date: 2026-12-14`, `resource_types`, and `categories`.
- **Qdrant Cloud ingestion (`scripts/ingest_knowledge.py`):** Ingested all 14 guidance notes into Qdrant Cloud (`collection='cloudguard'`, 14 points, 384-dim cosine). **FastEmbed runs the `BAAI/bge-small-en-v1.5` embedding model** locally via ONNX runtime.
- **Retrieval with local fallback (`backend/app/retrieval/`):** Retrieves top 3–5 AWS guidance notes per finding (or by resource type when scanners find nothing) with Qdrant timeout, client reuse (`check_compatibility=False`), and automatic local lexical fallback + notice when Qdrant is unavailable.
- **Secret masking (`backend/app/security/masking.py`):** Masks `password`/`secret`/`token`/`key` properties, sensitive/`NoEcho` parameter defaults, AWS access keys (`AKIA`/`ASIA`/`A3T`), and finding evidence/snippets before any LLM call. Never sends sample filenames to the LLM.
- **Single-call LLM analyzer (`backend/app/llm/`):** Vendor-neutral adapter (Gemini + OpenAI-compatible, timeout enforced) making 1 structured JSON call per scan with strict Pydantic validation, 1 retry, graceful fallback preserving all scanner findings, verified-only citations (hallucinated `source_id`s stripped), immutable scanner severity/confirmed flags, and `needs_review` for AI-only findings lacking resource/evidence.
- **LangGraph scan workflow (`backend/app/workflows/scan_graph.py`):** Stateful LangGraph workflow supporting `scanner_only`, `llm_only`, `llm_rag`, and `hybrid` (default) modes; `llm_only` and `llm_rag` never receive scanner results; `hybrid` calls the LLM even when scanners find nothing.
- **Schema & UI (`contracts.py`, `api.ts`, `App.tsx`, `App.css`):** Added optional `notices: list[str]` to `ScanSummary` (persisted in SQLite), **Confirmed** / **AI-suggested** / **Needs review** badges, AI explanation + clickable AWS documentation links inside **"Show details"**, and non-fatal notice banners following `AGENTS.md` dark theme rules.
- **Verification:** All 36 mocked backend tests pass, `test_expected_targets.py` passes (7/7 targets), `npm --prefix frontend run build` passes, and live hybrid exit test on `vuln_public_s3.yaml` completed in `71.17s` using Qdrant Cloud with 4/4 findings explained and linked to verified AWS docs (while `vuln_hardcoded_password.yaml` demonstrated graceful fallback preserving all 5 scanner findings on transient Gemini `HTTP 503`).

### Notes for Phase 4 & Later Phases
- **Embeddings:** FastEmbed runs `BAAI/bge-small-en-v1.5` (384-dim, cosine) locally via ONNX.
- **Secret restoration:** `mask_template_and_findings` returns `secret_map` locally so Phase 4 can restore masked values in proposed remediation templates without ever exposing raw secrets to the LLM.
- **Workflow modes:** `run_scan_workflow(..., mode=...)` already supports `scanner_only`, `llm_only`, `llm_rag`, and `hybrid` for Phase 5 evaluation.

### Broken / Blocked
- None.

## Next
- User tests Phase 3 in the browser and approves merging `phase-3` into `main`.
- Start **Phase 4: Fix and validate** in a fresh conversation.
