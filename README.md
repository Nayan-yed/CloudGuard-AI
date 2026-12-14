# CloudGuard AI

CloudGuard AI is a local-first web application that scans a single AWS CloudFormation template (`.yaml`, `.yml`, or `.json`), detects security misconfigurations using both static scanners and an LLM grounded in official AWS documentation, proposes a minimal remediation patch, re-scans the patch to verify the fix, and exports masked Markdown/JSON reports.

CloudGuard AI **never deploys to AWS**, **never executes uploaded templates**, and **never overwrites your original uploaded file**.

---

## Architecture & Tech Stack

- **Frontend:** React, TypeScript, Vite (plain CSS dark security-dashboard theme, no UI libraries)
- **Backend:** Python 3.12, FastAPI, SQLite (`scans`, `findings`, `remediations`)
- **Static Scanners:** Checkov (`3.4.14`) and cfn-lint (`1.63.0`) run in parallel as subprocesses with timeouts and strict failure handling
- **Retrieval (RAG):** 14 paraphrased official AWS documentation notes in `knowledge/` embedded with **FastEmbed (`BAAI/bge-small-en-v1.5`, 384 dimensions, cosine)** into **Qdrant Cloud**, with automatic local lexical fallback if Qdrant is unavailable
- **AI Workflow:** Stateful **LangGraph** workflow (`scanner_only`, `llm_only`, `llm_rag`, `hybrid`) behind a vendor-neutral hosted LLM adapter (Gemini / OpenAI-compatible) with secret masking before any LLM call, strict Pydantic output validation, retry-once graceful fallback, and verified-only AWS citations
- **Remediation & Validation:** Minimal-change LLM patch generator (`max_output_tokens=8192`, truncation detection), masked unified diff, 4-rule re-scan validator (syntax/cfn-lint, original check cleared, no deleted/renamed resources, no new security findings), mandatory validation + approval checkbox before download

---

## Setup & Running (Windows PowerShell)

### 1. Python 3.12 Virtual Environment (outside OneDrive)
```powershell
uv venv C:\venvs\cloudguard --python 3.12 --seed
uv pip install --python C:\venvs\cloudguard\Scripts\python.exe -r backend/requirements.txt
```

### 2. Frontend Dependencies
```powershell
npm --prefix frontend install
```

### 3. Configure `.env`
Copy `.env.example` to `.env` and fill in your own Qdrant Cloud and LLM credentials (`.env` is gitignored — never commit secrets):
```powershell
Copy-Item .env.example .env
```

### 4. One-Time AWS Guidance Ingestion into Qdrant Cloud
```powershell
C:\venvs\cloudguard\Scripts\python.exe scripts/ingest_knowledge.py
```

### 5. Start Backend and Frontend (Two PowerShell Terminals)

**Terminal 1 — Backend (FastAPI on `127.0.0.1:8000`):**
```powershell
C:\venvs\cloudguard\Scripts\uvicorn.exe app.main:app --app-dir backend --reload --host 127.0.0.1 --port 8000
```

**Terminal 2 — Frontend (Vite on `127.0.0.1:5173`):**
```powershell
npm --prefix frontend run dev -- --host 127.0.0.1 --port 5173
```

Open **http://127.0.0.1:5173** in your browser.

---

## Running Tests & Evaluation

**Mocked backend unit & API test suite (47 tests):**
```powershell
C:\venvs\cloudguard\Scripts\pytest.exe -c backend/pytest.ini backend/tests --ignore=backend/tests/test_expected_targets.py -v
```

**Frontend TypeScript & Vite build check:**
```powershell
npm --prefix frontend run build
```

**4-mode evaluation script (resumable, paced):**
```powershell
C:\venvs\cloudguard\Scripts\python.exe scripts/evaluate.py --delay-seconds 4.0
```

---

## Evaluation Results (Phase 5)

Evaluated on **11 CloudFormation templates** (2 clean, 6 original vulnerable, 3 harder vulnerable; 10 target issues total) using model **`gemini-3.5-flash-lite`** across all 4 modes. All **11 / 11** samples completed across every mode (`0 not_run`). Pre-run matching rules are frozen in `evaluation/matching_rules.json`, raw outputs in `evaluation/raw_results.json`, full tables in `evaluation/results.md`, and manual review queue in `evaluation/review.md`.

> **Small dataset note:** Eleven templates is a small benchmark, so results are reported as exact counts rather than percentages.

### All 11 Comparable Samples (10 Target Issues)

| Mode | Correct | Missed | Scanner False Alarms | Unmatched LLM (`review.md`) | Extra Valid Scanner Checks | Not Run | Avg. Seconds |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `scanner_only` | 9 | 1 | 0 | 0 | 13 | 0 | 14.58s |
| `llm_only` | 10 | 0 | 0 | 0 | 0 | 0 | 3.86s |
| `llm_rag` | 9 | 1 | 0 | 0 | 0 | 0 | 7.44s |
| `hybrid` | 10 | 0 | 0 | 0 | 13 | 0 | 23.26s |

### Original 8 Samples (7 Target Issues)

| Mode | Correct | Missed | Scanner False Alarms | Extra Valid Scanner Checks | Avg. Seconds |
| --- | ---: | ---: | ---: | ---: | ---: |
| `scanner_only` | 7 | 0 | 0 | 13 | 15.12s |
| `llm_only` | 7 | 0 | 0 | 0 | 3.87s |
| `llm_rag` | 6 | 1 | 0 | 0 | 6.13s |
| `hybrid` | 7 | 0 | 0 | 13 | 20.59s |

### 3 Harder Samples (3 Target Issues)

| Mode | Correct | Missed | Scanner False Alarms | Extra Valid Scanner Checks | Avg. Seconds |
| --- | ---: | ---: | ---: | ---: | ---: |
| `scanner_only` | 2 | 1 | 0 | 0 | 13.12s |
| `llm_only` | 3 | 0 | 0 | 0 | 3.82s |
| `llm_rag` | 3 | 0 | 0 | 0 | 10.94s |
| `hybrid` | 3 | 0 | 0 | 0 | 30.39s |

### Key Takeaways
- **Why combine scanners and an LLM (`hybrid`):** `scanner_only` missed `vuln_sg_db_port_open.yaml` (PostgreSQL port `5432` exposed to `0.0.0.0/0`), whereas `hybrid` detected it via the LLM (`10 / 10` total). Conversely, `llm_rag` non-deterministically missed `vuln_open_ssh.yaml` (SSH port `22`), whereas `hybrid` deterministically caught it via Checkov (`CKV_AWS_24`).
- **Speed vs. assurance trade-off:** `llm_only` was fastest (`3.86s` avg) and caught `10 / 10` target issues on this small test set, but provides no deterministic static verification (`Confirmed` badges), no verified AWS documentation citations, and omitted all 13 defense-in-depth checks (S3 logging/versioning, RDS monitoring/Multi-AZ/IAM auth, CloudFormation correctness). `hybrid` (`23.26s` avg) delivers deterministic scanner confirmation, gap detection on harder patterns, and verified AWS links.

---

## Screenshots

*(Drop screenshots into `docs/screenshots/` before final submission/viva.)*

- **Upload & Sample Selection:** `![Upload Screen](docs/screenshots/01-upload.png)`
- **Findings Table & Severity Counts:** `![Findings Table](docs/screenshots/02-findings.png)`
- **Expanded Finding Details with AWS Links:** `![Finding Details](docs/screenshots/03-details-aws-links.png)`
- **Remediation Diff, Validation & Before/After Summary:** `![Remediation Diff and Validation](docs/screenshots/04-diff-validation.png)`

---

## Limitations

- **Masked secrets in LLM modes:** Before any template is sent to the LLM, secret values are replaced with placeholders (`<REDACTED_SECRET_1>`). Because LLM-only and LLM-RAG modes see masked placeholders rather than raw secret strings, hard-coded password detection in pure LLM modes may behave differently than on unmasked text (in `hybrid` mode, `cfn-lint` rule `W2501` still detects hard-coded passwords deterministically on the local template).
- **Small evaluation dataset:** 11 templates (2 clean, 9 vulnerable) demonstrate core behaviors but cannot support statistical generalizations.
- **Static analysis only:** CloudGuard AI inspects a single CloudFormation template statically without live AWS account context, cross-stack exports, or runtime behavioral proof. A passing re-scan does not guarantee identical application behavior, so human diff review and explicit approval remain required before download.
- **Not built (out of scope):** Terraform, Kubernetes, authentication/login, live AWS scanning, CI/CD integration, chatbot, and resource graphs.
