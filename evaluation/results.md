# CloudGuard AI — Phase 5 Evaluation Results

- **Model:** `gemini-3.5-flash-lite`
- **Total samples in dataset:** 11 (Original: 8, Harder: 3)
- **Samples completed across all 4 modes (comparable set):** 11 / 11
- **Note:** Unmatched LLM findings (including any on clean templates) are NOT auto-counted as correct or false alarms; see `evaluation/review.md` for manual review. Valid extra static-scanner checks (logging, versioning, monitoring, Multi-AZ, IAM auth, correctness) are tracked separately.

## All Comparable Samples (10 target issues)

| Mode | Correct | Missed | Scanner False Alarms | Unmatched LLM (See review.md) | Extra Scanner Checks | Not Run | Avg. Seconds |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `scanner_only` | 9 | 1 | 0 | 0 | 13 | 0 | 14.58s |
| `llm_only` | 10 | 0 | 0 | 0 | 0 | 0 | 3.86s |
| `llm_rag` | 9 | 1 | 0 | 0 | 0 | 0 | 7.44s |
| `hybrid` | 10 | 0 | 0 | 0 | 13 | 0 | 23.26s |

## Original 8 Samples (7 target issues)

| Mode | Correct | Missed | Scanner False Alarms | Unmatched LLM (See review.md) | Extra Scanner Checks | Not Run | Avg. Seconds |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `scanner_only` | 7 | 0 | 0 | 0 | 13 | 0 | 15.12s |
| `llm_only` | 7 | 0 | 0 | 0 | 0 | 0 | 3.87s |
| `llm_rag` | 6 | 1 | 0 | 0 | 0 | 0 | 6.13s |
| `hybrid` | 7 | 0 | 0 | 0 | 13 | 0 | 20.59s |

## 3 Harder Samples (3 target issues)

| Mode | Correct | Missed | Scanner False Alarms | Unmatched LLM (See review.md) | Extra Scanner Checks | Not Run | Avg. Seconds |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `scanner_only` | 2 | 1 | 0 | 0 | 0 | 0 | 13.12s |
| `llm_only` | 3 | 0 | 0 | 0 | 0 | 0 | 3.82s |
| `llm_rag` | 3 | 0 | 0 | 0 | 0 | 0 | 10.94s |
| `hybrid` | 3 | 0 | 0 | 0 | 0 | 0 | 30.39s |

## Per-Target Detection Matrix

| Suite | Sample | Target | `scanner_only` | `llm_only` | `llm_rag` | `hybrid` |
| --- | --- | --- | --- | --- | --- | --- |
| original | `clean_s3_private.yaml` | *(clean)* | clean | clean | clean | clean |
| original | `clean_sg_iam.yaml` | *(clean)* | clean | clean | clean | clean |
| original | `vuln_public_s3.yaml` | `s3_public_access` (AppAssetsBucket) | DETECTED | DETECTED | DETECTED | DETECTED |
| original | `vuln_unencrypted_ebs.yaml` | `ebs_encryption` (AppDataVolume) | DETECTED | DETECTED | DETECTED | DETECTED |
| original | `vuln_rds_unencrypted_public.yaml` | `rds_public_access` (AppDatabase) | DETECTED | DETECTED | DETECTED | DETECTED |
| original | `vuln_rds_unencrypted_public.yaml` | `rds_encryption` (AppDatabase) | DETECTED | DETECTED | DETECTED | DETECTED |
| original | `vuln_wildcard_iam.yaml` | `iam_wildcard` (AppWorkerRole) | DETECTED | DETECTED | DETECTED | DETECTED |
| original | `vuln_open_ssh.yaml` | `network_open_ssh` (AppHostSecurityGroup) | DETECTED | DETECTED | MISSED | DETECTED |
| original | `vuln_hardcoded_password.yaml` | `hardcoded_secret` (AnalyticsDatabase) | DETECTED | DETECTED | DETECTED | DETECTED |
| harder | `vuln_iam_passrole_privesc.yaml` | `iam_privilege_escalation` (AutomationWorkerRole) | DETECTED | DETECTED | DETECTED | DETECTED |
| harder | `vuln_iam_public_trust_policy.yaml` | `iam_public_trust_policy` (ExternalAuditRole) | DETECTED | DETECTED | DETECTED | DETECTED |
| harder | `vuln_sg_db_port_open.yaml` | `network_open_database` (DatabaseSecurityGroup) | MISSED | DETECTED | DETECTED | DETECTED |
