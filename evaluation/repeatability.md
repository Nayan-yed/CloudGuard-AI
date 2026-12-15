# Open SSH Repeatability Check (`samples/vuln_open_ssh.yaml`)

- **Model:** `gemini-3.5-flash-lite` (same model as the main Phase 5 evaluation)
- **Target:** `network_open_ssh` on `AppHostSecurityGroup` (using `evaluation/matching_rules.json`)
- **Pacing:** 5.0s delay between calls (6 LLM calls total, 0 `Not run`)

| Run | Mode | Result | Seconds |
| ---: | --- | --- | ---: |
| 1 | `llm_only` | Found | 14.00s |
| 2 | `llm_only` | Found | 20.29s |
| 3 | `llm_only` | Found | 5.80s |
| 1 | `llm_rag` | Found | 12.76s |
| 2 | `llm_rag` | Found | 6.29s |
| 3 | `llm_rag` | Found | 3.81s |

**Conclusion:** Because `llm_rag` detected the open SSH issue in 3 of 3 repeat runs (matching `llm_only`'s 3 of 3), the earlier `llm_rag` miss in the main single-run evaluation was a one-off non-deterministic omission rather than a consistent failure.
