# ContractBench Results

- **Positive cases evaluated**: 16
- **Cases evaluated**: 17
- **Cases skipped (repo/ref unavailable)**: 0
- **Pre-fix Recall@5**: 15/16 (93.8%)
- **Pre-fix Top-1 hits**: 12/16
- **Post-fix cleared (structural hits)**: 15/15
- **False positives filtered by falsifier**: 1
- **Negative-control cases (falsifier-cleared)**: 1/1

| # | Case | Repo | Pre-fix Hit | Rank | Firing Oracle(s) | Total Cands | Falsified | Post-fix Cleared |
| :-: | :--- | :--- | :---: | :---: | :--- | :---: | :---: | :---: |
| 1 | `instructor-null-image-data` | `instructor` | **HIT** | 1 | `siblings` | 2 | 0 | YES (-1) |
| 2 | `litellm-cohere-env-asymmetry` | `litellm` | **HIT** | 1 | `claims, siblings` | 6 | 0 | YES (-1) |
| 3 | `pragent-provider-line-counts` | `pra` | **HIT** | 2 | `siblings` | 13 | 0 | YES (-3) |
| 4 | `pragent-fence-strip` | `pra` | **HIT** | 1 | `claims, parser_meta` | 9 | 0 | YES (-2) |
| 5 | `headroom-sse-separators` | `headroom` | **HIT** | 1 | `parser_meta` | 102 | 0 | YES (-1) |
| 6 | `deeptutor-footnote-markers` | `DeepTutor` | **HIT** | 3 | `claims, parser_meta` | 22 | 0 | YES (-1) |
| 7 | `haystack-pipeline-non-mapping` | `haystack` | **HIT** | 1 | `claims, parser_meta` | 24 | 0 | YES (-1) |
| 8 | `haystack-splitter-bounds` | `haystack` | **MISS (>5)** | 7 | `claims` | 25 | 0 | - (claims-only) |
| 9 | `mujoco-rollout-sequence` | `mujoco` | **HIT** | 1 | `contracts` | 18 | 0 | YES (-1) |
| 10 | `ha-omada-missing-key` | `home-assistant-core` | **HIT** | 1 | `contracts` | 6 | 0 | YES (-1) |
| 11 | `headroom-ws-reregister` | `headroom` | **HIT** | 2 | `claims, contracts` | 102 | 0 | YES (-1) |
| 12 | `testsprite-testlist-junit` | `testsprite-cli` | **HIT** | 1 | `siblings` | 2 | 0 | YES (-1) |
| 13 | `lightrag-path-nul` | `LightRAG` | **HIT** | 1 | `security_io` | 1 | 0 | YES (-1) |
| 14 | `openjarvis-skill-path-escape` | `OpenJarvis-skillpath` | **HIT** | 1 | `security_io` | 3 | 0 | YES (-3) |
| 15 | `dsh-market-cross-origin-headers` | `dsh-market` | **HIT** | 1 | `security_io` | 1 | 0 | YES (-1) |
| 16 | `chrome-devtools-wsheaders-log` | `chrome-devtools-mcp-wsheaders` | **HIT** | 1 | `security_io` | 3 | 0 | YES (-2) |
| 17 | `litellm-hf-api-base-compensated` | `litellm` | **NEG** | 1 | `claims, siblings` | 3 | 1 | n/a (falsifier dropped 1) |
