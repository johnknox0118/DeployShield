# Phase 7 — Performance & Scalability Benchmark Report

Synthetic multi-tier scalability evaluation executed via [RemediationPerformanceBenchmarkTest.java](file:///c:/Users/HP/Desktop/final%20year%20project/backend/src/test/java/com/deployshield/remediation/RemediationPerformanceBenchmarkTest.java) after JIT warmup (`3` averaged iterations per tier). Artifact saved at [phase7_performance_results.json](file:///c:/Users/HP/Desktop/final%20year%20project/research-dataset/results/phase7_performance_results.json).

## Configuration Caps
- `MAX_CANDIDATE_ACTIONS = 60`
- `MAX_SIMULATIONS = 120`
- `MAX_TIME_MS = 2000 ms`

## Measured Results

| Findings | Candidate Actions | Avg Recommendation Gen (ms) | Avg Single Simulation (ms) | Avg Multi Simulation (ms) | Avg Bounded Optimization (ms) | Truncated at Cap? | Peak Heap Delta (MB) |
| :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `10` | `5` | `1.63` | `7.14` | `6.56` | `85.30` | `false` | `4.00` |
| `50` | `20` | `4.79` | `10.11` | `9.43` | `202.60` | `false` | `21.89` |
| `100` | `50` | `5.58` | `6.33` | `9.41` | `392.28` | `false` | `0.00` |
| `500` | `100` | `9.99` | `23.90` | `20.71` | `1125.29` | `true` | `99.43` |

## Findings
- Single- and multi-action isolated DCRS + JGraphT path simulations remain under **24 ms** even at `500` findings.
- Bounded greedy optimization remains strictly sub-1.2s at `500` findings / `100` candidate actions because `MAX_CANDIDATE_ACTIONS = 60` safely caps evaluation cost and reports `truncated = true`.
