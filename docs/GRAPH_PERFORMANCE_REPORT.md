# Phase 6 Security Graph Performance Benchmark Report

## 1. Synthetic Scale Benchmark (`GraphPerformanceBenchmarkTest`)

Measured across 3 repeated iterations per scale tier (`MAX_DEPTH = 7`, `MAX_PATHS = 50`, `MAX_TIME_MS = 1500 ms`), persisted to [research-dataset/results/phase6_performance_results.json](../research-dataset/results/phase6_performance_results.json):

| Synthetic Scale Tier | Directed Edges | Median Construction (ms) | Median Path Traversal (ms) | Paths Returned | Bounded |
| :---: | :---: | :---: | :---: | :---: | :---: |
| `100` nodes | `125` | `4.21 ms` | `10.29 ms` | `25` | Yes |
| `500` nodes | `605` | `9.28 ms` | `5.31 ms` | `25` | Yes |
| `1,000` nodes | `1,205` | `7.32 ms` | `5.06 ms` | `25` | Yes |
| `5,000` nodes | `6,005` | `27.55 ms` | `11.80 ms` | `25` | Yes |

## 2. Live PostgreSQL + Spring Boot HTTP Endpoint Latencies

Measured over 5 sequential authenticated requests against live Spring Boot (`:8080`) backed by PostgreSQL 16.16 (`deployshield` DB after Phase 3–6 Playwright E2E persistence):

- `GET /api/v1/security-graph/analytics`: **`8.01 ms`** avg
- `GET /api/v1/risk/analytics`: **`6.67 ms`** avg
- `GET /api/v1/projects`: **`5.86 ms`** avg
