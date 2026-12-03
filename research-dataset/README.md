# DeployShield Research Dataset (Controlled Academic Evaluation Set)

> [!IMPORTANT]
> **Strict Isolation Notice:** Records in this directory are deterministic synthetic/controlled evaluation records (`record_origin = "SYNTHETIC_CONTROLLED"`) created exclusively for reproducible DevSecOps benchmarking, ablation studies, and supply-chain pipeline evaluation. They are **never** ingested into live production scans or mixed with live NVD, FIRST EPSS, CISA KEV, or OSV provider caches.

## Objectives

1. Support reproducible comparison across container vulnerability detection, dependency reachability, EPSS/KEV enrichment states (`AVAILABLE`, `NOT_LISTED`, `UNAVAILABLE`, `STALE`), and scan revision diffs.
2. Provide deterministic ground-truth test vectors for Phases 4–7 without relying on mutable external feeds or paid data sources.

## Contents

- `schema.sql`: Standalone relational schema for offline research evaluation exports (`research_samples`, `research_finding_vectors`, `research_sbom_vectors`).
- `synthetic_dataset.json`: Controlled baseline dataset containing labeled fixture scenarios (Maven/npm supply chain, cross-ecosystem collision, incomplete/cyclic SBOMs, revision comparison pairs).
