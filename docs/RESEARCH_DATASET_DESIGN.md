# Research Dataset Design (Phase 4)

## Location & Separation

`research-dataset/` contains a standalone, reproducible academic evaluation schema and controlled dataset completely isolated from live tenant PostgreSQL scans and live NVD/EPSS/KEV/OSV caches:

- [research-dataset/README.md](../research-dataset/README.md)
- [research-dataset/schema.sql](../research-dataset/schema.sql)
- [research-dataset/synthetic_dataset.json](../research-dataset/synthetic_dataset.json)

## Separation Guarantees

- Every record carries explicit provenance `record_origin = "SYNTHETIC_CONTROLLED"` (enforced by SQL `CHECK` constraint in `schema.sql`).
- Live production Flyway migrations (`V1`–`V4`) never import or seed synthetic research records into `vulnerability_metadata` or `kev_catalog_entries`.
- Scenarios cover Maven vulnerable dependency detection (`test-projects/maven-supplychain`), cross-ecosystem collision avoidance (`test-projects/cross-ecosystem-collision`), cyclic/incomplete dependency graphs (`test-projects/incomplete-sbom-and-cycles`), and revision upgrade comparison (`test-projects/comparison-rev1` vs `comparison-rev2`).
