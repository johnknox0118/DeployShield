# Graph Node and Edge Taxonomy (`srg-v1.0`)

## 1. Node Types (`GraphNodeType`)

| Node Type | Legacy UI Shape Mapping | Purpose |
| :--- | :--- | :--- |
| `PROJECT` | `file` | Root organization-scoped project anchor (`project:<uuid>`) |
| `SOURCE_REVISION` | `file` | Immutable source ZIP or Git revision (`source:<uuid>`) |
| `ASSET_CONTEXT` | `file` | Owner-declared business criticality & tier (`asset-context:<projectId>`) |
| `POTENTIAL_EXPOSURE` | `internet` | Published Compose port, Dockerfile `EXPOSE`, or external K8s Service (`exposure:...`) |
| `INGRESS` | `internet` | Kubernetes `Ingress` resource (`k8s-ingress:<name>`) |
| `SERVICE` | `service` | Kubernetes `Service` (`k8s-service:<name>`) |
| `DEPLOYMENT_WORKLOAD` | `container` | Dockerfile, Compose service, or K8s workload (`workload:...`) |
| `CONTAINER` | `container` | Container spec inside workload (`container:...`) |
| `CONTAINER_IMAGE` | `container` | Referenced base/application container image (`image:...`) |
| `PRIVILEGE_CONTEXT` | `identity` | `privileged: true`, explicit/implicit UID 0 root, host namespaces, added capabilities |
| `HOST_RESOURCE` | `database` | Mounted host path or Docker socket (`host-res:...`) |
| `NETWORK_BOUNDARY` | `service` | Declared Compose network membership (`network:...`) |
| `SECURITY_CONTROL` | `file` | Non-root/read-only/cap-drop hardening or K8s `NetworkPolicy` |
| `SOFTWARE_COMPONENT` | `dependency` | Inventory package from CycloneDX SBOM (`component:...`) |
| `VULNERABILITY` | `finding` | CVE / vulnerability finding with Phase 5 DCRS interval (`finding:<uuid>`) |
| `SECRET_FINDING` | `secret` | Redacted secret finding (`finding:<uuid>`) |
| `CONFIGURATION_FINDING` | `finding` | Static misconfiguration or policy finding (`finding:<uuid>`) |
| `UNKNOWN_CONTEXT` | `file` | Explicit anchor when selector resolution fails (`unknown:selector:<svc>`) |

## 2. Directed Edge Types (`GraphEdgeType`)

| Relationship Type | Default Traversable | Semantics |
| :--- | :---: | :--- |
| `EXPOSES_SERVICE` | Yes | External port or `LoadBalancer`/`NodePort` exposes service/workload |
| `ROUTES_TO` | Yes | Ingress backend or verified K8s selector match routes to workload |
| `POTENTIALLY_REACHABLE` | Yes | Dockerfile `EXPOSE` or non-guaranteed listener exposure (`POTENTIAL`) |
| `DEPENDS_ON` | Yes | Compose `depends_on`, container->image reference, or CycloneDX `ROOT_DEPENDS_ON` |
| `DECLARES` | Yes | Workload declares container specification |
| `HAS_PRIVILEGE_CONTEXT` | Yes | Container/workload executes under root, privileged, or host namespace context |
| `MOUNTS_RESOURCE` | Yes | Container declares host volume/socket mount |
| `AFFECTED_BY` | Yes | Package correlated to vulnerability finding (`EXACT_PURL` / name match) |
| `HAS_FINDING` | Yes | Workload manifest directly mapped to static rule finding |
| `AMBIGUOUS_ASSOCIATION` | Yes (flagged) | Multi-workload unattributed SBOM (`AMBIGUOUS`) or unresolved K8s selector (`UNKNOWN`, non-traversable) |
| `CONTAINS`, `ASSOCIATED_WITH`, `DECLARES_CONTROL`, `POTENTIALLY_MITIGATES`, `HAS_ASSET_CONTEXT` | Context / Conditional | Structural containment, hardening controls, and mitigation annotations |
