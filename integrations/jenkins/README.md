# Jenkins Declarative Pipeline Source Gate (`TEMPLATE_AVAILABLE`)

> Status: **TEMPLATE_AVAILABLE** — Reuses `integrations/ci-client/deployshield-gate.mjs` and DeployShield's `/api/v1/ci/**` bearer contract. Live Jenkins controller execution requires an external Jenkins instance with Node 24.

Bind the machine token using Jenkins Credentials Binding (`Secret text`) named `deployshield-machine-token`.
