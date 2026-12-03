export const DEMO_SCAN_STAGES = [
  "Initialize",
  "Prepare target",
  "Analyze dependencies",
  "Vulnerability scan",
  "Configuration scan",
  "Secret scan",
  "SBOM generation",
  "Policy evaluation",
  "Risk analysis",
  "Report generation",
] as const;

export const BACKEND_SCAN_STAGES = [
  "Initialize",
  "Source verification",
  "Custom static rules",
  "Trivy filesystem scan",
  "Normalize & persist findings",
  "CycloneDX SBOM",
] as const;
