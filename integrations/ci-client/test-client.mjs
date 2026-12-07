import assert from "node:assert/strict";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import fs from "node:fs";
import { EXIT_CODES, evaluateFinalGatePayload, runCli, sanitizeOutput, validateBaseUrl } from "./deployshield-gate.mjs";

const SAMPLE_TOKEN = "dsp_m_dsc_0123456789abcdef_SuperSecretTokenEntropyValue12345";
const COMMIT_A = "a1b2c3d4e5f60718293a4b5c6d7e8f9012345678";

function startMockServer(handler) {
  return new Promise((resolve) => {
    const server = http.createServer((req, res) => {
      const chunks = [];
      req.on("data", (c) => chunks.push(c));
      req.on("end", () => {
        const bodyStr = Buffer.concat(chunks).toString("utf8");
        const body = bodyStr ? JSON.parse(bodyStr) : null;
        handler(req, body, res);
      });
    });
    server.listen(0, "127.0.0.1", () => {
      const addr = server.address();
      resolve({ server, baseUrl: `http://127.0.0.1:${addr.port}` });
    });
  });
}

async function runTests() {
  // 1. Protocol & Secret Sanitization checks
  assert.throws(() => validateBaseUrl("http://ci.example.com", false), /HTTPS is mandatory/);
  assert.doesNotThrow(() => validateBaseUrl("http://127.0.0.1:8080", true));
  assert.doesNotThrow(() => validateBaseUrl("https://ci.example.com", false));
  const sanitized = sanitizeOutput(`Token failed: ${SAMPLE_TOKEN}`, SAMPLE_TOKEN);
  assert(!sanitized.includes(SAMPLE_TOKEN), "Plaintext token must be redacted from logs");
  assert(!sanitized.includes("SuperSecretToken"), "Secret suffix must be redacted");

  // 2. Deterministic gate payload evaluation matrix
  const baseGate = {
    executionId: "exec-1",
    authorizationScope: "SOURCE_STAGE_ONLY",
    executionStatus: "COMPLETED",
    sourceVerificationStatus: "VERIFIED_COMMIT",
    commitSha: COMMIT_A,
    environment: "PRODUCTION",
    validityState: "VALID",
  };
  assert.equal(evaluateFinalGatePayload({ ...baseGate, decision: "PASS", eligible: true, continuationAllowed: true }, { commitSha: COMMIT_A, environment: "Production" }).exitCode, EXIT_CODES.PASS);
  assert.equal(evaluateFinalGatePayload({ ...baseGate, decision: "BLOCK", eligible: false, continuationAllowed: false }, { commitSha: COMMIT_A }).exitCode, EXIT_CODES.BLOCK);
  assert.equal(evaluateFinalGatePayload({ ...baseGate, decision: "REVIEW_REQUIRED", eligible: false, continuationAllowed: false }, { commitSha: COMMIT_A }).exitCode, EXIT_CODES.REVIEW_REQUIRED);
  assert.equal(evaluateFinalGatePayload({ ...baseGate, decision: "PASS", eligible: false, continuationAllowed: false, validityState: "STALE" }, { commitSha: COMMIT_A }).exitCode, EXIT_CODES.STALE_OR_INVALID);
  assert.equal(evaluateFinalGatePayload({ ...baseGate, sourceVerificationStatus: "UNVERIFIED_ARCHIVE", decision: "PASS", eligible: true, continuationAllowed: true }, { commitSha: COMMIT_A }).exitCode, EXIT_CODES.EXECUTION_FAILED);
  assert.equal(evaluateFinalGatePayload({ ...baseGate, authorizationScope: "CLUSTER_DEPLOY", decision: "PASS", eligible: true, continuationAllowed: true }, {}).exitCode, EXIT_CODES.SCHEMA_OR_CONFIG_ERROR);

  // 3. Full mock HTTP lifecycle: PASS -> JSON artifact -> BLOCK -> REVIEW_REQUIRED -> 401 -> 500
  const tmpOut = path.join(os.tmpdir(), `ds-gate-out-${Date.now()}.json`);
  const scenarioState = { mode: "PASS" };
  const { server, baseUrl } = await startMockServer((req, body, res) => {
    if (req.headers.authorization !== `Bearer ${SAMPLE_TOKEN}`) {
      res.writeHead(401, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ code: "UNAUTHORIZED", message: "Revoked credential" }));
      return;
    }
    if (scenarioState.mode === "SERVER_DOWN") {
      res.writeHead(503, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ message: "Unavailable" }));
      return;
    }
    if (req.url === "/api/v1/ci/pipelines/trigger") {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ id: "exec-99", status: "SCANNING" }));
      return;
    }
    if (req.url === "/api/v1/ci/pipelines/exec-99") {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ id: "exec-99", status: "COMPLETED" }));
      return;
    }
    if (req.url === "/api/v1/ci/pipelines/exec-99/revalidate") {
      res.writeHead(200, { "Content-Type": "application/json" });
      const decision = scenarioState.mode;
      const allow = decision === "PASS";
      res.end(
        JSON.stringify({
          ...baseGate,
          executionId: "exec-99",
          decision,
          eligible: allow,
          continuationAllowed: allow,
          denialReason: allow ? null : `Denied under ${decision}`,
        })
      );
      return;
    }
    res.writeHead(404);
    res.end();
  });

  try {
    const commonArgs = [
      "--base-url", baseUrl,
      "--allow-insecure-local-http",
      "--repository", "org/service",
      "--git-ref", "refs/heads/main",
      "--commit-sha", COMMIT_A,
      "--environment", "Production",
      "--poll-interval-ms", "10",
      "--max-retries", "0",
      "--json-out", tmpOut,
    ];

    scenarioState.mode = "PASS";
    assert.equal(await runCli(commonArgs, { DEPLOYSHIELD_MACHINE_TOKEN: SAMPLE_TOKEN }), EXIT_CODES.PASS);
    const written = JSON.parse(fs.readFileSync(tmpOut, "utf8"));
    assert.equal(written.authorizationScope, "SOURCE_STAGE_ONLY");
    assert.equal(written.continuationAllowed, true);

    scenarioState.mode = "BLOCK";
    assert.equal(await runCli(commonArgs, { DEPLOYSHIELD_MACHINE_TOKEN: SAMPLE_TOKEN }), EXIT_CODES.BLOCK);

    scenarioState.mode = "REVIEW_REQUIRED";
    assert.equal(await runCli(commonArgs, { DEPLOYSHIELD_MACHINE_TOKEN: SAMPLE_TOKEN }), EXIT_CODES.REVIEW_REQUIRED);

    assert.equal(await runCli(commonArgs, { DEPLOYSHIELD_MACHINE_TOKEN: "dsp_m_dsc_invalid_token_value_12345" }), EXIT_CODES.AUTH_ERROR);

    scenarioState.mode = "SERVER_DOWN";
    assert.equal(await runCli(commonArgs, { DEPLOYSHIELD_MACHINE_TOKEN: SAMPLE_TOKEN }), EXIT_CODES.UNREACHABLE);

    // 4. Artifact mode (ARTIFACT_DEPLOYMENT) end-to-end lifecycle test
    const artState = { decision: "PASS", validity: "VALID", scope: "ARTIFACT_DEPLOYMENT" };
    const { server: artServer, baseUrl: artUrl } = await startMockServer((req, body, res) => {
      if (req.headers.authorization !== `Bearer ${SAMPLE_TOKEN}`) {
        res.writeHead(401, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ message: "Unauthorized" }));
        return;
      }
      if (req.url === "/api/v1/ci/pipelines/exec-1/artifacts") {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ id: "art-1", requestedRef: body.imageReference }));
        return;
      }
      if (req.url === "/api/v1/ci/artifacts/art-1/scan") {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ id: "scan-1", status: "COMPLETED" }));
        return;
      }
      if (req.url.includes("/verify-signature")) {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ verificationStatus: "VERIFIED" }));
        return;
      }
      if (req.url.includes("/verify-provenance")) {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ verificationStatus: "VERIFIED" }));
        return;
      }
      if (req.url === "/api/v1/ci/artifacts/art-1/gate") {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({
          id: "auth-1",
          manifestDigest: "sha256:" + "a".repeat(64),
          authorizationScope: artState.scope,
          decision: artState.decision,
          eligible: artState.decision === "PASS",
          validityStatus: artState.validity,
        }));
        return;
      }
      res.writeHead(404);
      res.end();
    });
    try {
      const artArgs = [
        "--mode", "artifact",
        "--base-url", artUrl,
        "--allow-insecure-local-http",
        "--execution-id", "exec-1",
        "--image-ref", "ghcr.io/org/app@sha256:" + "a".repeat(64),
        "--environment", "Production",
        "--verify-signature",
        "--verify-provenance",
        "--poll-interval-ms", "10",
        "--max-retries", "0",
      ];
      assert.equal(await runCli(artArgs, { DEPLOYSHIELD_MACHINE_TOKEN: SAMPLE_TOKEN }), EXIT_CODES.PASS);
      artState.decision = "BLOCK";
      assert.equal(await runCli(artArgs, { DEPLOYSHIELD_MACHINE_TOKEN: SAMPLE_TOKEN }), EXIT_CODES.BLOCK);
      artState.decision = "PASS";
      artState.validity = "STALE";
      assert.equal(await runCli(artArgs, { DEPLOYSHIELD_MACHINE_TOKEN: SAMPLE_TOKEN }), EXIT_CODES.STALE_OR_INVALID);
      artState.validity = "VALID";
      artState.scope = "SOURCE_STAGE_ONLY";
      assert.equal(await runCli(artArgs, { DEPLOYSHIELD_MACHINE_TOKEN: SAMPLE_TOKEN }), EXIT_CODES.SCHEMA_OR_CONFIG_ERROR);
    } finally {
      artServer.close();
    }
  } finally {
    if (fs.existsSync(tmpOut)) fs.unlinkSync(tmpOut);
    server.close();
  }

  console.log("All ci-client deterministic fail-closed tests passed!");
}

runTests().catch((err) => {
  console.error(err);
  process.exit(1);
});
