#!/usr/bin/env node
/**
 * DeployShield Fail-Closed CI/CD Source & Artifact Gate Client (Phase 9 & Phase 10)
 *
 * Supports:
 * - `--mode source` (default, Phase 9 SOURCE_STAGE_ONLY)
 * - `--mode artifact` (Phase 10 ARTIFACT_DEPLOYMENT bound to digest + signature + provenance)
 *
 * Deterministic exit codes:
 *   0  -> PASS (eligible=true, VALID)
 *   10 -> BLOCK
 *   11 -> REVIEW_REQUIRED
 *   12 -> STALE / EXPIRED / INVALIDATED / CONTEXT MISMATCH / DISABLED
 *   13 -> Authentication or authorization failure (401/403)
 *   14 -> Pipeline/artifact execution or verification FAILED / CANCELLED
 *   15 -> Polling or execution timeout
 *   16 -> Service unreachable / 5xx / transport error
 *   17 -> Invalid configuration or malformed server response
 */

import fs from "node:fs";
import http from "node:http";
import https from "node:https";
import process from "node:process";

export const EXIT_CODES = {
  PASS: 0,
  BLOCK: 10,
  REVIEW_REQUIRED: 11,
  STALE_OR_INVALID: 12,
  AUTH_ERROR: 13,
  EXECUTION_FAILED: 14,
  TIMEOUT: 15,
  UNREACHABLE: 16,
  SCHEMA_OR_CONFIG_ERROR: 17,
};

const NON_TERMINAL_STATES = new Set([
  "RECEIVED",
  "VALIDATING",
  "SOURCE_INGESTION",
  "SCAN_QUEUED",
  "SCANNING",
  "SECURITY_ANALYSIS",
  "POLICY_EVALUATION",
]);

function parseArgs(argv) {
  const args = {};
  for (let i = 0; i < argv.length; i += 1) {
    const token = argv[i];
    if (!token.startsWith("--")) continue;
    const key = token.slice(2);
  if (key === "allow-insecure-local-http") {
      args.allowInsecureLocalHttp = true;
      continue;
    }
    if (key === "verify-signature") {
      args.verifySignature = true;
      continue;
    }
    if (key === "verify-provenance") {
      args.verifyProvenance = true;
      continue;
    }
    const next = argv[i + 1];
    if (next === undefined || next.startsWith("--")) {
      throw new ClientConfigError(`Missing value for flag --${key}`);
    }
    args[key] = next;
    i += 1;
  }
  return args;
}

class ClientConfigError extends Error {
  constructor(message, code = EXIT_CODES.SCHEMA_OR_CONFIG_ERROR) {
    super(message);
    this.exitCode = code;
  }
}

export function sanitizeOutput(text, secret) {
  let out = String(text ?? "");
  if (secret && secret.length > 6) {
    out = out.split(secret).join("[REDACTED_TOKEN]");
  }
  return out.replace(/dsp_m_dsc_[A-Za-z0-9_-]+/g, "dsp_m_[REDACTED]");
}

export function validateBaseUrl(rawUrl, allowInsecureLocalHttp = false) {
  let parsed;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new ClientConfigError(`Malformed --base-url: ${rawUrl}`);
  }
  if (parsed.username || parsed.password) {
    throw new ClientConfigError("Embedded credentials in --base-url are forbidden.");
  }
  const hostname = parsed.hostname.toLowerCase();
  const isLoopback = hostname === "localhost" || hostname === "127.0.0.1" || hostname === "::1" || hostname === "[::1]";
  if (parsed.protocol === "http:") {
    if (!allowInsecureLocalHttp || !isLoopback) {
      throw new ClientConfigError(
        "Refusing plaintext http:// to non-loopback host. HTTPS is mandatory for CI/CD gate enforcement.",
        EXIT_CODES.UNREACHABLE
      );
    }
  } else if (parsed.protocol !== "https:") {
    throw new ClientConfigError(`Unsupported protocol ${parsed.protocol}; expected https://.`);
  }
  return parsed.toString().replace(/\/+$/, "");
}

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

async function requestJson(urlString, options, timeoutMs, token) {
  const url = new URL(urlString);
  const lib = url.protocol === "https:" ? https : http;
  const bodyStr = options.body ? JSON.stringify(options.body) : null;

  return new Promise((resolve, reject) => {
    const req = lib.request(
      url,
      {
        method: options.method || "GET",
        timeout: timeoutMs,
        headers: {
          Accept: "application/json",
          Authorization: `Bearer ${token}`,
          ...(bodyStr ? { "Content-Type": "application/json", "Content-Length": Buffer.byteLength(bodyStr) } : {}),
        },
      },
      (res) => {
        const chunks = [];
        let total = 0;
        const maxBytes = 2 * 1024 * 1024;
        res.on("data", (chunk) => {
          total += chunk.length;
          if (total <= maxBytes) chunks.push(chunk);
        });
        res.on("end", () => {
          const text = Buffer.concat(chunks).toString("utf8");
          let json = null;
          if (text.trim()) {
            try {
              json = JSON.parse(text);
            } catch {
              json = null;
            }
          }
          resolve({ status: res.statusCode || 0, json, rawText: text });
        });
      }
    );

    req.on("timeout", () => {
      req.destroy(new ClientConfigError("HTTP request timed out waiting for DeployShield backend.", EXIT_CODES.TIMEOUT));
    });
    req.on("error", (err) => {
      if (err instanceof ClientConfigError) reject(err);
      else reject(new ClientConfigError(`Transport failure contacting DeployShield: ${err.message}`, EXIT_CODES.UNREACHABLE));
    });

    if (bodyStr) req.write(bodyStr);
    req.end();
  });
}

async function requestWithBackoff(urlString, options, { timeoutMs, maxRetries, token }) {
  let attempt = 0;
  while (true) {
    try {
      const resp = await requestJson(urlString, options, timeoutMs, token);
      if ((resp.status === 429 || resp.status >= 500) && attempt < maxRetries) {
        attempt += 1;
        await sleep(Math.min(5000, 350 * 2 ** (attempt - 1)));
        continue;
      }
      return resp;
    } catch (err) {
      if (attempt < maxRetries && (err.exitCode === EXIT_CODES.UNREACHABLE || err.exitCode === EXIT_CODES.TIMEOUT)) {
        attempt += 1;
        await sleep(Math.min(5000, 350 * 2 ** (attempt - 1)));
        continue;
      }
      throw err;
    }
  }
}

export function evaluateFinalGatePayload(gate, expectedContext) {
  if (!gate || typeof gate !== "object") {
    return { exitCode: EXIT_CODES.SCHEMA_OR_CONFIG_ERROR, reason: "Missing gate response object." };
  }
  const requiredFields = ["executionId", "authorizationScope", "executionStatus", "validityState"];
  for (const field of requiredFields) {
    if (typeof gate[field] !== "string" || !gate[field].trim()) {
      return { exitCode: EXIT_CODES.SCHEMA_OR_CONFIG_ERROR, reason: `Malformed gate response: missing '${field}'.` };
    }
  }
  if (typeof gate.continuationAllowed !== "boolean") {
    return { exitCode: EXIT_CODES.SCHEMA_OR_CONFIG_ERROR, reason: "Malformed gate response: continuationAllowed must be boolean." };
  }
  if (gate.authorizationScope !== "SOURCE_STAGE_ONLY") {
    return {
      exitCode: EXIT_CODES.SCHEMA_OR_CONFIG_ERROR,
      reason: `Unexpected authorizationScope '${gate.authorizationScope}'; expected SOURCE_STAGE_ONLY.`,
    };
  }
  if (expectedContext.commitSha && gate.commitSha && gate.commitSha.toLowerCase() !== expectedContext.commitSha.toLowerCase()) {
    return {
      exitCode: EXIT_CODES.STALE_OR_INVALID,
      reason: `Gate response commitSha '${gate.commitSha}' does not match pipeline commit '${expectedContext.commitSha}'.`,
    };
  }
  if (expectedContext.environment && gate.environment && gate.environment.toUpperCase() !== normalizeClientEnv(expectedContext.environment)) {
    return {
      exitCode: EXIT_CODES.STALE_OR_INVALID,
      reason: `Gate response environment '${gate.environment}' mismatches expected '${expectedContext.environment}'.`,
    };
  }

  if (gate.executionStatus === "TIMED_OUT") {
    return { exitCode: EXIT_CODES.TIMEOUT, reason: gate.denialReason || "Pipeline execution timed out." };
  }
  if (gate.executionStatus === "FAILED" || gate.executionStatus === "CANCELLED") {
    return { exitCode: EXIT_CODES.EXECUTION_FAILED, reason: gate.denialReason || `Execution status=${gate.executionStatus}` };
  }
  if (gate.sourceVerificationStatus !== "VERIFIED_COMMIT") {
    return {
      exitCode: EXIT_CODES.EXECUTION_FAILED,
      reason: `Unverified source (${gate.sourceVerificationStatus}); continuation denied.`,
    };
  }
  if (gate.decision === "BLOCK") {
    return { exitCode: EXIT_CODES.BLOCK, reason: gate.denialReason || "Policy gate returned BLOCK." };
  }
  if (gate.decision === "REVIEW_REQUIRED") {
    return { exitCode: EXIT_CODES.REVIEW_REQUIRED, reason: gate.denialReason || "Policy gate requires manual reviewer approval." };
  }
  if (gate.validityState !== "VALID") {
    return {
      exitCode: EXIT_CODES.STALE_OR_INVALID,
      reason: gate.denialReason || `Gate decision is no longer VALID (${gate.validityState}).`,
    };
  }
  if (gate.decision === "PASS" && gate.eligible === true && gate.continuationAllowed === true) {
    return { exitCode: EXIT_CODES.PASS, reason: "Authoritative PASS (SOURCE_STAGE_ONLY)." };
  }
  return {
    exitCode: EXIT_CODES.STALE_OR_INVALID,
    reason: gate.denialReason || "Gate continuation denied by fail-closed client verification.",
  };
}

function normalizeClientEnv(raw) {
  const upper = String(raw || "").trim().toUpperCase();
  if (upper === "DEV") return "DEVELOPMENT";
  if (upper === "TEST" || upper === "QA") return "TESTING";
  if (upper === "PROD") return "PRODUCTION";
  return upper;
}

export async function runCli(argv = process.argv.slice(2), env = process.env) {
  const token = env.DEPLOYSHIELD_MACHINE_TOKEN || "";
  try {
    const args = parseArgs(argv);
    if (!token || token.trim().length < 16) {
      throw new ClientConfigError("DEPLOYSHIELD_MACHINE_TOKEN environment variable is required.", EXIT_CODES.AUTH_ERROR);
    }
    const baseUrl = validateBaseUrl(args["base-url"] || env.DEPLOYSHIELD_BASE_URL || "", Boolean(args.allowInsecureLocalHttp));
    const mode = (args.mode || "source").toLowerCase();
    if (mode === "artifact") {
      return await runArtifactGateFlow(args, env, baseUrl, token);
    }
    const repository = args.repository || env.GITHUB_REPOSITORY || "";
    const gitRef = args["git-ref"] || env.GITHUB_REF || "";
    const commitSha = args["commit-sha"] || env.GITHUB_SHA || "";
    const environment = args.environment || env.DEPLOYSHIELD_ENVIRONMENT || "Production";
    const providerRunId = args["provider-run-id"] || env.GITHUB_RUN_ID || "";
    const providerRunAttempt = Number.parseInt(args["provider-run-attempt"] || env.GITHUB_RUN_ATTEMPT || "1", 10) || 1;
    const idempotencyKey = args["idempotency-key"] || (providerRunId ? `ci-${providerRunId}-${providerRunAttempt}-${commitSha}` : `ci-${commitSha}-${environment}`);

    if (!repository || !gitRef || !commitSha) {
      throw new ClientConfigError("Required flags: --repository, --git-ref, --commit-sha (and --base-url).");
    }

    const requestTimeoutMs = Number.parseInt(args["request-timeout-ms"] || "15000", 10) || 15000;
    const maxWaitSeconds = Number.parseInt(args["max-wait-seconds"] || "300", 10) || 300;
    const pollIntervalMs = Number.parseInt(args["poll-interval-ms"] || "1500", 10) || 1500;
    const maxRetries = Number.parseInt(args["max-retries"] || "2", 10) || 2;
    const jsonOutPath = args["json-out"] || "";

    const triggerUrl = `${baseUrl}/api/v1/ci/pipelines/trigger`;
    const triggerResp = await requestWithBackoff(
      triggerUrl,
      {
        method: "POST",
        body: {
          repository,
          gitRef,
          commitSha,
          providerRunId: providerRunId || null,
          providerRunAttempt,
          environment,
          idempotencyKey,
        },
      },
      { timeoutMs: requestTimeoutMs, maxRetries, token }
    );

    if (triggerResp.status === 401 || triggerResp.status === 403) {
      throw new ClientConfigError(
        `Authentication/authorization rejected (${triggerResp.status}): ${triggerResp.json?.message || "Invalid/revoked credential"}`,
        EXIT_CODES.AUTH_ERROR
      );
    }
    if (triggerResp.status >= 500 || triggerResp.status === 0) {
      throw new ClientConfigError(`DeployShield server unavailable (${triggerResp.status}).`, EXIT_CODES.UNREACHABLE);
    }
    if (triggerResp.status < 200 || triggerResp.status >= 300 || !triggerResp.json?.id) {
      throw new ClientConfigError(
        `Pipeline trigger rejected (${triggerResp.status}): ${triggerResp.json?.message || "Unexpected trigger error"}`,
        triggerResp.status === 409 ? EXIT_CODES.STALE_OR_INVALID : EXIT_CODES.SCHEMA_OR_CONFIG_ERROR
      );
    }

    const executionId = triggerResp.json.id;
    let currentExec = triggerResp.json;
    const deadlineMs = Date.now() + maxWaitSeconds * 1000;

    while (NON_TERMINAL_STATES.has(currentExec.status)) {
      if (Date.now() > deadlineMs) {
        throw new ClientConfigError(
          `Timed out waiting ${maxWaitSeconds}s for DeployShield execution ${executionId} to complete.`,
          EXIT_CODES.TIMEOUT
        );
      }
      await sleep(pollIntervalMs);
      const pollResp = await requestWithBackoff(
        `${baseUrl}/api/v1/ci/pipelines/${encodeURIComponent(executionId)}`,
        { method: "GET" },
        { timeoutMs: requestTimeoutMs, maxRetries, token }
      );
      if (pollResp.status === 401 || pollResp.status === 403) {
        throw new ClientConfigError("Credential revoked or rejected during execution polling.", EXIT_CODES.AUTH_ERROR);
      }
      if (pollResp.status >= 500) {
        throw new ClientConfigError(`DeployShield unreachable while polling (${pollResp.status}).`, EXIT_CODES.UNREACHABLE);
      }
      if (pollResp.status < 200 || pollResp.status >= 300 || !pollResp.json?.status) {
        throw new ClientConfigError("Malformed polling response from DeployShield.", EXIT_CODES.SCHEMA_OR_CONFIG_ERROR);
      }
      currentExec = pollResp.json;
    }

    // Mandatory authoritative pre-continuation revalidation step
    const revalResp = await requestWithBackoff(
      `${baseUrl}/api/v1/ci/pipelines/${encodeURIComponent(executionId)}/revalidate`,
      {
        method: "POST",
        body: { repository, gitRef, commitSha, environment },
      },
      { timeoutMs: requestTimeoutMs, maxRetries, token }
    );
    if (revalResp.status === 401 || revalResp.status === 403) {
      throw new ClientConfigError("Credential rejected during final gate revalidation.", EXIT_CODES.AUTH_ERROR);
    }
    if (revalResp.status >= 500) {
      throw new ClientConfigError(`DeployShield server error during gate revalidation (${revalResp.status}).`, EXIT_CODES.UNREACHABLE);
    }
    if (revalResp.status < 200 || revalResp.status >= 300) {
      throw new ClientConfigError(
        `Gate revalidation failed (${revalResp.status}): ${revalResp.json?.message || "Invalid response"}`,
        EXIT_CODES.SCHEMA_OR_CONFIG_ERROR
      );
    }

    const evaluation = evaluateFinalGatePayload(revalResp.json, { commitSha, environment });
    if (jsonOutPath) {
      fs.writeFileSync(jsonOutPath, JSON.stringify({ ...revalResp.json, clientExitCode: evaluation.exitCode }, null, 2), "utf8");
    }

    const summary = {
      executionId,
      decision: revalResp.json?.decision ?? null,
      continuationAllowed: Boolean(revalResp.json?.continuationAllowed),
      authorizationScope: revalResp.json?.authorizationScope ?? "SOURCE_STAGE_ONLY",
      validityState: revalResp.json?.validityState ?? "NONE",
      exitCode: evaluation.exitCode,
      reason: evaluation.reason,
    };
    console.log(sanitizeOutput(JSON.stringify(summary), token));
    return evaluation.exitCode;
  } catch (err) {
    const code = err instanceof ClientConfigError ? err.exitCode : EXIT_CODES.SCHEMA_OR_CONFIG_ERROR;
    console.error(sanitizeOutput(`DeployShield CI Gate Error [${code}]: ${err.message}`, token));
    return code;
  }
}

async function runArtifactGateFlow(args, env, baseUrl, token) {
  const executionId = args["execution-id"] || "";
  const imageRef = args["image-ref"] || "";
  const environment = args.environment || env.DEPLOYSHIELD_ENVIRONMENT || "Production";
  const clusterId = args["cluster-id"] || null;
  const namespaceName = args.namespace || null;
  const jsonOutPath = args["json-out"] || "";
  const requestTimeoutMs = Number.parseInt(args["request-timeout-ms"] || "15000", 10) || 15000;
  const maxWaitSeconds = Number.parseInt(args["max-wait-seconds"] || "300", 10) || 300;
  const pollIntervalMs = Number.parseInt(args["poll-interval-ms"] || "1500", 10) || 1500;
  const maxRetries = Number.parseInt(args["max-retries"] || "2", 10) || 2;

  if (!executionId || !imageRef) {
    throw new ClientConfigError("Artifact gate mode requires --execution-id and --image-ref.");
  }

  const regResp = await requestWithBackoff(
    `${baseUrl}/api/v1/ci/pipelines/${encodeURIComponent(executionId)}/artifacts`,
    {
      method: "POST",
      body: {
        imageReference: imageRef,
        registryId: args["registry-id"] || null,
        sourceCommitSha: args["commit-sha"] || env.GITHUB_SHA || null,
        sourceRepoUrl: args.repository || env.GITHUB_REPOSITORY || null,
      },
    },
    { timeoutMs: requestTimeoutMs, maxRetries, token }
  );
  if (regResp.status === 401 || regResp.status === 403) {
    throw new ClientConfigError("Artifact registration rejected.", EXIT_CODES.AUTH_ERROR);
  }
  if (regResp.status >= 500 || regResp.status === 0) {
    throw new ClientConfigError(`DeployShield unreachable (${regResp.status}).`, EXIT_CODES.UNREACHABLE);
  }
  if (regResp.status < 200 || regResp.status >= 300 || !regResp.json?.id) {
    throw new ClientConfigError(`Artifact registration failed (${regResp.status}): ${regResp.json?.message || ""}`, EXIT_CODES.SCHEMA_OR_CONFIG_ERROR);
  }

  const artifactId = regResp.json.id;
  const scanStart = await requestWithBackoff(
    `${baseUrl}/api/v1/ci/artifacts/${encodeURIComponent(artifactId)}/scan`,
    { method: "POST", body: {} },
    { timeoutMs: requestTimeoutMs, maxRetries, token }
  );
  if (scanStart.status < 200 || scanStart.status >= 300) {
    throw new ClientConfigError(`Artifact scan start failed (${scanStart.status}).`, EXIT_CODES.EXECUTION_FAILED);
  }

  const deadlineMs = Date.now() + maxWaitSeconds * 1000;
  let scanStatus = scanStart.json?.status || "QUEUED";
  while (["QUEUED", "ACQUIRING", "VERIFYING", "SCANNING", "ANALYZING"].includes(scanStatus)) {
    if (Date.now() > deadlineMs) {
      throw new ClientConfigError("Timed out waiting for container artifact scan.", EXIT_CODES.TIMEOUT);
    }
    await sleep(pollIntervalMs);
    const poll = await requestWithBackoff(
      `${baseUrl}/api/v1/ci/artifacts/${encodeURIComponent(artifactId)}`,
      { method: "GET" },
      { timeoutMs: requestTimeoutMs, maxRetries, token }
    );
    if (poll.status >= 500) {
      throw new ClientConfigError("Server unavailable polling artifact scan.", EXIT_CODES.UNREACHABLE);
    }
    scanStatus = poll.json?.scans?.[0]?.status || "FAILED";
  }
  if (scanStatus !== "COMPLETED") {
    throw new ClientConfigError(`Artifact scan did not complete cleanly (status=${scanStatus}).`, EXIT_CODES.EXECUTION_FAILED);
  }

  if (args.verifySignature) {
    await requestWithBackoff(
      `${baseUrl}/api/v1/ci/artifacts/${encodeURIComponent(artifactId)}/verify-signature`,
      { method: "POST", body: {} },
      { timeoutMs: requestTimeoutMs, maxRetries, token }
    );
  }
  if (args.verifyProvenance) {
    await requestWithBackoff(
      `${baseUrl}/api/v1/ci/artifacts/${encodeURIComponent(artifactId)}/verify-provenance`,
      { method: "POST", body: {} },
      { timeoutMs: requestTimeoutMs, maxRetries, token }
    );
  }

  const gateResp = await requestWithBackoff(
    `${baseUrl}/api/v1/ci/artifacts/${encodeURIComponent(artifactId)}/gate`,
    {
      method: "POST",
      body: { environment, clusterId, namespaceName },
    },
    { timeoutMs: requestTimeoutMs, maxRetries, token }
  );
  if (gateResp.status < 200 || gateResp.status >= 300 || !gateResp.json?.decision) {
    throw new ClientConfigError("Malformed ARTIFACT_DEPLOYMENT gate evaluation response.", EXIT_CODES.SCHEMA_OR_CONFIG_ERROR);
  }
  const auth = gateResp.json;
  if (auth.authorizationScope !== "ARTIFACT_DEPLOYMENT") {
    throw new ClientConfigError(`Unexpected scope '${auth.authorizationScope}' for artifact gate.`, EXIT_CODES.SCHEMA_OR_CONFIG_ERROR);
  }

  let exitCode = EXIT_CODES.BLOCK;
  if (auth.validityStatus && auth.validityStatus !== "VALID") {
    exitCode = EXIT_CODES.STALE_OR_INVALID;
  } else if (auth.decision === "PASS" && auth.eligible === true) {
    exitCode = EXIT_CODES.PASS;
  } else if (auth.decision === "REVIEW_REQUIRED") {
    exitCode = EXIT_CODES.REVIEW_REQUIRED;
  }

  if (jsonOutPath) {
    fs.writeFileSync(jsonOutPath, JSON.stringify({ ...auth, clientExitCode: exitCode }, null, 2), "utf8");
  }
  console.log(sanitizeOutput(JSON.stringify({
    artifactId,
    manifestDigest: auth.manifestDigest,
    authorizationScope: auth.authorizationScope,
    decision: auth.decision,
    eligible: auth.eligible,
    validityStatus: auth.validityStatus,
    exitCode,
  }), token));
  return exitCode;
}

const isMain = process.argv[1] && import.meta.url.endsWith(process.argv[1].replace(/\\/g, "/").split("/").pop());
if (isMain) {
  runCli().then((code) => process.exit(code));
}
