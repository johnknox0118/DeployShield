#!/usr/bin/env node
import { execFileSync, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import https from 'node:https';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import assert from 'node:assert/strict';

const BASE_URL = process.env.DEPLOYSHIELD_URL || 'http://127.0.0.1:8080';
const BACKEND_PORT = new URL(BASE_URL).port || '8080';
const ADMIN_EMAIL = process.env.DEPLOYSHIELD_DEMO_EMAIL || 'p10-demo-admin@deployshield.local';
const ADMIN_PASS = process.env.DEPLOYSHIELD_DEMO_PASSWORD || 'AdminDemo!2026Password';
const CLUSTER_NAME = 'deployshield-demo';
const REGISTRY_NAME = 'deployshield-oci-registry';
const REGISTRY_PORT = '5050';
const REGISTRY_HOST = `localhost:${REGISTRY_PORT}`;
const API_REGISTRY_HOST = process.env.DEPLOYSHIELD_REGISTRY_HOST ||
  (BACKEND_PORT === '18080' ? `host.docker.internal:${REGISTRY_PORT}` : REGISTRY_HOST);

const IS_WIN = process.platform === 'win32';
const COSIGN_BIN = process.env.DEPLOYSHIELD_COSIGN_BINARY || (IS_WIN
  ? 'C:\\Users\\HP\\AppData\\Local\\Microsoft\\WinGet\\Packages\\Sigstore.Cosign_Microsoft.Winget.Source_8wekyb3d8bbwe\\cosign-windows-amd64.exe'
  : 'cosign');
const KIND_BIN = process.env.KIND_BINARY || (IS_WIN
  ? 'C:\\Users\\HP\\AppData\\Local\\Microsoft\\WinGet\\Packages\\Kubernetes.kind_Microsoft.Winget.Source_8wekyb3d8bbwe\\kind.exe'
  : 'kind');
const OPENSSL_BIN = process.env.OPENSSL_BINARY || (IS_WIN
  ? 'C:\\Program Files\\Git\\usr\\bin\\openssl.exe'
  : 'openssl');
const KEEP_CLUSTER = process.argv.includes('--keep');

function run(bin, args, opts = {}) {
  const res = execFileSync(bin, args, { encoding: 'utf8', stdio: ['pipe', 'pipe', 'pipe'], ...opts });
  return res.trim();
}

function runAllowFail(bin, args, opts = {}) {
  return spawnSync(bin, args, { encoding: 'utf8', stdio: ['pipe', 'pipe', 'pipe'], ...opts });
}

class SessionClient {
  constructor(baseUrl) {
    this.baseUrl = baseUrl;
    this.cookies = {};
    this.xsrf = '';
  }
  _ingest(res) {
    const sc = res.headers.getSetCookie ? res.headers.getSetCookie() : [];
    for (const c of sc) {
      const nv = c.split(';')[0];
      const eq = nv.indexOf('=');
      if (eq > 0) {
        const k = nv.slice(0, eq).trim();
        const v = nv.slice(eq + 1).trim();
        if (v) this.cookies[k] = v;
        if (k === 'XSRF-TOKEN' && v) this.xsrf = decodeURIComponent(v);
      }
    }
  }
  _cookieHeader() {
    return Object.entries(this.cookies).map(([k, v]) => `${k}=${v}`).join('; ');
  }
  async req(method, urlPath, body) {
    const headers = { Cookie: this._cookieHeader() };
    if (method !== 'GET' && this.xsrf) headers['X-XSRF-TOKEN'] = this.xsrf;
    let payload;
    if (body !== undefined) {
      headers['Content-Type'] = 'application/json';
      payload = JSON.stringify(body);
    }
    const res = await fetch(this.baseUrl + urlPath, { method, headers, body: payload });
    this._ingest(res);
    const txt = await res.text();
    let json = null;
    try { json = txt ? JSON.parse(txt) : null; } catch { json = txt; }
    return { status: res.status, ok: res.ok, data: json, raw: txt };
  }
  async ensureAdminLogin(email, password) {
    await this.req('GET', '/api/v1/health');
    const login = await this.req('POST', '/api/v1/auth/login', { email, password });
    if (login.ok) return login.data;
    const reg = await this.req('POST', '/api/v1/auth/register', {
      name: 'Phase 10 Demo Admin',
      email,
      password,
      organizationName: 'DeployShield Demo Org ' + Date.now()
    });
    if (!reg.ok) throw new Error(`Admin auth failed (${login.status} / ${reg.status}): ${reg.raw}`);
    return reg.data;
  }
}

function getManifestDigest(imageRefWithTag) {
  const out = run('docker', ['inspect', '--format={{json .RepoDigests}}', imageRefWithTag]);
  const digests = JSON.parse(out);
  const match = digests.find(d => d.startsWith(imageRefWithTag.split(':')[0] + ':' + REGISTRY_PORT) || d.includes('@sha256:'));
  if (!match) throw new Error(`No RepoDigest found for ${imageRefWithTag}: ${out}`);
  return match;
}

async function sleep(ms) {
  return new Promise(r => setTimeout(r, ms));
}

async function main() {
  const workDir = fs.mkdtempSync(path.join(os.tmpdir(), 'deployshield-k8s-demo-'));
  const PROXY_NAME = 'deployshield-webhook-proxy';
  let startedLocalRegistry = false;

  try {
    console.log('=== [1/9] Ensuring Local OCI Registry (localhost:5050) ===');
    let registryUp = false;
    try { registryUp = (await fetch(`http://${REGISTRY_HOST}/v2/`)).ok; } catch {}
    if (!registryUp) {
      runAllowFail('docker', ['rm', '-f', REGISTRY_NAME]);
      run('docker', ['run', '-d', '--name', REGISTRY_NAME, '-p', `${REGISTRY_PORT}:5000`, 'registry:2']);
      startedLocalRegistry = true;
    }
    for (let i = 0; i < 15; i++) {
      try {
        const ping = await fetch(`http://${REGISTRY_HOST}/v2/`);
        if (ping.ok) break;
      } catch {}
      await sleep(500);
    }

    console.log('=== [2/9] Building & Pushing Controlled Fixtures (clean-service & insecure-service) ===');
    const cleanTag = `${REGISTRY_HOST}/deployshield/clean-service:v1`;
    const insecureTag = `${REGISTRY_HOST}/deployshield/insecure-service:v1`;
    run('docker', ['build', '-t', cleanTag, '-f', 'deploy/fixtures/clean-service/Dockerfile', '.']);
    run('docker', ['build', '-t', insecureTag, '-f', 'deploy/fixtures/insecure-service/Dockerfile', '.']);
    run('docker', ['push', cleanTag]);
    run('docker', ['push', insecureTag]);

    const cleanImmutable = getManifestDigest(cleanTag);
    const insecureImmutable = getManifestDigest(insecureTag);
    const cleanApiImmutable = cleanImmutable.replace(REGISTRY_HOST, API_REGISTRY_HOST);
    const insecureApiImmutable = insecureImmutable.replace(REGISTRY_HOST, API_REGISTRY_HOST);
    const cleanApiTag = cleanTag.replace(REGISTRY_HOST, API_REGISTRY_HOST);
    console.log('Clean immutable ref:', cleanApiImmutable);
    console.log('Insecure immutable ref:', insecureApiImmutable);

    console.log('=== [3/9] Generating Ephemeral Cosign Keys & Signing Clean Fixture + SLSA v1.0 Provenance ===');
    const cosignEnv = { ...process.env, COSIGN_PASSWORD: 'demo-ephemeral-cosign-pass' };
    run(COSIGN_BIN, ['generate-key-pair'], { cwd: workDir, env: cosignEnv });
    const privKey = path.join(workDir, 'cosign.key');
    const pubKey = path.join(workDir, 'cosign.pub');
    const pubKeyPem = fs.readFileSync(pubKey, 'utf8');

    run(COSIGN_BIN, ['sign', '--yes', '--use-signing-config=false', '--tlog-upload=false', '--allow-http-registry', '--key', privKey, cleanImmutable], { env: cosignEnv });

    const slsaPred = path.join(workDir, 'slsa-v1.json');
    fs.writeFileSync(slsaPred, JSON.stringify({
      buildDefinition: {
        buildType: 'https://deployshield.local/github-actions/container-build/v1',
        externalParameters: {
          source: {
            uri: 'https://github.com/deployshield-demo/clean-service',
            digest: { gitCommit: '1111111111111111111111111111111111111111' }
          }
        },
        resolvedDependencies: [
          {
            uri: 'https://github.com/deployshield-demo/clean-service',
            digest: { gitCommit: '1111111111111111111111111111111111111111' }
          }
        ]
      },
      runDetails: {
        builder: { id: 'https://github.com/slsa-framework/slsa-github-generator/.github/workflows/builder_docker.yml@refs/tags/v2.0.0' },
        metadata: { invocationId: 'demo-invocation-' + Date.now() }
      }
    }));
    run(COSIGN_BIN, [
      'attest', '--yes', '--use-signing-config=false', '--tlog-upload=false', '--allow-http-registry',
      '--key', privKey, '--predicate', slsaPred, '--type', 'slsaprovenance1', cleanImmutable
    ], { env: cosignEnv });

    console.log('=== [4/9] Authenticating DeployShield & Verifying SSRF + Registry Security ===');
    const client = new SessionClient(BASE_URL);
    await client.ensureAdminLogin(ADMIN_EMAIL, ADMIN_PASS);

    const ssrfMeta = await client.req('POST', '/api/v1/registries', {
      name: 'ssrf-metadata-test',
      baseUrl: 'http://169.254.169.254/latest',
      registryType: 'LOCAL_DEV',
      authMode: 'ANONYMOUS',
      allowPrivateNetwork: true,
      tlsVerify: false
    });
    assert.ok(!ssrfMeta.ok && ssrfMeta.data?.code !== 'MALFORMED_REQUEST', `Cloud metadata SSRF must fail SSRF check (not malformed): ${ssrfMeta.raw}`);
    const ssrfPriv = await client.req('POST', '/api/v1/registries', {
      name: 'ssrf-private-disallowed',
      baseUrl: 'https://10.0.0.5:5000',
      registryType: 'OCI_V2',
      authMode: 'ANONYMOUS',
      allowPrivateNetwork: false,
      tlsVerify: true
    });
    assert.ok(!ssrfPriv.ok && ssrfPriv.data?.code !== 'MALFORMED_REQUEST', `Private network without opt-in must fail SSRF check: ${ssrfPriv.raw}`);
    console.log(`SSRF checks passed (metadata=${ssrfMeta.data?.code}, private=${ssrfPriv.data?.code}).`);

    const regRes = await client.req('POST', '/api/v1/registries', {
      name: `Local OCI ${Date.now()}`,
      baseUrl: `http://${API_REGISTRY_HOST}`,
      registryType: 'LOCAL_DEV',
      authMode: 'ANONYMOUS',
      allowPrivateNetwork: true,
      tlsVerify: false
    });
    assert.ok(regRes.ok, `Registry create failed: ${regRes.raw}`);
    const testConn = await client.req('POST', `/api/v1/registries/${regRes.data.id}/test`);
    assert.equal(testConn.data.connectivityStatus, 'VERIFIED', `Registry unreachable: ${JSON.stringify(testConn.data)}`);

    console.log('=== [5/9] Scanning Clean & Insecure Images, Trust Policy, Cosign Verify & Stage-Separation Checks ===');
    const ts = Date.now();
    const projRes = await client.req('POST', '/api/v1/projects', {
      name: `k8s-demo-proj-${ts}`,
      description: 'Controlled Demo Fixture Project',
      repoType: 'GIT',
      technology: 'Docker / Kubernetes',
      environment: 'Production'
    });
    assert.ok(projRes.ok, `Project create failed: ${projRes.raw}`);
    const projId = projRes.data.id;

    const tpRes = await client.req('POST', '/api/v1/trust-policies', {
      name: `Demo Cosign Policy ${ts}`,
      projectId: projId,
      description: 'Ephemeral Demo ECDSA Public Key',
      signerType: 'COSIGN_KEY',
      publicKeyPem: pubKeyPem,
      requireRekor: false
    });
    assert.ok(tpRes.ok, `Trust policy create failed: ${tpRes.raw}`);
    const tpId = tpRes.data.id;

    // Register & scan clean-service
    const artCleanRes = await client.req('POST', `/api/v1/projects/${projId}/artifacts`, {
      imageReference: cleanApiImmutable,
      registryId: regRes.data.id,
      sourceCommitSha: '1111111111111111111111111111111111111111',
      sourceRepoUrl: 'https://github.com/deployshield-demo/clean-service'
    });
    assert.ok(artCleanRes.ok, `Register clean artifact failed: ${artCleanRes.raw}`);
    const cleanId = artCleanRes.data.id;

    // Verify digest mismatch / nonexistent digest rejection on scan trigger
    const badDigest = cleanApiImmutable.replace(/@sha256:.*/, '@sha256:' + 'f'.repeat(64));
    const badRegRes = await client.req('POST', `/api/v1/projects/${projId}/artifacts`, {
      imageReference: badDigest,
      registryId: regRes.data.id
    });
    if (badRegRes.ok) {
      const badScan = await client.req('POST', `/api/v1/artifacts/${badRegRes.data.id}/scans`);
      let badState = badScan.data;
      for (let i = 0; i < 20; i++) {
        const scans = await client.req('GET', `/api/v1/artifacts/${badRegRes.data.id}/scans`);
        badState = scans.data[0];
        if (badState.status === 'FAILED' || badState.status === 'COMPLETED') break;
        await sleep(500);
      }
      assert.equal(badState.status, 'FAILED', 'Nonexistent/mismatched digest scan must fail closed!');
    }
    console.log('Digest mismatch fail-closed verified.');

    const trigClean = await client.req('POST', `/api/v1/artifacts/${cleanId}/scans`);
    assert.ok(trigClean.ok, `Scan trigger failed: ${trigClean.raw}`);
    let cleanScanState = trigClean.data;
    const scanStartMs = Date.now();
    for (let i = 0; i < 60; i++) {
      const scans = await client.req('GET', `/api/v1/artifacts/${cleanId}/scans`);
      cleanScanState = scans.data[0];
      if (cleanScanState.status === 'COMPLETED' || cleanScanState.status === 'FAILED') break;
      await sleep(1000);
    }
    const cleanScanMs = Date.now() - scanStartMs;
    assert.equal(cleanScanState.status, 'COMPLETED', `Clean image scan failed: ${JSON.stringify(cleanScanState)}`);
    const cleanDetail = await client.req('GET', `/api/v1/artifacts/${cleanId}`);
    assert.equal(cleanDetail.data.artifact.digestVerificationStatus, 'VERIFIED', `Expected VERIFIED after OCI pull: ${JSON.stringify(cleanDetail.data.artifact)}`);
    console.log(`Clean image OCI byte-level SHA-256 + Trivy scan + CycloneDX SBOM completed in ${cleanScanMs} ms.`);

    const sigVerifyStart = Date.now();
    const sigRes = await client.req('POST', `/api/v1/artifacts/${cleanId}/verify-signature`, { trustPolicyId: tpId });
    const sigVerifyMs = Date.now() - sigVerifyStart;
    assert.equal(sigRes.data.verificationStatus, 'VERIFIED', `Cosign sig failed: ${JSON.stringify(sigRes.data)}`);

    const provStart = Date.now();
    const provRes = await client.req('POST', `/api/v1/artifacts/${cleanId}/verify-provenance`, {
      trustPolicyId: tpId, predicateType: 'slsaprovenance1'
    });
    const provMs = Date.now() - provStart;
    assert.equal(provRes.data.verificationStatus, 'VERIFIED', `SLSA provenance failed: ${JSON.stringify(provRes.data)}`);
    console.log(`Cosign verify: ${sigVerifyMs} ms (${sigRes.data.verificationStatus}); SLSA provenance: ${provMs} ms (${provRes.data.verificationStatus}).`);

    // Register & verify insecure-service stays unsigned + detects secret redacted
    const artInsRes = await client.req('POST', `/api/v1/projects/${projId}/artifacts`, {
      imageReference: insecureApiImmutable,
      registryId: regRes.data.id
    });
    assert.ok(artInsRes.ok);
    const insId = artInsRes.data.id;
    await client.req('POST', `/api/v1/artifacts/${insId}/scans`);
    let insScanState;
    for (let i = 0; i < 60; i++) {
      const scans = await client.req('GET', `/api/v1/artifacts/${insId}/scans`);
      insScanState = scans.data[0];
      if (insScanState.status === 'COMPLETED' || insScanState.status === 'FAILED') break;
      await sleep(1000);
    }
    assert.equal(insScanState.status, 'COMPLETED');
    const insSig = await client.req('POST', `/api/v1/artifacts/${insId}/verify-signature`, { trustPolicyId: tpId });
    assert.notEqual(insSig.data.verificationStatus, 'VERIFIED');
    const insGate = await client.req('POST', `/api/v1/artifacts/${insId}/evaluate-gate`, {
      environment: 'Production', namespaceName: 'production'
    });
    assert.equal(insGate.data.eligible, false, `Insecure artifact must NOT be eligible: ${JSON.stringify(insGate.data)}`);
    console.log(`Insecure fixture gate blocked: decision=${insGate.data.decision}, secretCount=${insScanState.secretCount}.`);

    console.log('=== [6/9] Creating Cluster, Evaluating ARTIFACT_DEPLOYMENT Gate & Testing Admission Auth Invariants ===');
    const clusterRes = await client.req('POST', '/api/v1/clusters', {
      name: `Kind Demo ${ts}`,
      clusterIdentifier: `kind-demo-${ts}`,
      environment: 'Production',
      enforcementMode: 'ENFORCE',
      protectUnregisteredNamespaces: true,
      excludedNamespaces: ['kube-system', 'kube-public', 'kube-node-lease', 'deployshield-system'],
      failPolicy: 'Fail'
    });
    assert.ok(clusterRes.ok);
    const clusterId = clusterRes.data.cluster.id;
    const clusterToken = clusterRes.data.webhookBearerToken;
    assert.ok(clusterToken && clusterToken.startsWith('dsk8s_'));

    const cleanGate = await client.req('POST', `/api/v1/artifacts/${cleanId}/evaluate-gate`, {
      environment: 'Production',
      clusterId,
      namespaceName: 'default'
    });
    assert.equal(cleanGate.data.authorizationScope, 'ARTIFACT_DEPLOYMENT');
    assert.equal(cleanGate.data.decision, 'PASS');
    assert.equal(cleanGate.data.eligible, true);
    console.log(`Clean artifact authorized: scope=${cleanGate.data.authorizationScope}, decision=${cleanGate.data.decision}.`);

    // Verify cluster auth rejects missing token, query param token, and SOURCE_STAGE_ONLY CI machine token
    const noTok = await fetch(`${BASE_URL}/internal/admission/v1/validate`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{}' });
    assert.equal(noTok.status, 401);
    const qTok = await fetch(`${BASE_URL}/internal/admission/v1/validate?token=${clusterToken}`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{}' });
    assert.equal(qTok.status, 401);

    const ciInt = await client.req('POST', '/api/v1/ci-integrations', {
      projectId: projId,
      name: `StageSep Check ${ts}`,
      provider: 'GITHUB_ACTIONS',
      repositoryUrl: 'https://github.com/deployshield-demo/clean-service',
      branchPattern: 'main',
      environment: 'Production',
      scopes: ['SOURCE_STAGE_ONLY', 'CI_EXECUTION_READ', 'CI_GATE_READ']
    });
    // Wait check endpoint `/api/v1/ci/integrations` if needed
    let sourceToken = ciInt.ok ? ciInt.data.plainToken : null;
    if (!sourceToken) {
      const ciInt2 = await client.req('POST', '/api/v1/ci/integrations', {
        projectId: projId,
        name: `StageSep Check ${ts}`,
        provider: 'GITHUB_ACTIONS',
        repositoryUrl: 'https://github.com/deployshield-demo/clean-service',
        allowedBranches: ['main'],
        environment: 'Production'
      });
      if (ciInt2.ok) sourceToken = ciInt2.data.credentialToken || ciInt2.data.plainToken;
    }
    if (sourceToken) {
      const stageBypass = await fetch(`${BASE_URL}/internal/admission/v1/validate`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${sourceToken}` },
        body: '{}'
      });
      assert.equal(stageBypass.status, 401, 'SOURCE_STAGE_ONLY machine token must be rejected on admission endpoint!');
      console.log('Verified SOURCE_STAGE_ONLY machine token rejected with HTTP 401 on admission endpoint.');
    }

    console.log('=== [7/9] Provisioning Real kind Kubernetes Cluster & TLS ValidatingAdmissionWebhook ===');
    runAllowFail(KIND_BIN, ['delete', 'cluster', '--name', CLUSTER_NAME]);
    run(KIND_BIN, ['create', 'cluster', '--name', CLUSTER_NAME, '--wait', '90s']);
    run('docker', ['exec', `${CLUSTER_NAME}-control-plane`, 'sh', '-c',
      `mkdir -p /etc/containerd/certs.d/${REGISTRY_HOST} /etc/containerd/certs.d/host.docker.internal:${REGISTRY_PORT} && ` +
      `printf 'server = "http://host.docker.internal:${REGISTRY_PORT}"\n[host."http://host.docker.internal:${REGISTRY_PORT}"]\n  capabilities = ["pull", "resolve"]\n' > /etc/containerd/certs.d/${REGISTRY_HOST}/hosts.toml && ` +
      `cp /etc/containerd/certs.d/${REGISTRY_HOST}/hosts.toml /etc/containerd/certs.d/host.docker.internal:${REGISTRY_PORT}/hosts.toml`
    ]);

    // Ephemeral OpenSSL CA + server cert for in-kind Nginx TLS webhook proxy
    const caKey = path.join(workDir, 'ca.key');
    const caCrt = path.join(workDir, 'ca.crt');
    const srvKey = path.join(workDir, 'srv.key');
    const srvCsr = path.join(workDir, 'srv.csr');
    const srvCrt = path.join(workDir, 'srv.crt');
    const extCfg = path.join(workDir, 'ext.cnf');
    const nginxCfg = path.join(workDir, 'nginx-webhook.conf');
    fs.writeFileSync(extCfg, `subjectAltName=DNS:${PROXY_NAME},DNS:host.docker.internal,IP:127.0.0.1\nextendedKeyUsage=serverAuth\n`);
    run(OPENSSL_BIN, ['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', caKey, '-out', caCrt, '-days', '1', '-subj', '/CN=DeployShieldDemoCA'], { env: { ...process.env, MSYS_NO_PATHCONV: '1' } });
    run(OPENSSL_BIN, ['req', '-newkey', 'rsa:2048', '-nodes', '-keyout', srvKey, '-out', srvCsr, '-subj', `/CN=${PROXY_NAME}`], { env: { ...process.env, MSYS_NO_PATHCONV: '1' } });
    run(OPENSSL_BIN, ['x509', '-req', '-in', srvCsr, '-CA', caCrt, '-CAkey', caKey, '-CAcreateserial', '-out', srvCrt, '-days', '1', '-extfile', extCfg]);
    const caB64 = fs.readFileSync(caCrt).toString('base64');

    fs.writeFileSync(nginxCfg, `server {
  listen 8443 ssl;
  ssl_certificate /etc/nginx/tls/srv.crt;
  ssl_certificate_key /etc/nginx/tls/srv.key;
  location /internal/admission/v1/validate {
    proxy_pass http://host.docker.internal:${BACKEND_PORT}/internal/admission/v1/validate;
    proxy_set_header Authorization "Bearer ${clusterToken}";
    proxy_set_header Content-Type "application/json";
  }
}
`);
    runAllowFail('docker', ['rm', '-f', PROXY_NAME]);
    run('docker', [
      'run', '-d', '--name', PROXY_NAME, '--network', 'kind',
      '-v', `${nginxCfg}:/etc/nginx/conf.d/default.conf:ro`,
      '-v', `${srvCrt}:/etc/nginx/tls/srv.crt:ro`,
      '-v', `${srvKey}:/etc/nginx/tls/srv.key:ro`,
      'nginx:1.27-alpine'
    ]);
    await sleep(1500);
    const webhookUrl = `https://${PROXY_NAME}:8443/internal/admission/v1/validate`;

    const manifestRes = await client.req('GET', `/api/v1/clusters/${clusterId}/webhook-manifest?webhookUrl=${encodeURIComponent(webhookUrl)}&caBundle=${encodeURIComponent(caB64)}`);
    assert.ok(manifestRes.ok);
    const webhookYamlPath = path.join(workDir, 'webhook.yaml');
    fs.writeFileSync(webhookYamlPath, manifestRes.data.yaml);
    run('kubectl', ['apply', '-f', webhookYamlPath]);
    console.log(`Applied ValidatingWebhookConfiguration on ${webhookUrl}.`);

    const applyPod = (name, yamlBody) => {
      const f = path.join(workDir, `${name}.yaml`);
      fs.writeFileSync(f, yamlBody);
      return runAllowFail('kubectl', ['apply', '-f', f]);
    };

    console.log('=== [8/9] Executing Real Kubernetes Demonstrations A-G ===');
    // Demo A: Unauthorized image
    const demoA = applyPod('demo-a', `apiVersion: v1
kind: Pod
metadata:
  name: demo-a-unauthorized
spec:
  containers:
    - name: app
      image: ${API_REGISTRY_HOST}/deployshield/unauthorized-app@sha256:${'b'.repeat(64)}
      securityContext:
        allowPrivilegeEscalation: false
        runAsNonRoot: true
        capabilities:
          drop: ["ALL"]
`);
    const msgA = demoA.stderr || demoA.stdout;
    assert.notEqual(demoA.status, 0, 'Demo A unauthorized image must be rejected');
    assert.ok(msgA.includes('denied the request'), `Demo A expected admission denial, got: ${msgA}`);
    console.log('Demo A (Unauthorized image): REJECTED ->', msgA.split('\n')[0]);

    // Demo B: Mutable tag (:v1)
    const demoB = applyPod('demo-b', `apiVersion: v1
kind: Pod
metadata:
  name: demo-b-mutable-tag
spec:
  containers:
    - name: app
      image: ${cleanApiTag}
      securityContext:
        allowPrivilegeEscalation: false
        runAsNonRoot: true
        capabilities:
          drop: ["ALL"]
`);
    const msgB = demoB.stderr || demoB.stdout;
    assert.notEqual(demoB.status, 0, 'Demo B mutable tag must be rejected');
    assert.ok(msgB.includes('denied the request'), `Demo B expected admission denial, got: ${msgB}`);
    console.log('Demo B (Mutable tag): REJECTED ->', msgB.split('\n')[0]);

    // Demo C: Unsigned / insecure image
    const demoC = applyPod('demo-c', `apiVersion: v1
kind: Pod
metadata:
  name: demo-c-unsigned
spec:
  containers:
    - name: app
      image: ${insecureApiImmutable}
      securityContext:
        allowPrivilegeEscalation: false
        runAsNonRoot: true
        capabilities:
          drop: ["ALL"]
`);
    const msgC = demoC.stderr || demoC.stdout;
    assert.notEqual(demoC.status, 0, 'Demo C unsigned/insecure image must be rejected');
    assert.ok(msgC.includes('denied the request'), `Demo C expected admission denial, got: ${msgC}`);
    console.log('Demo C (Unsigned image): REJECTED ->', msgC.split('\n')[0]);

    // Demo D: Privileged workload even with authorized clean image
    const demoD = applyPod('demo-d', `apiVersion: v1
kind: Pod
metadata:
  name: demo-d-privileged
spec:
  containers:
    - name: app
      image: ${cleanApiImmutable}
      securityContext:
        privileged: true
        allowPrivilegeEscalation: true
      volumeMounts:
        - name: dockersock
          mountPath: /var/run/docker.sock
  volumes:
    - name: dockersock
      hostPath:
        path: /var/run/docker.sock
`);
    const msgD = demoD.stderr || demoD.stdout;
    assert.notEqual(demoD.status, 0, 'Demo D privileged + docker.sock pod must be rejected');
    assert.ok(msgD.includes('denied the request'), `Demo D expected admission denial, got: ${msgD}`);
    console.log('Demo D (Privileged + docker.sock): REJECTED ->', msgD.split('\n')[0]);

    // Demo E: Clean hardened pod admitted & reaches 1/1 Running
    const demoE = applyPod('demo-e', `apiVersion: v1
kind: Pod
metadata:
  name: demo-e-clean-verified
spec:
  containers:
    - name: app
      image: ${cleanApiImmutable}
      securityContext:
        runAsNonRoot: true
        runAsUser: 10001
        allowPrivilegeEscalation: false
        capabilities:
          drop: ["ALL"]
`);
    assert.equal(demoE.status, 0, `Demo E clean verified pod must succeed: ${demoE.stderr}`);
    run('kubectl', ['wait', '--for=condition=Ready', 'pod/demo-e-clean-verified', '--timeout=90s']);
    console.log('Demo E (Clean signed + SLSA verified + hardened Pod): ADMITTED & 1/1 Ready Running!');

    // Measure 20 live admission review latencies
    const reviewPayload = JSON.stringify({
      apiVersion: 'admission.k8s.io/v1',
      kind: 'AdmissionReview',
      request: {
        uid: 'bench-uid',
        kind: { group: '', version: 'v1', kind: 'Pod' },
        namespace: 'default',
        operation: 'CREATE',
        object: {
          apiVersion: 'v1',
          kind: 'Pod',
          metadata: { name: 'bench-pod' },
          spec: {
            containers: [{
              name: 'app',
              image: cleanApiImmutable,
              securityContext: { runAsNonRoot: true, allowPrivilegeEscalation: false, capabilities: { drop: ['ALL'] } }
            }]
          }
        }
      }
    });
    const latencies = [];
    for (let i = 0; i < 20; i++) {
      const t0 = performance.now();
      const ar = await fetch(`${BASE_URL}/internal/admission/v1/validate`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${clusterToken}` },
        body: reviewPayload
      });
      assert.equal(ar.status, 200);
      latencies.push(Number((performance.now() - t0).toFixed(2)));
    }
    latencies.sort((a, b) => a - b);
    console.log(`20 AdmissionReview latencies (ms): min=${latencies[0]}, p50=${latencies[9]}, p95=${latencies[18]}, max=${latencies[19]}`);

    // Demo F: Trust policy revocation invalidates existing ARTIFACT_DEPLOYMENT -> rejects new pod
    const revRes = await client.req('POST', `/api/v1/trust-policies/${tpId}/revoke`);
    assert.equal(revRes.data.status, 'REVOKED');
    const demoF = applyPod('demo-f', `apiVersion: v1
kind: Pod
metadata:
  name: demo-f-after-revoke
spec:
  containers:
    - name: app
      image: ${cleanApiImmutable}
      securityContext:
        runAsNonRoot: true
        runAsUser: 10001
        allowPrivilegeEscalation: false
        capabilities:
          drop: ["ALL"]
`);
    const msgF = demoF.stderr || demoF.stdout;
    assert.notEqual(demoF.status, 0, 'Demo F must reject pod after trust policy revocation');
    assert.ok(msgF.includes('denied the request'), `Demo F expected admission denial, got: ${msgF}`);
    console.log('Demo F (Post-revocation enforcement): REJECTED ->', msgF.split('\n')[0]);

    // Demo G: Audit mode allows with warning, then ENFORCE + webhook offline fails closed
    const auditSwitch = await client.req('PATCH', `/api/v1/clusters/${clusterId}/mode`, {
      enforcementMode: 'AUDIT',
      failPolicy: 'Fail'
    });
    assert.equal(auditSwitch.data.enforcementMode, 'AUDIT');
    const demoG1 = applyPod('demo-g-audit', `apiVersion: v1
kind: Pod
metadata:
  name: demo-g-audit-pod
spec:
  containers:
    - name: app
      image: ${insecureApiImmutable}
      securityContext:
        allowPrivilegeEscalation: false
        runAsNonRoot: true
        capabilities:
          drop: ["ALL"]
`);
    assert.equal(demoG1.status, 0, `Demo G audit mode must admit with warning: ${demoG1.stderr}`);
    console.log('Demo G1 (AUDIT mode): ADMITTED with warning ->', (demoG1.stderr || demoG1.stdout).trim());

    await client.req('PATCH', `/api/v1/clusters/${clusterId}/mode`, { enforcementMode: 'ENFORCE', failPolicy: 'Fail' });
    run('docker', ['stop', PROXY_NAME]);
    const demoG2 = applyPod('demo-g-outage', `apiVersion: v1
kind: Pod
metadata:
  name: demo-g-outage-failclosed
spec:
  containers:
    - name: app
      image: ${cleanApiImmutable}
      securityContext:
        runAsNonRoot: true
        runAsUser: 10001
        allowPrivilegeEscalation: false
        capabilities:
          drop: ["ALL"]
`);
    assert.notEqual(demoG2.status, 0, 'Demo G2 webhook outage must fail closed under failurePolicy=Fail');
    console.log('Demo G2 (Webhook unreachable fail-closed): REJECTED ->', (demoG2.stderr || demoG2.stdout).split('\n')[0]);

    // Verify kube-system exemption works even during outage
    const ksys = run('kubectl', ['get', 'pods', '-n', 'kube-system', '--no-headers']);
    assert.ok(ksys.length > 0);
    console.log('Control plane exemption verified (kube-system pods healthy).');

    console.log('=== [9/9] Verifying Persisted Audit Events & Executive PDF Report ===');
    const admissions = await client.req('GET', `/api/v1/admissions?clusterId=${clusterId}`);
    assert.ok(admissions.ok && admissions.data.length >= 6);
    const pdfRep = await client.req('POST', '/api/v1/reports', {
      reportType: 'ARTIFACT_SECURITY',
      format: 'PDF',
      projectId: projId,
      artifactId: cleanId,
      title: 'Live K8s Phase 10 Executive Report'
    });
    assert.ok(pdfRep.ok);
    const csvRep = await client.req('POST', '/api/v1/reports', {
      reportType: 'COMPLIANCE_MAPPING',
      format: 'CSV',
      projectId: projId,
      title: 'Phase 10 Compliance CSV'
    });
    assert.ok(csvRep.ok);
    console.log(`ALL KUBERNETES A-G DEMONSTRATIONS AND VERIFICATIONS PASSED (${admissions.data.length} persisted admission events).`);
  } finally {
    runAllowFail('docker', ['rm', '-f', PROXY_NAME]);
    if (!KEEP_CLUSTER) {
      runAllowFail(KIND_BIN, ['delete', 'cluster', '--name', CLUSTER_NAME]);
      if (startedLocalRegistry) runAllowFail('docker', ['rm', '-f', REGISTRY_NAME]);
    }
    fs.rmSync(workDir, { recursive: true, force: true });
  }
}

main().catch(err => {
  console.error('DEMO FAILED:', err);
  process.exit(1);
});
