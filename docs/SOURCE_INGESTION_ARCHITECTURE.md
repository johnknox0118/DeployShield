# DeployShield Source Ingestion Architecture (Phase 2)

## 1. Overview

Phase 2 introduces two controlled, non-executing source intake channels for projects:
1. **ZIP Archive Upload** (`POST /api/v1/projects/{projectId}/uploads`, multipart field `file`)
2. **Public HTTPS Git Repository Import** (`POST /api/v1/projects/{projectId}/repository`, JSON `{ repositoryUrl }`)

Both channels normalize accepted source trees into managed per-organization storage and execute the **Static Source File Inventory** (`SourceInventoryService`) to classify files for Phase 3 scanners without ever executing uploaded code, building Dockerfiles, or mounting a Docker socket.

## 2. ZIP Ingestion Pipeline (`ZipSourceIngestionService`)

1. Authenticate user and verify organization ownership (`@projectAccess.canAccess`) and role (`Developer`, `Security Analyst`, or `Administrator`).
2. Acquire bounded concurrency slot (`SourceStorageService.acquireImportSlot`).
3. Create `ProjectSource` (`type = ZIP`, `lifecycleState = PROCESSING`, contract `status = RECEIVED`).
4. Stream multipart upload to `storage/temporary/{sourceId}/upload.zip` while verifying compressed byte limit (`50 MB` default) and computing SHA-256 digest and ZIP magic signature (`PK`).
5. Open via Apache Commons Compress `ZipFile` (reading central directory attributes) and enforce:
   - Non-empty archive (`fileCount > 0`)
   - No encrypted/password-protected entries
   - No Unix symbolic links (`isUnixSymlink()`) or special file types (FIFO/device/socket)
   - Path validation: rejects `\0`, control chars `< 0x20`, leading `/`/`\`, Windows drive letters (`C:\`), UNC paths (`\\`), `..`/`.` segments, trailing space/dot, Windows reserved names (`CON`, `PRN`, `AUX`, `NUL`, `COM1..9`, `LPT1..9`), and directory depth `> 20`
   - Case-insensitive duplicate path detection (prevents Windows collisions)
   - Rejects nested archive extensions (`.zip`, `.tar`, `.tgz`, `.gz`, `.bz2`, `.xz`, `.7z`, `.rar`)
   - Streaming byte counters (never trusting declared entry sizes): `25 MB` max single file, `250 MB` max total extracted size, `5,000` max files, compression ratio guard (`100:1` after `1 MB`), and processing timeout (`60s`)
6. Build static file inventory (`source_files`), transition `ProjectSource` to `READY`, record `SOURCE_UPLOAD_COMPLETED`, and delete `temporary/{sourceId}`.
7. On any failure: delete partial extracted directory + temp directory, set `lifecycleState = FAILED` (`status = REJECTED`) with sanitized `failureReason`, and record `SOURCE_UPLOAD_FAILED`.

## 3. Public HTTPS Git Ingestion Pipeline (`GitSourceIngestionService`)

1. Validate and normalize URL (`GitUrlAndSsrfValidator`):
   - Scheme must be `https`
   - Rejects `user:pass@`, query strings, fragments, IP literals, non-443 ports, `localhost`/`.local`
   - Requires exact hostname match in `deployshield.ingestion.git.allowed-hosts` (`github.com`, `gitlab.com`)
   - Enforces safe `/{owner}/{repo}(.git)?` path
2. **Connection-time SSRF & DNS Rebinding Defense (`SsrfGuardedHttpConnectionFactory`)**:
   - Disables proxies (`Proxy.NO_PROXY`) and automatic JDK redirects (`setInstanceFollowRedirects(false)`)
   - Resolves DNS once, rejects any loopback, RFC1918 private, link-local/IMDS (`169.254.0.0/16`), CGNAT (`100.64.0.0/10`), multicast, ULA (`fc00::/7`), or IPv4-mapped IPv6 address
   - Pins the TCP socket directly to the validated `InetAddress` with SNI and HTTPS hostname verification
   - Validates any HTTP 3xx `Location` header through the same allowlist + IP validator (`maxRedirects = 2`)
3. Shallow clone via Eclipse JGit `7.1.0` (`depth = 1`, `cloneAllBranches = false`, `cloneSubmodules = false`, `credentialsProvider = null`, bounded timeout) into `temporary/{sourceId}/repo/`.
4. Copy clean regular files (excluding `.git/`, rejecting symlinks, enforcing file count/size/depth limits) into managed source storage, record `HEAD` commit SHA and manifest SHA-256, build `source_files` inventory, mark `READY`, and delete temporary `.git` clone.

## 4. Static Source File Inventory (`SourceInventoryService`)

Classifies inventoried files into `CONTAINER`, `DEPENDENCY`, `CI_CD`, `IAC`, `ENV_CONFIG`, `SBOM`, or `OTHER` using filename patterns and bounded `8 KB` header inspection without XML XXE or unsafe YAML object instantiation. File contents and secrets are never returned by inventory endpoints.
