# DeployShield Secure Storage Design (Phase 2)

## 1. Directory Layout

Configured via `DEPLOYSHIELD_STORAGE_ROOT` (default `./storage`, outside `src/`, `public/`, and `dist/`):

```text
storage/
  temporary/
    {sourceId}/              # Ephemeral upload/clone workspace; always deleted in finally{}
  sources/
    {organizationId}/
      {projectId}/
        {sourceId}/          # Clean, non-executable extracted source tree
```

## 2. Security & Isolation Guarantees

- **No untrusted paths**: Storage directories use server-generated UUIDs (`organizationId`, `projectId`, `sourceId`), never user-supplied filenames or project names.
- **No public HTTP exposure**: Spring Web serves `/api/v1/**` only; there is no static resource handler exposing `storage/`.
- **No internal path leakage**: `ProjectSource.storageKey` / `storagePath` are persisted internally only and omitted from `ProjectSourceDto` and `SourceFileDto` API responses.
- **Path containment**: `SourceStorageService.resolveSafeTarget(baseDir, relativePath)` normalizes both paths and asserts `resolved.startsWith(baseDir)` before any file write.
- **Symlink safety**: Traversal and cleanup use `LinkOption.NOFOLLOW_LINKS`, and ingestion rejects symbolic links before writing.

## 3. Limits, Concurrency & Lifecycle Consistency

| Control | Env Variable | Default |
|---|---|---|
| Storage root | `DEPLOYSHIELD_STORAGE_ROOT` | `./storage` |
| Total workspace storage cap | `DEPLOYSHIELD_STORAGE_MAX_BYTES` | `2147483648` (2 GB) |
| Max concurrent imports | `DEPLOYSHIELD_MAX_CONCURRENT_IMPORTS` | `4` |
| Abandoned temp retention | `DEPLOYSHIELD_TEMP_RETENTION_MINUTES` | `30` min (`@Scheduled` cleanup every 10 min) |

### Source Lifecycle Mapping
| Internal State (`lifecycle_state`) | Frontend Contract (`status`) | Meaning |
|---|---|---|
| `PENDING` | `RECEIVED` | Record initialized prior to stream/clone |
| `PROCESSING` | `RECEIVED` | Active extraction/clone/inventory; deletion blocked (`409 SOURCE_PROCESSING`) |
| `READY` | `READY` | Cleanly extracted, inventoried, and verified |
| `FAILED` | `REJECTED` | Validation/network failure; disk artifacts cleaned |
| `DELETING` | `REJECTED` | Deletion in progress |

### Database vs. Filesystem Consistency
- Database transactions commit only after disk extraction and inventory calculation succeed.
- Deletion (`DELETE /projects/{id}` or `DELETE /projects/{id}/sources/{sourceId}`) checks that no source is `PROCESSING`, commits the database deletion first, and then deletes `storage/sources/{orgId}/{projectId}[/{sourceId}]`.
- Failed extractions delete incomplete disk artifacts before recording `FAILED` state.
