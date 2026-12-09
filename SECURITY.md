# Security Policy

## Supported Versions

| Version / Branch | Security Support |
| --- | --- |
| `main` / `v0.1.x` | Supported |

## Security Model

ZeroLog Migrate separates planning from execution and applies defensive defaults across both contexts:

1. **Zero-Upload Offline Planner:** All RVTools XLSX/CSV and VMX parsing, capacity placement, and plan export run locally in a browser WebAssembly Web Worker. No inventory files, hostnames, IP addresses, or telemetry are sent to ZeroLog or third-party servers.
2. **No Source VM or Disk Deletion:** Source provider traits (`SourceInventory`, `SourceControl`, `SourceExport`) contain no VM delete, unregister, or disk-removal operations. Note that cutover power-off and warm-migration snapshot creation/consolidation do modify source VM state and are scoped explicitly to `SourceControl`.
3. **Hardened Runner Defaults:** Outside Docker, the local runner binds to `127.0.0.1:8080`, writes its bootstrap token with `0600` permissions, uses `HttpOnly` / `SameSite=Strict` cookies with CSRF headers, validates Host and Origin headers against DNS rebinding, and enforces TLS certificate verification via `rustls` (self-signed certificates require explicit SHA-256 fingerprint pinning).
4. **No Secrets in Plans:** Migration plan files contain no credentials. Credentials stay in process memory (`Zeroize`) or optional AES-256-GCM/Argon2id encrypted credential files.
5. **Unprivileged Container:** The Docker image runs as non-root user `migrate` (UID `10001`), requires no `--privileged` flag, and never bundles proprietary VMware/Broadcom VDDK binaries.

For full details, see [docs/security/THREAT-MODEL.md](docs/security/THREAT-MODEL.md), [docs/security/MINIMAL-PERMISSIONS.md](docs/security/MINIMAL-PERMISSIONS.md), and [docs/security/LICENSE-AND-SBOM.md](docs/security/LICENSE-AND-SBOM.md).

## Reporting a Vulnerability

Do not open a public GitHub issue for security vulnerabilities. Report vulnerabilities confidentially to ZeroLog's canonical security contact (`https://zerolog.ch/.well-known/security.txt`):

- **Contact:** `info@zerolog.ch` (subject prefix `[SECURITY] zerolog-migrate`)
- **Acknowledgement:** Within 2 business days.
- **Triage scope:** Secret leaks, zero-upload/CSP bypasses, authentication or CSRF flaws, SSRF, path traversal, command injection, storage allowlist bypasses, and split-brain/source-mutation risks.

Do not send live hypervisor credentials or real customer VM inventories in vulnerability reports.
