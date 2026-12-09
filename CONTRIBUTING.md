# Contributing to ZeroLog Migrate

Thank you for contributing to **ZeroLog Migrate** (`https://github.com/ZerologCH/zerolog-migrate`).

## Core Rules

1. **Zero-upload offline planner:** Parsing, placement, validation, and export in `web/` and `migrate-wasm` must run locally without server uploads, analytics, trackers, or third-party CDN assets.
2. **Honest verification status:** Never label untested hypervisor, storage, or guest combinations as `verified`. Update [docs/compatibility/SUPPORT-MATRIX.md](docs/compatibility/SUPPORT-MATRIX.md) strictly from reproducible evidence.
3. **No secrets or real inventories:** Use synthetic fixtures only. Never commit real RVTools exports, hostnames, private IPs, or credentials.
4. **No proprietary SDK bundling:** Do not add VMware/Broadcom VDDK binaries or signed `virtio-win` driver ISOs to the repository.
5. **License:** All contributions are submitted under the [MIT License](LICENSE).
6. **AI assistance disclosure:** If AI tools materially assisted a pull request, disclose the tools used and how you verified the output.

## Running Checks Locally

```bash
# Rust tests, formatting, and clippy
cargo test --workspace
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings

# Web frontend tests
cd web && npm ci && npm test
```

## Security Issues

Do not open public issues for security vulnerabilities; see [SECURITY.md](SECURITY.md) for confidential reporting.
