# Changelog

## 0.3.0 — 2026-12-12

- Add opt-in `SKIP_EXPIRED` / `--skip-expired` to leave out stale expired entries that Traefik
  keeps for removed domains, instead of blocking the whole export.
- Log a warning, repeated daily, for certificates expiring within `EXPIRY_WARNING_DAYS` (default 14).
- Add `NO_PFX` and `COMBINED_PEM` environment equivalents; reject invalid boolean values.
- Move the runtime image from Debian 12 (bookworm) to Debian 13 (trixie).
- Update cryptography to 51.0.1, the pinned Python 3.15 base digest, ruff and docker/setup-buildx-action.

## 0.2.1 — 2026-11-12

- Pin the Python multi-platform base digest and check dependency updates daily, including weekends.
- Rebuild rolling images daily without cache, applying available Debian package fixes.
- Scan images with Trivy; reject fixable HIGH/CRITICAL findings before promoting AMD64/ARM64 tags.
- Preserve full vulnerability reports for review and verify anonymous pulls by exact digest.
- Add an importable release-tag ruleset, owner settings guide and feature request template.
- Use the rolling image channel in the Vault Compose example to facilitate security updates.

## 0.2.0 — 2026-11-11

- Support Vault-injected `PFX_PASSWORD`, with explicit precedence over file secrets.
- Reject invalid/empty environment passwords without falling back; preserve exact UTF-8 values.
- Add a standalone Vault Compose example and document environment secret rotation.
- Extend password and container integration coverage.
- Integrate Dependabot updates for runtime image, test tools and GitHub Actions.
- Automate versioned images and GitHub releases after successful validation.

## 0.1.0 — initial implementation

- Traefik v2/v3 ACME export to PEM and password-protected PFX.
- RSA/ECDSA, multiple resolvers, SANs and wildcard domain support.
- Polling, one-shot execution, password rotation and health reporting.
- Complete-generation publication with restrictive permissions and one previous generation retained.
- Hardened Compose example, Linux AMD64/ARM64 publication, tests and dependency audit.
- English/French documentation and MIT license.
