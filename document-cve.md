# CVE Remediation Ledger

Living ledger of dependency advisories that cannot be closed by a dependency upgrade,
plus a summary of what each remediation pass changed. Maintained alongside
[`docs/security-audit.md`](docs/security-audit.md).

Last updated: **2026-12-11**

## Unfixable / residual findings

| Advisory | Package | Installed | Fixed | Severity | Scope | Reasoning |
|----------|---------|-----------|-------|----------|-------|-----------|
| [GHSA-j965-2qgj-vjmq](https://github.com/advisories/GHSA-j965-2qgj-vjmq) | `aws-sdk` | 2.1692.0 | none (all `>=2.0.0 <3.0.0` affected) | Low | dev/build via `sst@3.19.0` | AWS SDK for JavaScript **v2 is end-of-support** and receives no security releases. The advisory's only remediation is migrating to `aws-sdk` v3, which is owned by `sst`, not this project. The SDK is not imported by first-party code and does not ship in the Lambda bundle (`stripe`-only runtime). Mitigation if ever used directly: validate the `region` parameter before passing it to the SDK. |
| [CVE-2026-141514](https://avd.aquasec.com/nvd/cve-2026-141514) | `minimatch` | 11.0.9 | 11.0.10 | Low | dev/build via `aws-cdk-lib@2.278.0` | `minimatch` is a `bundleDependencies` entry of `aws-cdk-lib`, so npm `overrides` cannot replace it (verified: a clean install with `overrides.minimatch` still yields the bundled copy). `aws-cdk-lib@2.278.0` is the newest release (as of 2026-12-11) and bundles 11.0.9; no CDK release bundles the fixed 11.0.10 yet. Dev-only; not shipped in the Lambda bundle. Re-check on the next `aws-cdk-lib` release. |

## Remediated 2026-12-11 (37 Dependabot alerts)

Resolved via root `overrides` in `package.json`, a `vitest` bump in
`packages/functions/package.json`, and an `aws-cdk-lib` upgrade (2.262.1 → 2.278.0)
that pulls a fixed bundled `minimatch`/`brace-expansion`. `npm install` regenerated
`package-lock.json`; `npm ls` reports no invalid/unmet dependencies.

| Package | Was → Now | Advisories |
|---------|-----------|------------|
| `@hono/node-server` | 1.19.17 → 2.1.6 | CVE-2026-118663, CVE-2026-126210 |
| `@modelcontextprotocol/sdk` | 1.29.0 → 1.32.2 | CVE-2026-104850, CVE-2026-111767, CVE-2026-111768, CVE-2026-111769, CVE-2026-111771, GHSA-f897-62hf-6gxq |
| `@vitest/mocker` | 4.1.10 → 4.1.12 | CVE-2026-112949, CVE-2026-84373 |
| `body-parser` | 2.3.0 → 2.4.0 | CVE-2026-111181 |
| `brace-expansion` (bundled in cdk) | 5.0.7 → 5.0.13 | CVE-2026-102276, CVE-2026-102277, CVE-2026-102278, CVE-2026-14257, CVE-2026-69152 |
| `cross-spawn` | 7.0.6 → 7.1.1 | CVE-2026-137197, CVE-2026-137198, CVE-2026-137199 |
| `fast-uri` | 3.1.7 → 3.1.9 | CVE-2026-110095, CVE-2026-110180, CVE-2026-110306, CVE-2026-110725, CVE-2026-86472 |
| `hono` | 4.12.25 → 4.13.16 | CVE-2026-93981, CVE-2026-111757, CVE-2026-126355–126359, CVE-2026-59895–59897, CVE-2026-69207, CVE-2026-71848–71850, CVE-2026-84363–84365 |
| `ip-address` | 10.3.1 → 10.7.4 | CVE-2026-101910–101913, CVE-2026-111997 |
| `minimatch` (bundled in cdk) | 10.2.5 → 11.0.9 | CVE-2026-118764, CVE-2026-140006 |
| `nanoid` | 3.3.16 → 3.3.18 | CVE-2026-67213 |
| `qs` | 6.15.3 → 6.16.1 | CVE-2026-82417, CVE-2026-82562, CVE-2026-110816 |
| `uuid` | 8.0.0 → 11.1.1 | CVE-2026-41907 |
| `vite` | 8.1.5 → 8.3.3 | CVE-2026-112942, CVE-2026-112943, CVE-2026-112944, CVE-2026-112945, CVE-2026-112946 |
| `vitest` | 4.1.10 → 4.1.12 | CVE-2026-84373 |

> `uuid` 11.1.1 is the lowest patched major line that still ships a CommonJS entry
> point (`require` export), which `aws-sdk@2` needs. Versions 12+ are ESM-only.

## Notes

- `node_modules/constructs/Dockerfile` is scanned by `trivy fs` when
  `node_modules` exists (DS-0002 non-root USER, DS-0026 HEALTHCHECK). It is a
  third-party artifact inside a git-ignored directory, not first-party repo code
  and not part of any shipped image. No action taken.
- No Dockerfiles, container images, K8s manifests or IaC exist in this repository,
  so image-scanning, digest-pinning and non-root runtime steps are no-ops.
