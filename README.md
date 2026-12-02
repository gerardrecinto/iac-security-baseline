# iac-security-baseline

**Site: https://gerardrecinto.github.io/iac-security-baseline/**

One OpenTofu module for an AWS workload, plus a table that ties each security control to the resource that implements it and the test that proves it. Podman runs the checker rootless, read-only and without a network.

[![CI](https://github.com/gerardrecinto/iac-security-baseline/actions/workflows/ci.yml/badge.svg)](https://github.com/gerardrecinto/iac-security-baseline/actions/workflows/ci.yml)

Tests run against a mocked AWS provider. Nothing here has been applied to an account. The control table is my mapping, not an audit result or a compliance claim.

## What the module builds

| Piece | Setting |
|---|---|
| KMS key | rotation on, 30 day deletion window, one key for everything below |
| Audit log bucket | SSE-KMS, versioned, all four public access blocks, denies non-TLS requests |
| CloudTrail | all regions, global events, log file validation, KMS encrypted |
| Log group | KMS encrypted, 365 days or longer (shorter values are rejected) |
| Secret | Secrets Manager container with the key and a 30 day recovery window; no value in code or state |
| Workload role | named actions and resources only, trust pinned to one account |
| Security group | no inbound rules, outbound 443 to named CIDRs only (`0.0.0.0/0` is rejected) |

## Controls

Nine controls, each mapped to NIST SP 800-53 Rev. 5, SOC 2 trust services criteria and ISO/IEC 27001:2022 Annex A. The full table with live test status is on the [site](https://gerardrecinto.github.io/iac-security-baseline/). The source is [controls/controls.json](controls/controls.json).

`tools/controlmap.py check` fails when a control points at a resource or test that does not exist, when a test is not tied to any control, when a control has no NIST, SOC 2 or ISO reference, or when the module sets a secret value.

## Run it

```bash
git clone https://github.com/gerardrecinto/iac-security-baseline && cd iac-security-baseline
cd modules/baseline && tofu init -backend=false && tofu test && cd ../..
python3 tools/controlmap.py check
python3 -m unittest discover -s tools
```

OpenTofu 1.8 or newer and Python 3.10 or newer. The first `tofu init` downloads the AWS provider, which is large. No AWS credentials are needed.

### With Podman

```bash
podman build -t localhost/iac-controls -f Containerfile .
podman run --rm --read-only --cap-drop=ALL --security-opt=no-new-privileges \
  --network=none localhost/iac-controls check
```

The image runs as UID 10001. To run it as a rootless systemd service, copy [deploy/iac-controls.container](deploy/iac-controls.container) to `~/.config/containers/systemd/`.

## What is verified

- `tofu fmt`, `validate` and `test` (12 runs: 10 that assert on the resources and 2 that must reject bad input), `tflint` and a Trivy config scan at HIGH and CRITICAL run in GitHub Actions on every push.
- The Podman build, the read-only run, the non-root check and the Quadlet dry run also run in GitHub Actions on Ubuntu 24.04. I did not run Podman on my own machine: it does not install on Intel macOS.
- I ran the tests locally in a Linux container, then broke the module on purpose (key rotation off, a public access block off, trail validation off, a wildcard in the role policy) and 4 of the 12 runs failed as they should.
- The site is generated from `controls.json` and the last `tofu test` run, and CI fails if it is out of date.

## Choices

- **One key, not one per service.** One key keeps the example readable and makes rotation a single setting. The cost is blast radius: revoking it breaks every resource at once. Split the key per data class once more than one team owns the resources.
- **Mocked provider, not a real apply.** Tests are fast and need no account, but they cannot catch a provider or API rejection. Add a sandbox account and a `plan` in CI before using this for real.
- **Secret container only.** The value is set outside code, so it never lands in state. The cost is a manual first step. Automatic rotation is not built; it needs a rotation Lambda per secret type.
- **Control mapping lives in JSON.** A tool can check it. A control framework can change numbering between editions, so the framework versions are recorded in the file.

## Not covered

Rotation of the secret, VPC endpoints, GuardDuty, Config rules, organization-level policy and anything about people or process. SOC 2 and ISO 27001 certify an organization's controls over time, not one module.

MIT license.
