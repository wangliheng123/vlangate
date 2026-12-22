# Public repository checklist

## Repository contents

- [x] Include the Apache License 2.0 and third-party notices.
- [x] Include the OpenVPN trademark disclaimer.
- [x] Exclude prebuilt binaries, PKI material, generated profiles, runtime state, tokens, and deployment credentials from the source repository.
- [x] Include contribution, support, security, governance, and conduct documents.
- [x] Include architecture, security-model, and deployment-readiness documentation.
- [x] Include CI, dependency update, and tagged-release workflows.
- [x] Set the canonical Go module/repository path.

## Maintainer actions

- [ ] Confirm ownership or permission to publish all project-authored code and copyright notices.
- [ ] Confirm authority to license all project-authored code under Apache-2.0.
- [ ] Enable GitHub Security Advisories or provide a private security contact.
- [ ] Review the OpenVPN trademark notice and product naming against the current upstream policy.
- [ ] Review source and Git history for credentials, keys, customer data, private IPs/hostnames, personal data, and secrets.
- [ ] Run `scripts/audit-source.sh` and review its output manually.
- [ ] Validate clean installation, uninstall, VLAN traffic, OpenVPN Connect on Windows/macOS, overlapping subnets, and authorization revocation on an isolated Proxmox/openEuler environment.
- [ ] Complete the privileged-helper separation and security review before describing the system as production-hardened.
- [ ] Configure branch protection, required checks, Dependabot, and private vulnerability reporting.
- [ ] Review the initial public release assets and checksums before publishing.

Do not include generated binaries, CA material, client profiles, state files, or artifacts from a real deployment in the source repository. Release binaries should be produced by the repository's tagged-release workflow.

**OpenVPN® is a registered trademark of OpenVPN Inc.** VLANGate is an independent project and is not affiliated with or endorsed by OpenVPN Inc.
