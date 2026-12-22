# VLANGate 0.1.0 — Initial public release

VLANGate provides a Linux-based multi-tenant VPN gateway with per-environment network isolation.

## Included capabilities

- OpenVPN TUN integration for Windows and macOS clients.
- One VLAN, network namespace, and VPN server instance per environment.
- Support for overlapping private IPv4 subnets across isolated environments.
- Administrator management for users, environments, VPN IP assignments, and access grants.
- A user portal where users explicitly download their own authorized client profiles.
- Server-side authorization revocation, CRL updates, active-session termination, and data-plane blocking.
- openEuler 24.03 installation guidance and Linux amd64/arm64 build workflows.

## Deployment note

The current implementation has operational and security limitations documented in `SECURITY.md` and `docs/PRODUCTION_READINESS.md`. Review those documents and complete platform-specific network acceptance before production deployment.

**OpenVPN® is a registered trademark of OpenVPN Inc.** VLANGate is an independent project and is not affiliated with or endorsed by OpenVPN Inc.
