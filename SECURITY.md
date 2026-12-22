# Security policy

VLANGate manages host networking, VPN credentials, and tenant access control. A vulnerability may affect the host or networks connected to it. The current controller runs with root privileges and has not completed an independent security audit. Restrict access to trusted administrators and review `docs/PRODUCTION_READINESS.md` before deployment.

## Reporting a vulnerability

Please do not publish exploitable vulnerability details in a public issue. Use GitHub Security Advisories (Security → Advisories → Report a vulnerability) once enabled for this repository. Until then, contact the repository owner through the private contact channel listed in the repository profile. Do not send private keys, real user profiles, or production state files in a report.

Include, where possible:

- affected commit or release and operating system;
- a concise impact description;
- reproducible steps using a disposable system;
- relevant sanitized logs;
- whether exploitation requires an authenticated administrator or an ordinary portal user.

## Supported security updates

Security issues are handled on a best-effort basis. No response or remediation SLA is currently offered.

## Deployment guidance

- Bind the controller to loopback and place it behind HTTPS.
- Restrict portal access to trusted networks until privileged network operations are separated from the web/API process.
- Protect the Easy-RSA PKI directory and all `.ovpn` files as credentials.
- Keep CA private keys offline where practical; the automated issuance model currently stores the CA key on the VPN host.
- Do not enable arbitrary command execution or expose the network controller interface to untrusted users.
- Keep OpenVPN, Easy-RSA, the kernel, iproute2, nftables, and the operating system updated.
- Back up state and PKI securely; exercise revocation and recovery procedures.

See [docs/PRODUCTION_READINESS.md](docs/PRODUCTION_READINESS.md) for the known security and operational limitations.

**OpenVPN® is a registered trademark of OpenVPN Inc.** VLANGate is an independent project and is not affiliated with or endorsed by OpenVPN Inc.
