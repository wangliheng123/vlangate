# Deployment and operational limitations

Passing application tests does not by itself prove that a VPN gateway is safe or reliable in a particular network. Review the following items before production deployment.

| Area | Current implementation | Operational requirement |
|---|---|---|
| Privilege separation | Portal/controller runs as root to manage host mount namespace, network devices, and nftables | Split unprivileged web/API from a constrained root helper over a Unix socket; use strict typed operations and allow-lists |
| PKI | CA private key remains on the VPN host; web service triggers issuance | Prefer offline root CA plus online intermediate or HSM/external signer; document key rotation and backup procedures |
| Identity | Local username/password | Add MFA and consider OIDC/SAML/LDAP integration; define account lifecycle and recovery |
| Sessions | In-memory session store | Add persistent, revocable, secure session storage; rotate/invalidate sessions on password reset and account disable |
| State | Local JSON file | Use a transactional database with backup, locking, recovery, and schema management if scaling beyond one node |
| Network reconciliation | Startup reconciler and command runner | Perform fault-injection tests, idempotency checks, concurrency control, compensating transactions, and resource ownership validation |
| nftables | Project-managed tables | Test compatibility with firewalld/UFW/Proxmox policies; verify atomic updates and rollback |
| OpenVPN | One instance per environment | Validate supported versions, management socket access, CRL reload behavior, and graceful process lifecycle |
| Profile delivery | Inline private key in `.ovpn` | Define audit and retention policy, rate limits, optional one-time downloads, and secure key delivery |
| Availability | Single host | Define backup/restore, monitoring, alerting, disaster recovery, and any required HA design |
| Client compatibility | Generates TUN profiles | Validate Windows and macOS OpenVPN Connect versions and client network behavior |
| Network correctness | Application tests and static config checks | Validate tagged VLAN traffic, return path, overlapping subnets, MTU/fragmentation, and packet captures on the target network |
| Security assurance | No independent security audit | Complete threat-model review, SAST/DAST, dependency/SBOM scanning, penetration testing, and a vulnerability response process |
| Operations | systemd installation and service templates | Document installation, backup/restore, clean uninstall, structured audit logs, and diagnostics |

## Deployment guidance

- Restrict administrative access and place the portal behind HTTPS.
- Do not expose the controller's HTTP listener directly to untrusted networks.
- Protect CA private keys, client private keys, setup tokens, state files, and downloaded `.ovpn` profiles.
- Validate that the WAN interface and VLAN trunk are distinct before allowing the controller to manage networking.
- Test authorization revocation, active session termination, and address reuse behavior.
- Test firewalld/UFW/Proxmox Firewall interaction rather than assuming project rules are the only host policy.
- Use a disposable environment for destructive network tests.

Do not describe the software as production-hardened or security-audited until the relevant reviews and acceptance tests have actually been completed.
