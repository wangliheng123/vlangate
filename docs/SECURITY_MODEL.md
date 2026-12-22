# Security model

## Assets

- CA private key, server private key, per-grant client private keys, CRL, and TLS-crypt key.
- User and administrator passwords, setup token, session cookies, and local state file.
- Environment membership, VPN IP assignments, namespace/VLAN configuration, firewall rules, and route state.
- Tenant LAN data and isolation between tenants.

## Trust boundaries

1. **Internet/client to portal**: HTTPS reverse proxy; user/admin sessions and CSRF protection.
2. **Portal to privileged host networking**: the current controller runs as root and invokes host networking tools. This is a high-impact trust boundary and must be restricted to trusted administrators until privilege separation is implemented and reviewed.
3. **Host namespace to tenant namespace**: veth and host nftables DNAT/forward policy.
4. **Tenant namespace to tenant LAN**: per-namespace firewall, routing, NAT, and conntrack.
5. **PKI boundary**: the controller invokes Easy-RSA and reads client private keys to generate inline `.ovpn` profiles.

## Authorization model

A user may have grants to multiple environments. Each grant has its own certificate identity, VPN IP, and CCD file. An environment's `ccd-exclusive` policy and CRL restrict which identities may join it. The portal checks the logged-in user's enabled grant before returning a profile.

Revocation is designed to fail closed: disable the grant first, block the assigned VPN IP, remove the CCD entry, revoke the certificate and update the CRL, disconnect the active client, and only then release the address. Failed cleanup must retain a disabled assignment for retry.

## Threats to test

- A user changes the remote UDP port to target another environment.
- A user attempts to reuse a profile after grant revocation.
- A user copies a profile to another device.
- One tenant attempts to route to another tenant's overlapping subnet.
- A portal user attempts to access administrator actions or another user's profile endpoint.
- An attacker attempts password guessing, session theft, CSRF, or profile theft.
- Malformed environment input attempts command injection or filesystem path traversal.
- The controller crashes during namespace creation, user creation, IP change, grant revocation, or environment deletion.
- A host reboot leaves stale veth, namespace handles, nftables rules, or systemd instances.

## Security limitations

The portal and privileged network controller currently run in one root process; the online CA key is stored on the host; sessions are in memory; local JSON state is not cluster-safe; MFA/OIDC and independent penetration testing are not implemented. See `docs/PRODUCTION_READINESS.md` and address these limitations according to the deployment's threat model.
