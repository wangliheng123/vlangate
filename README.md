# VLANGate

**A multi-tenant VPN network gateway for Linux.** VLANGate combines 802.1Q VLANs, Linux network namespaces, per-environment VPN instances, and a self-service portal to provide isolated private-network access.

VLANGate integrates with a separately installed OpenVPN® Community Edition server and uses TUN mode for Windows and macOS OpenVPN Connect clients. It does not bundle or modify the OpenVPN daemon.

> **Project status: Initial public release (0.1.0).** VLANGate manages host networking, VPN credentials, and user access. Before production deployment, complete platform-specific network acceptance, security review, backup/recovery exercises, and access-control validation. See [Deployment and operational limitations](docs/PRODUCTION_READINESS.md).

**OpenVPN® is a registered trademark of OpenVPN Inc.** VLANGate is an independent project and is not affiliated with, sponsored by, or endorsed by OpenVPN Inc.

## Features

- One VLAN, one Linux network namespace, and one VPN daemon instance per environment; multiple users can share an environment.
- Users can be granted access to multiple environments. Each user/environment grant has an independent client certificate, VPN IP, and client profile.
- Users sign in to the portal, choose an authorized environment, and explicitly download their `.ovpn` profile.
- Administrators can create and delete environments, manage users, assign VPN IP addresses, and grant or revoke environment access.
- Revocation disables profile downloads, blocks the assigned VPN IP, removes the CCD entry, revokes the certificate, updates the CRL, and terminates active sessions.
- Different environments can use overlapping private CIDRs, gateway addresses, and host addresses because each environment has an independent network namespace, routing table, and conntrack state.
- VLAN interfaces are created on a dedicated trunk interface, separate from the WAN/management interface.

## Architecture

```text
Windows / macOS clients (OpenVPN Connect, TUN)
                    |
                HTTPS portal
                    |
        Per-environment UDP endpoints
                    |
        Host nftables DNAT / forwarding
                    |
                   veth
                    |
       +------------+-------------+
       |            |             |
   namespace A  namespace B  namespace C
   OpenVPN A    OpenVPN B    OpenVPN C
   tun0         tun0         tun0
   lan0 VLAN10  lan0 VLAN20  lan0 VLAN30
       |            |             |
    LAN A          LAN B          LAN C
```

**There is one VPN instance per environment, not per user.** Each environment has separate interfaces, routes, nftables rules, and conntrack state, allowing tenants to use overlapping RFC1918 subnets.

See [Architecture](docs/ARCHITECTURE.md).

## Requirements

- A Linux host supporting network namespaces, veth, 802.1Q VLANs, TUN, nftables, and iproute2.
- A WAN/management interface and a separate VLAN trunk interface.
- systemd.
- OpenVPN Community Edition 2.6 or a compatible release.
- Easy-RSA 3.x or a compatible PKI tool.
- An HTTPS reverse proxy such as Nginx or Caddy.
- For Proxmox VE, a VLAN-aware bridge and a guest trunk configuration.

The network controller currently runs with root privileges and must create named network-namespace mounts in the host mount namespace. The portal and privileged network operations are not yet split into separate privilege domains. Restrict portal access and place it behind HTTPS; do not expose its HTTP listener directly to untrusted networks. See [Security model](docs/SECURITY_MODEL.md).

## Quick start

See the [openEuler 24.03 installation guide](README_OPENEULER_24.03.md) for a complete installation procedure. On other distributions, use the distribution's package manager and install the equivalent runtime dependencies.

Typical deployment steps:

1. Configure a VLAN-aware bridge and guest trunk interface in the hypervisor.
2. Keep the WAN/management NIC (for example, `ens18`) separate from the internal trunk NIC (for example, `ens19`).
3. Install OpenVPN, iproute2, nftables, Easy-RSA, Nginx, and system utilities.
4. Install VLANGate and edit `/etc/ovpn-multitenant/config.json`.
5. Initialize the PKI once and protect the CA private key.
6. Start the controller, configure an HTTPS reverse proxy, and initialize the administrator account.
7. Create environments and users, grant access, and let users sign in to download their own profiles.

Do not copy example interface names or IP addresses without adapting them to your network. Incorrect WAN or trunk settings can interrupt remote administration.

## Build from source

VLANGate uses Go Modules and the canonical module path `github.com/wangliheng123/vlangate`.

```bash
git clone https://github.com/wangliheng123/vlangate.git
cd vlangate
make test
make vet
make build
./bin/ovpn-mt version
```

The repository does not contain prebuilt binaries, PKI material, generated client profiles, runtime state, or deployment credentials. The Release workflow builds Linux amd64 and arm64 artifacts.

## User access and authorization

- Administrators can grant a user access to one or more environments.
- A user/environment grant can use a manually assigned VPN IP or an address allocated from that environment's pool.
- Users must sign in and explicitly select an environment to download a profile. The download endpoint checks the session and grant state.
- Changing the remote UDP port is not sufficient to access another environment; the server also validates the certificate, CRL, and CCD policy.
- Revocation is enforced on the server. A previously downloaded `.ovpn` file cannot be remotely deleted, but its certificate and active session can be revoked.

## Security and operations

- An `.ovpn` profile contains a client private key and must be protected like a password.
- The automated issuance workflow currently uses a CA private key on the VPN host. A stronger deployment should use an offline root CA, an online intermediate CA, or an external/HSM-backed signer.
- User sessions are stored in memory; users must sign in again after a controller restart.
- State is stored in a local JSON file. The current design is for a single node and does not provide clustered consistency or high availability.
- The Web/API and privileged network operations currently run in the same root process. Split the privileged network helper and complete an independent security review before exposing the service to untrusted users.
- Bind the controller to loopback and access it through an HTTPS reverse proxy.
- VLANGate manages its own nftables rules; existing firewalld, UFW, or Proxmox Firewall policies can still affect forwarding.
- Read [SECURITY.md](SECURITY.md), [Security model](docs/SECURITY_MODEL.md), and [Deployment and operational limitations](docs/PRODUCTION_READINESS.md) before deployment.

## Documentation

- [openEuler 24.03 installation guide](README_OPENEULER_24.03.md)
- [Architecture](docs/ARCHITECTURE.md)
- [Security model](docs/SECURITY_MODEL.md)
- [Deployment and operational limitations](docs/PRODUCTION_READINESS.md)
- [Third-party notices](THIRD_PARTY_NOTICES.md)
- [Contributing](CONTRIBUTING.md)
- [GitHub publishing guide](docs/PUBLISH_TO_GITHUB.md)

## Development checks

```bash
make test
make race
make vet
make build
make check-shell
make check-source
```

These checks do not replace privileged network integration tests. Use isolated hosts and VLANs; never run destructive networking tests on a production host or a host that is only reachable through the network being changed.

## License

VLANGate-authored source is licensed under Apache License 2.0; see [LICENSE](LICENSE). Runtime dependencies such as OpenVPN Community Edition, Easy-RSA, nftables, iproute2, and the Linux kernel are separate projects under their respective licenses; see [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
