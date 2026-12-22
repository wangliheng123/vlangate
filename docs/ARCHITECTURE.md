# Architecture

## Goals

VLANGate targets deployments where multiple customer environments may use the
same RFC1918 subnet (for example, every tenant has `192.168.1.0/24`) while
users connect from OpenVPN Connect clients in TUN mode.

The design uses one Linux network namespace and one VPN daemon instance per
environment. It deliberately does not create one VPN process or VLAN per user.

## Components

- **Portal/controller (`ovpn-mt`)**: administrator and user web interfaces,
  local JSON state, profile generation, certificate lifecycle, and network
  reconciliation.
- **OpenVPN daemon**: a separate process per enabled environment, running in
  that environment's network namespace.
- **Host WAN interface**: receives HTTPS and per-environment UDP traffic.
- **Host VLAN trunk**: parent link for tenant 802.1Q interfaces. It must be a
  different interface from the WAN/management interface.
- **veth pair**: provides an L3 transit path between the host namespace and a
  tenant namespace.
- **Tenant namespace**: owns `wan0` (veth peer), `lan0` (moved VLAN child),
  `tun0` (created by OpenVPN), routing, nftables, NAT, and conntrack.
- **PKI**: Easy-RSA is invoked as a separate executable. Each user/environment
  grant gets an independent certificate identity.

## Packet paths

### Incoming VPN handshake

1. A client connects to the public host address and UDP port
   `external_port_base + vlan_id`.
2. Host nftables DNATs the UDP packet to the environment's veth peer address
   and internal OpenVPN UDP port.
3. The packet enters that environment's `wan0` and is accepted by its input
   firewall.
4. OpenVPN performs TLS authentication and checks the environment's CRL and
   CCD policy.

The external port is a routing selector, not an authorization credential.
The certificate identity must be authorized in the target environment; a
profile pointed at another environment's port is not sufficient to gain access.

### Client-to-LAN traffic

1. OpenVPN decrypts the client packet into the environment's `tun0`.
2. The namespace firewall permits authorized VPN traffic toward `lan0`.
3. The namespace routes the packet to the connected VLAN subnet or a configured
   additional route.
4. By default, namespace SNAT rewrites the VPN client source to the configured
   environment interface address on `lan0`.
5. The VLAN child emits the frame with its 802.1Q VLAN tag through the host
   trunk's parent interface.

### LAN-to-client return traffic

1. A LAN response arrives on the environment's `lan0`.
2. The environment's conntrack performs reverse SNAT.
3. The namespace routes the restored VPN destination through `tun0`.
4. OpenVPN encrypts the packet and returns it through `wan0` and the host veth.
5. Host conntrack reverses the public-port DNAT and sends the UDP response to
   the client.

The default SNAT mode means LAN servers see the environment gateway address,
not the original VPN client address. Preserving the original VPN address
requires a separate, explicitly designed return-route model.

## Overlapping subnets

Each tenant's LAN interface and routes live in a separate network namespace.
Thus tenants can independently use the same LAN CIDR, gateway address, and
host address without sharing a FIB or conntrack table. This is stronger than
using only marks in the host's global routing table.

## Resource lifecycle

Environment creation creates the named namespace, veth pair, VLAN child,
interface addresses, routes, nftables tables, OpenVPN config, CCD directory,
and systemd instance. Environment deletion first requires all user grants to
be revoked, then stops the instance and removes only resources owned by that
environment.

The controller reconciles persistent state with kernel resources at startup.
The namespace handle under `/run/netns` must be a real bind mount visible in
the host mount namespace. The controller must run in the host mount namespace so the namespace bind mounts remain visible to the host and tenant systemd units. The current unit therefore does not use a private systemd mount namespace.

## Current design limits

- IPv4 and UDP only.
- One host / one controller process; local JSON state.
- In-memory web sessions.
- The controller runs as root and the online CA key is stored on the VPN host; these are security-sensitive design limitations.
- No HA, distributed locking, database-backed session store, MFA, QoS, or
  traffic accounting.
- A client's local LAN may overlap the remote tenant subnet and cause client
  route ambiguity; this requires a separate address-mapping design if it must
  be supported transparently.

**OpenVPN® is a registered trademark of OpenVPN Inc.** VLANGate is an independent project and is not affiliated with or endorsed by OpenVPN Inc.
