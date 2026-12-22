# Third-party notices

The VLANGate project-authored source in this repository is licensed under Apache-2.0. Third-party components below remain under their own licenses.

VLANGate is an independent controller/portal. The source tree does not vendor
or redistribute the following runtime components; installation scripts ask
the target operating system to install them, or the administrator installs
them separately.

| Component | Use | Licensing / notice |
|---|---|---|
| OpenVPN Community Edition | VPN daemon invoked as a separate process | Upstream project is distributed under GPL-2.0; see its `COPYING` file and source repository. |
| Easy-RSA | PKI certificate issuance/revocation utility | Upstream project provides GPL-2.0 licensing; see its `Licensing/` directory. |
| Linux kernel | Network namespaces, VLAN, veth, TUN, routing and conntrack | Kernel components retain their own GPL-2.0-only licensing. |
| iproute2 | `ip` and network namespace operations | Separate operating-system package; retain the license and notices supplied by the distribution. |
| nftables | Firewall and NAT rules | Separate operating-system package; retain the license and notices supplied by the distribution. |
| Nginx or Caddy | Optional HTTPS reverse proxy | Optional external software; each project retains its own license. |
| Go standard library | Application runtime | Distributed with the Go toolchain under its applicable BSD-style terms. |

No third-party source code is intentionally copied into this repository as a
vendored dependency. The Go module currently has no third-party module
dependencies (`go list -m all` lists only the main module). Re-check this file
whenever a dependency is added or a binary/container image starts bundling
third-party components.

OpenVPN trademark notice:

**OpenVPN® is a registered trademark of OpenVPN Inc.** VLANGate is an
independent project and is not affiliated with or endorsed by OpenVPN Inc.

Useful upstream references:

- OpenVPN Community: https://github.com/OpenVPN/openvpn
- Easy-RSA: https://github.com/OpenVPN/easy-rsa
- Linux kernel: https://www.kernel.org/
- iproute2: https://git.kernel.org/pub/scm/network/iproute2/iproute2.git/
- nftables: https://www.netfilter.org/projects/nftables/
- Go: https://go.dev/
