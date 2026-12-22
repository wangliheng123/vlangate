# VLANGate 安装指南：openEuler 24.03 LTS

本文说明如何在一台全新部署的 openEuler 24.03 主机上安装 VLANGate，并创建第一个 VLAN 环境。示例拓扑使用 Proxmox VE、一个公网/管理接口和一个独立的内网 Trunk 接口。

> 请根据实际网卡、地址规划和上游防火墙调整示例参数。

**OpenVPN® 是 OpenVPN Inc. 的注册商标。** VLANGate 是独立项目，与 OpenVPN Inc. 没有隶属、赞助或背书关系。

## 1. 目标网络拓扑

| 接口 | 示例名称 | 用途 | VLANGate 行为 |
|---|---|---|---|
| WAN/管理 | `ens18` | SSH、HTTPS 门户、OpenVPN UDP 入口 | 保留现有 IP 和默认路由；不创建 VLAN，不移入 Namespace |
| 内网 Trunk | `ens19` | 承载所有业务 VLAN | 不配置三层地址；作为 VLAN 子接口的父接口 |
| 环境 A | VLAN 10 | 内网 `192.168.1.0/24` | 子接口移入 `vpn-env-a`，在 Namespace 内命名为 `lan0` |
| 环境 B | VLAN 20 | 可使用相同内网 CIDR | 独立 Namespace 和 OpenVPN 实例 |
| 环境 C | VLAN 30 | 可使用相同内网 CIDR | 独立 Namespace 和 OpenVPN 实例 |

公网接口与 Trunk 接口必须是不同的网卡。**不要将 `ens18` 配置为 `parent_interface`，也不要将公网接口移动到 Network Namespace。**

### Proxmox VE 配置

1. 在 Proxmox 节点创建一个专用 Linux Bridge，例如 `vmbr1`。
2. 将连接内网交换机的物理网卡设为 Bridge Port；不为该 Bridge 配置管理 IP 或默认网关。
3. 启用 `VLAN aware`，并允许需要的 VLAN ID（例如 `10-30`）。
4. 给 openEuler 虚拟机增加 VirtIO 网卡，连接到 `vmbr1`。
5. 虚拟机网卡的 VLAN Tag 留空，并配置 Guest Trunk VLAN 范围。
6. 确保 Proxmox 上游物理交换机端口也放通这些 Tagged VLAN。

不要覆盖 Proxmox 现有管理网络配置。VLAN-aware Bridge 的具体配置应结合宿主机现有 `/etc/network/interfaces` 和实际物理网卡完成。

## 2. 安装系统依赖

以 root 身份执行：

```bash
dnf makecache
dnf install -y \
  openvpn iproute nftables openssl ca-certificates curl tar gzip \
  perl python3 kmod systemd nginx tcpdump ethtool
```

确认 OpenVPN 为 2.6 或兼容版本：

```bash
rpm -q openvpn iproute nftables
openvpn --version
```

建议使用当前启用的 openEuler 软件源中包含安全更新的 OpenVPN RPM。不要固定使用过期的发行包版本。

## 3. 安装 Easy-RSA

先尝试发行版软件源：

```bash
dnf install -y easy-rsa
```

如果当前软件源没有提供该包，可使用 OpenVPN 官方 Easy-RSA 项目的受信任发布包。以下以 3.2.7 为例：

```bash
mkdir -p /opt/easy-rsa
curl -fL --retry 3 \
  https://github.com/OpenVPN/easy-rsa/releases/download/v3.2.7/EasyRSA-3.2.7.tgz \
  -o /tmp/EasyRSA-3.2.7.tgz

tar xzf /tmp/EasyRSA-3.2.7.tgz \
  --strip-components=1 --no-same-owner \
  -C /opt/easy-rsa

chmod 0755 /opt/easy-rsa/easyrsa
ln -sfn /opt/easy-rsa/easyrsa /usr/local/bin/easyrsa
/opt/easy-rsa/easyrsa --version
```

如果 GitHub Release 下载受网络策略限制，请从可信镜像或受控制品库获取官方发布包，并在部署环境中校验其来源和摘要。不要从不可信站点下载 CA 工具。

## 4. 准备网卡

确认接口名：

```bash
ip -br link
ip -br addr
```

以下假设公网接口为 `ens18`，内网 Trunk 为 `ens19`。如果名称不同，请先修改后续配置。

将 Trunk 接口设置为由 VLANGate 控制器管理，避免 NetworkManager 同时管理动态 VLAN 子接口：

```bash
mkdir -p /etc/NetworkManager/conf.d
cat > /etc/NetworkManager/conf.d/90-ovpn-mt-trunk.conf <<'EOF'
[keyfile]
unmanaged-devices=interface-name:ens19
EOF

nmcli general reload
nmcli device set ens19 managed no
modprobe 8021q
echo 8021q > /etc/modules-load.d/8021q.conf
ip link set ens19 up
```

不要对 `ens18` 执行 unmanaged、地址删除、迁移 Namespace 或 VLAN 父接口操作。确保 `ens19` 没有管理 IP 或默认路由。

## 5. 安装 VLANGate

从项目的 GitHub Release 下载适合架构的 Linux 安装包。x86_64 使用 `linux-amd64`，aarch64 使用 `linux-arm64`。

也可以从源码构建：

```bash
git clone https://github.com/wangliheng123/vlangate.git
cd vlangate
make test
make vet
make build
```

安装 openEuler 服务：

```bash
chmod 0750 scripts/*.sh
./scripts/install-openeuler.sh
```

安装程序会安装运行依赖、检测 OpenVPN/Easy-RSA 路径、生成配置文件模板，并安装 systemd unit。若 Easy-RSA 不在系统软件源中，安装脚本会给出提示；请先完成 Easy-RSA 安装，再继续 PKI 初始化。

## 6. 配置公网和 Trunk 接口

编辑配置：

```bash
vi /etc/ovpn-multitenant/config.json
```

关键字段示例：

```json
{
  "listen": "127.0.0.1:8088",
  "public_url": "https://vpn.example.com",
  "cookie_secure": true,
  "wan_interface": "ens18",
  "parent_interface": "ens19",
  "vpn_cidr": "10.8.0.0/24",
  "vpn_server_ip": "10.8.0.1",
  "client_start_ip": "10.8.0.10",
  "internal_openvpn_port": 1194,
  "external_port_base": 10000
}
```

保留配置文件中的状态文件、证书和可执行文件路径等其他字段。`wan_interface` 与 `parent_interface` 必须不同。`public_url` 应使用客户端可访问的 HTTPS 域名。

## 7. 初始化 PKI

确认 Easy-RSA 可执行：

```bash
command -v easyrsa || ls -l /opt/easy-rsa/easyrsa
```

首次安装时初始化 PKI：

```bash
./scripts/init-pki.sh
```

该操作会创建 CA、服务端证书、CRL 和 TLS-Crypt 密钥。CA 私钥位于 PKI 的 `private/ca.key`，必须限制访问并妥善备份。不要把 CA 私钥、用户私钥或生成的 `.ovpn` 文件放进代码仓库。

## 8. 启动 Controller

先执行配置检查：

```bash
/usr/local/sbin/ovpn-mt validate \
  -config /etc/ovpn-multitenant/config.json
```

启动服务：

```bash
systemctl daemon-reload
systemctl enable --now ovpn-mt-controller.service
systemctl status ovpn-mt-controller.service --no-pager
```

首次启动后读取管理员初始化 Token：

```bash
cat /var/lib/ovpn-multitenant/setup.token
```

通过 HTTPS 反向代理访问：

```text
https://vpn.example.com/setup
```

使用初始化 Token 创建管理员账户。Controller 默认只监听 `127.0.0.1:8088`，不要将该 HTTP 端口直接暴露到公网。

## 9. 配置 HTTPS 反向代理

可使用 Nginx 或 Caddy。Nginx 示例位于 `deploy/nginx-vhost.example.conf`。配置有效 TLS 证书后，确保反向代理将请求转发到 `127.0.0.1:8088`，并正确传递 `Host`、客户端地址和 HTTPS 协议信息。

公网入口还需要在上游路由器或 NAT 中映射 HTTPS TCP 443，以及各环境的 OpenVPN UDP 端口。环境 UDP 端口使用 `external_port_base + VLAN ID`，例如 VLAN 10 对应 UDP 10010。

如果客户端不在能够路由到服务器管理网段的网络，不要在 `.ovpn` 中使用私网管理地址。应使用公网域名/IP，并配置上游 UDP 转发及 Proxmox Firewall。

## 10. 创建第一个环境

登录管理员门户，创建环境 A。示例：

| 字段 | 示例值 |
|---|---|
| 环境 ID | `env-a` |
| 环境名称 | `内网环境 A` |
| VLAN ID | `10` |
| 服务端接口 IP/CIDR | `192.168.1.254/24` |
| 网关 | 留空（无下级路由时） |
| 额外网段 | 留空（无下级路由时） |

`192.168.1.254` 必须是 VLAN 10 中未被使用的地址。服务端接口 IP/CIDR 应属于 VLAN 10 的实际内网网段。

每个环境会创建自己的 Network Namespace、VLAN 子接口、veth、路由、nftables 规则和 OpenVPN 实例。不同环境可以使用相同的内网 CIDR 和网关地址。

## 11. 创建用户并下载配置

1. 管理员创建用户。
2. 为用户授予一个或多个环境的访问权限。
3. 可以为用户环境授权指定 VPN IP；留空时由系统从该环境地址池分配。
4. 用户登录门户并主动选择已授权环境。
5. 用户点击下载，获取个人 `.ovpn` 配置。
6. 在 Windows 或 macOS 的 OpenVPN Connect 中导入该配置并连接。

每个用户环境授权使用独立客户端证书。修改配置中的 UDP 端口不能绕过服务端授权。

## 12. 常用运维命令

查看 Controller：

```bash
systemctl status ovpn-mt-controller.service --no-pager
journalctl -u ovpn-mt-controller.service -n 100 --no-pager
```

查看环境：

```bash
ip netns list
mountpoint /run/netns/vpn-env-a
ip netns exec vpn-env-a ip -br link
ip netns exec vpn-env-a ip -br addr
ip netns exec vpn-env-a ip route
ip netns exec vpn-env-a ss -lunp
ip netns exec vpn-env-a nft list ruleset
systemctl status ovpn-mt-env@env-a.service --no-pager
journalctl -u ovpn-mt-env@env-a.service -n 100 --no-pager
```

宿主机上不一定能看到已移动到 Namespace 的 VLAN 子接口；在 Namespace 内，该接口会被命名为 `lan0`。

## 13. 防火墙与路由

- 放行 HTTPS TCP 443。
- 放行每个环境对应的 OpenVPN UDP 端口，例如 VLAN 10 的 UDP 10010。
- 确认 Proxmox Firewall、上游防火墙和物理交换机允许相关流量。
- 当前默认 SNAT 为环境网关地址，内网服务器看到的是环境接口地址，而不是 VPN 客户端原始 VPN IP。
- 如果有额外网段，应通过该 VLAN 内可达的下一跳配置路由；没有下级路由时，额外网段留空。
- 不要清空现有 nftables、firewalld 或 Proxmox Firewall 规则来排障。

## 14. 部署限制与安全说明

- 当前 Web/API 与特权网络操作运行在同一个 root 进程中；必须限制门户访问并通过 HTTPS 反向代理提供服务。
- CA 私钥由自动签发流程在 VPN 主机上使用。对安全要求较高的部署应采用离线 Root CA、Intermediate CA 或外部/HSM 签发服务。
- Session 存储在内存，状态存储在本地 JSON 文件，当前面向单节点部署。
- 还需要在目标 Proxmox、openEuler、物理交换机和 Windows/macOS OpenVPN Connect 组合上完成网络集成验收。
- 在生产部署前，请完成备份恢复、授权撤销、重叠网段隔离、回程流量、防火墙协同和安全审计。

详见 [SECURITY.md](SECURITY.md)、[安全模型](docs/SECURITY_MODEL.md) 和 [部署与运维限制](docs/PRODUCTION_READINESS.md)。
