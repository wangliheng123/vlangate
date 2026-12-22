# VLANGate

**面向 Linux 的多租户 VPN 网络网关。** VLANGate 使用 802.1Q VLAN、Linux Network Namespace、按环境隔离的 VPN 服务实例和自助门户，为不同用户提供相互隔离的内网接入环境。

VLANGate 与独立安装的 OpenVPN® Community Edition 集成，使用 TUN 模式兼容 Windows 和 macOS 上的 OpenVPN Connect。VLANGate 不包含 OpenVPN 守护进程，也不修改其源码。

> **项目状态：首个公开版本（0.1.0）。** 本项目管理主机网络、VPN 证书和用户访问权限。部署到生产网络前，应根据目标平台完成网络集成验收、安全评审、备份恢复演练和访问控制审计。当前实现的限制见 [部署与运维限制](docs/PRODUCTION_READINESS.md)。

**OpenVPN® 是 OpenVPN Inc. 的注册商标。** VLANGate 是独立项目，与 OpenVPN Inc. 没有隶属、赞助或背书关系。

## 功能概览

- 一个内网环境对应一个 VLAN、一个 Linux Network Namespace 和一个 OpenVPN 服务实例；多个用户可以共享该环境。
- 一个用户可以被授权访问多个环境，每个“用户 × 环境”拥有独立客户端证书、VPN IP 和客户端配置。
- 用户登录门户后，主动选择已授权环境并下载个人 `.ovpn` 配置。
- 管理员可以创建和删除环境、创建用户、分配 VPN IP、授予或撤销环境访问权限。
- 撤销授权会禁止再次下载配置、阻断对应 VPN IP、删除客户端 CCD、吊销证书、更新 CRL 并终止现有会话。
- 不同环境可以使用相同的内网 CIDR、网关地址和主机地址，因为每个环境具有独立网络命名空间、路由表和 conntrack。
- VLAN 子接口创建在专用 Trunk 网卡上；公网/管理网卡与 Trunk 网卡必须分离。

## 架构

```text
Windows / macOS 客户端（OpenVPN Connect，TUN）
                    |
                 HTTPS 门户
                    |
            各环境独立 UDP 入口
                    |
        宿主机 nftables DNAT / 转发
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
    内网 A         内网 B         内网 C
```

**一个环境对应一个 VPN 实例，不是一个用户对应一个实例。** 每个环境的网络命名空间隔离接口、路由、nftables 和 conntrack，从而允许不同租户使用重叠的 RFC1918 网段。

详见 [架构说明](docs/ARCHITECTURE.md)。

## 环境要求

- 支持 Network Namespace、veth、802.1Q VLAN、TUN、nftables 和 iproute2 的 Linux 主机。
- 一张公网/管理网卡和一张独立的 VLAN Trunk 网卡；两者不能相同。
- systemd。
- OpenVPN Community Edition 2.6 或兼容版本。
- Easy-RSA 3.x 或兼容 PKI 工具。
- Nginx 或 Caddy 等 HTTPS 反向代理。
- 如运行在 Proxmox VE，虚拟机网卡应连接到 VLAN-aware Bridge，并配置 Guest Trunk。

当前网络控制器以 root 权限运行，需要在宿主机 Mount Namespace 中创建命名网络命名空间。门户进程与特权网络操作尚未拆分，因此必须限制门户访问并通过 HTTPS 反向代理提供服务。不要将其 HTTP 监听端口直接暴露到不可信网络。更多信息见 [安全模型](docs/SECURITY_MODEL.md)。

## 快速开始

完整的 openEuler 24.03 安装步骤见 [openEuler 24.03 安装指南](README_OPENEULER_24.03.md)。其他发行版请参考对应发行版的包管理方式，并确保安装所有运行依赖。

典型安装流程：

1. 在虚拟化平台配置 VLAN-aware Bridge 和 Guest Trunk 网卡。
2. 保留公网/管理网卡（例如 `ens18`），另设专用内网 Trunk 网卡（例如 `ens19`）。
3. 安装 OpenVPN、iproute2、nftables、Easy-RSA、Nginx 和系统工具。
4. 安装 VLANGate，编辑 `/etc/ovpn-multitenant/config.json`。
5. 首次部署时初始化 PKI，并妥善保护 CA 私钥。
6. 启动 Controller，通过 HTTPS 反向代理访问门户并初始化管理员。
7. 管理员创建环境、创建用户并授权；用户登录门户后主动下载自己的 `.ovpn` 配置。

不要直接复制示例网卡和 IP。错误的 Trunk 或 WAN 配置可能导致远程管理中断。

## 从源码构建

项目使用 Go Modules，模块路径为 `github.com/wangliheng123/vlangate`。

```bash
git clone https://github.com/wangliheng123/vlangate.git
cd vlangate
make test
make vet
make build
./bin/ovpn-mt version
```

仓库不提交预编译二进制、PKI 材料、生成的客户端配置、运行时状态或部署凭据。Release 工作流构建 Linux amd64 和 arm64 产物。

## 用户访问和授权

- 管理员可以为用户授权一个或多个环境。
- 每个用户环境授权可以手动指定 VPN IP，也可以由系统在该环境地址池内分配。
- 用户必须登录门户并主动选择环境下载配置；下载接口会检查登录会话和授权状态。
- 一个环境的配置不能因为修改远端 UDP 端口就访问另一个环境；服务端还会校验证书、CRL 和 CCD。
- 撤销授权在服务端执行。用户已经下载的 `.ovpn` 文件无法被远程删除，但其证书和现有会话可以在服务端被撤销。

## 安全与运维注意事项

- `.ovpn` 文件包含客户端私钥，应当作为密码保管；不要通过普通邮件或公开工单传递。
- 当前自动签发流程会在 VPN 主机上使用 CA 私钥。更严格的部署应使用离线 Root CA、在线 Intermediate CA 或外部/HSM 签发服务。
- 用户 Session 存储在内存；控制器重启后，用户需要重新登录。
- 状态存储为本地 JSON 文件，当前面向单节点部署，不提供集群一致性或高可用。
- 当前 Web/API 与特权网络操作运行在同一个 root 进程中。正式向不可信用户开放前，应完成特权网络 Helper 拆分和独立安全评审。
- Controller 应绑定 loopback，并通过 HTTPS 反向代理访问。
- 本项目管理自己的 nftables 规则；现有 firewalld、UFW 或 Proxmox Firewall 仍可能影响转发流量。
- 部署前请阅读 [SECURITY.md](SECURITY.md)、[安全模型](docs/SECURITY_MODEL.md) 和 [部署与运维限制](docs/PRODUCTION_READINESS.md)。

## 文档

- [openEuler 24.03 安装指南](README_OPENEULER_24.03.md)
- [架构说明](docs/ARCHITECTURE.md)
- [安全模型](docs/SECURITY_MODEL.md)
- [部署与运维限制](docs/PRODUCTION_READINESS.md)
- [第三方声明](THIRD_PARTY_NOTICES.md)
- [贡献指南](CONTRIBUTING.md)
- [GitHub 仓库发布指南](docs/PUBLISH_TO_GITHUB.md)

## 开发检查

```bash
make test
make race
make vet
make build
make check-shell
make check-source
```

这些检查不能替代需要 root 权限的真实网络集成测试。请使用隔离测试主机和 VLAN；不要在生产或只能通过远程管理的主机上运行破坏性网络测试。

## 许可证

VLANGate 自有源码采用 Apache License 2.0，见 [LICENSE](LICENSE)。OpenVPN Community Edition、Easy-RSA、nftables、iproute2 和 Linux Kernel 等运行依赖是独立项目，各自遵循其许可证，详见 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)。
