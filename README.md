# Router NAT1 (FullCone) Tool

一个使用 **Rust + egui (`eframe`)** 编写的 Windows 桌面小工具，用于通过 SSH 连接华硕路由器（ASUSWRT，支持 `FULLCONENAT` 内核模块），一键开启/关闭 NAT1（Full Cone NAT）并进行本机 RFC 3489 STUN NAT 类型检测。

## 功能特性

- **SSH 路由器状态检测**：自动读取路由器型号、当前 `WAN` 接口及 IP（支持动态 CGNAT/PPPoE IP，不写死地址）、内核 `FULLCONENAT` 支持状态与当前规则启用状态。
- **一键开启 / 恢复 FullCone NAT (NAT1)**：动态获取当前 `wan0_ipaddr` 与拨号口，下发或清理 `POSTROUTING` / `PREROUTING` 的 `FULLCONENAT` 规则。
- **内置 RFC 3489 STUN 检测器**：无需外部依赖，直接通过 UDP STUN 测试区分 NAT1 (Full Cone)、NAT2 (Restricted Cone)、NAT3 (Port Restricted Cone)、NAT4 (Symmetric) 与 Open Internet。
- **零外部 SSH 库依赖**：调用 Windows 内置 OpenSSH 客户端，密码仅通过进程环境变量 `SSH_ASKPASS` 传递，不写入临时脚本文件。

## 编译运行

```bash
cargo build --release
```

编译产物位于 `target/release/router_nat_tool.exe`。

## 注意事项

- 首次运行检测 NAT 类型时，请确保 **Windows Defender 防火墙** 已放行本程序的入站连接，否则 STUN 换 IP / 换端口的回包会被本机防火墙拦截，导致 NAT1 被误判为 NAT3。
- 华硕原厂固件在重启或宽带重拨后会重置 `iptables` 规则，重拨后重新点击「一键开启 NAT1」即可。
