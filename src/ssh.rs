use serde::{Deserialize, Serialize};
use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

#[cfg(windows)]
use std::os::windows::process::CommandExt;

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

static ASKPASS_COUNTER: AtomicU64 = AtomicU64::new(1);

const WAN_DETECT_SNIPPET: &str = r#"
WAN_IF=$(nvram get wan0_gw_ifname 2>/dev/null)
if [ -z "$WAN_IF" ]; then
  WAN_PROTO=$(nvram get wan0_proto 2>/dev/null)
  case "$WAN_PROTO" in
    pppoe|pptp|l2tp) WAN_IF=$(nvram get wan0_pppoe_ifname 2>/dev/null) ;;
  esac
fi
[ -z "$WAN_IF" ] && WAN_IF=$(nvram get wan0_ifname 2>/dev/null)
[ -z "$WAN_IF" ] && WAN_IF="ppp0"
WAN_IP=$(nvram get wan0_ipaddr 2>/dev/null)
"#;

struct TempFileGuard(PathBuf);

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SshConfig {
    pub host: String,
    pub port: u16,
    pub username: String,
    #[serde(default)]
    pub password: String,
}

impl Default for SshConfig {
    fn default() -> Self {
        Self {
            host: "192.168.50.1".to_string(),
            port: 22,
            username: "admin".to_string(),
            password: String::new(),
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct RouterStatus {
    pub model: String,
    pub firmware: String,
    pub wan_if: String,
    pub wan_ip: String,
    pub kernel_supports_fullcone: bool,
    pub postrouting_enabled: bool,
    pub prerouting_enabled: bool,
}

impl RouterStatus {
    pub fn is_fullcone_active(&self) -> bool {
        self.postrouting_enabled && self.prerouting_enabled
    }

    pub fn is_cgnat(&self) -> bool {
        if let Ok(ip) = self.wan_ip.parse::<std::net::Ipv4Addr>() {
            let octets = ip.octets();
            octets[0] == 100 && (64..=127).contains(&octets[1])
        } else {
            false
        }
    }
}

fn run_ssh_command(cfg: &SshConfig, remote_cmd: &str) -> Result<String, String> {
    let host = cfg.host.trim();
    let username = cfg.username.trim();
    if host.is_empty() || username.is_empty() {
        return Err("请先填写路由器 IP 和 SSH 账号".to_string());
    }
    if host.starts_with('-') || username.starts_with('-') {
        return Err("路由器 IP 或 SSH 账号不能以 '-' 开头".to_string());
    }

    let current_exe = std::env::current_exe()
        .map_err(|e| format!("获取当前程序路径失败: {e}"))?;

    // Create a tiny temp .cmd wrapper in %TEMP% that invokes this exe in askpass mode.
    // The password is passed only via process environment variable and never written to disk.
    let temp_dir = std::env::temp_dir();
    let seq = ASKPASS_COUNTER.fetch_add(1, Ordering::Relaxed);
    let askpass_path = temp_dir.join(format!(
        "router_nat_askpass_{}_{}.cmd",
        std::process::id(),
        seq
    ));
    let wrapper_content = "@echo off\r\n\"%ROUTER_NAT_EXE%\"\r\n";
    fs::write(&askpass_path, wrapper_content)
        .map_err(|e| format!("创建临时 askpass 辅助文件失败: {e}"))?;
    let _guard = TempFileGuard(askpass_path.clone());

    let mut cmd = Command::new("ssh");
    cmd.args([
        "-o",
        "StrictHostKeyChecking=accept-new",
        "-o",
        "ConnectTimeout=8",
        "-o",
        "BatchMode=no",
        "-o",
        "NumberOfPasswordPrompts=1",
        "-p",
        &cfg.port.to_string(),
        "--",
        &format!("{username}@{host}"),
        remote_cmd,
    ]);

    cmd.env("SSH_ASKPASS", &askpass_path)
        .env("SSH_ASKPASS_REQUIRE", "force")
        .env("DISPLAY", "1")
        .env("ROUTER_NAT_ASKPASS_MODE", "1")
        .env("ROUTER_NAT_SSH_PASS", &cfg.password)
        .env("ROUTER_NAT_EXE", &current_exe);

    #[cfg(windows)]
    cmd.creation_flags(CREATE_NO_WINDOW);

    let output = cmd
        .output()
        .map_err(|e| format!("无法启动 ssh.exe（请确认系统已启用 OpenSSH 客户端）: {e}"))?;

    let stdout = String::from_utf8_lossy(&output.stdout).to_string();
    let stderr = String::from_utf8_lossy(&output.stderr).to_string();

    if !output.status.success() {
        let filtered_err: String = stderr
            .lines()
            .filter(|l| !l.contains("Permanently added"))
            .collect::<Vec<_>>()
            .join("\n");
        return Err(format!(
            "SSH 执行失败 (exit {:?}): {}",
            output.status.code(),
            if filtered_err.trim().is_empty() {
                stdout.trim()
            } else {
                filtered_err.trim()
            }
        ));
    }

    Ok(stdout)
}

pub fn check_router_status(cfg: &SshConfig) -> Result<RouterStatus, String> {
    let script = format!(
        r#"
echo "MODEL=$(nvram get productid 2>/dev/null)"
echo "FIRM=$(nvram get firmver 2>/dev/null).$(nvram get buildno 2>/dev/null)_$(nvram get extendno 2>/dev/null)"
{WAN_DETECT_SNIPPET}
echo "WAN_IF=$WAN_IF"
echo "WAN_IP=$WAN_IP"
if grep -qw FULLCONENAT /proc/net/ip_tables_targets 2>/dev/null; then
  echo "KERNEL_FC=1"
else
  echo "KERNEL_FC=0"
fi
if iptables -t nat -S POSTROUTING 2>/dev/null | grep -q -- "-o ${{WAN_IF}} .*FULLCONENAT"; then
  echo "POST_FC=1"
else
  echo "POST_FC=0"
fi
if iptables -t nat -S PREROUTING 2>/dev/null | grep -q -- "-i ${{WAN_IF}} .*FULLCONENAT"; then
  echo "PRE_FC=1"
else
  echo "PRE_FC=0"
fi
"#
    );

    let out = run_ssh_command(cfg, &script)?;
    let mut status = RouterStatus::default();

    for line in out.lines() {
        if let Some((k, v)) = line.trim().split_once('=') {
            match k {
                "MODEL" => status.model = v.to_string(),
                "FIRM" => status.firmware = v.to_string(),
                "WAN_IF" => status.wan_if = v.to_string(),
                "WAN_IP" => status.wan_ip = v.to_string(),
                "KERNEL_FC" => status.kernel_supports_fullcone = v == "1",
                "POST_FC" => status.postrouting_enabled = v == "1",
                "PRE_FC" => status.prerouting_enabled = v == "1",
                _ => {}
            }
        }
    }

    Ok(status)
}

pub fn enable_fullcone(cfg: &SshConfig) -> Result<String, String> {
    let script = format!(
        r#"
set -e
modprobe xt_FULLCONENAT 2>/dev/null || true
if ! grep -qw FULLCONENAT /proc/net/ip_tables_targets 2>/dev/null; then
  echo "当前路由器内核不支持 FULLCONENAT" >&2
  exit 1
fi
{WAN_DETECT_SNIPPET}
if [ -z "$WAN_IP" ]; then
  echo "无法获取 wan0_ipaddr" >&2
  exit 1
fi
iptables -t nat -C POSTROUTING ! -s "${{WAN_IP}}/32" -o "${{WAN_IF}}" -j FULLCONENAT 2>/dev/null || \
  iptables -t nat -I POSTROUTING 1 ! -s "${{WAN_IP}}/32" -o "${{WAN_IF}}" -j FULLCONENAT
iptables -t nat -C PREROUTING -i "${{WAN_IF}}" -j FULLCONENAT 2>/dev/null || \
  iptables -t nat -A PREROUTING -i "${{WAN_IF}}" -j FULLCONENAT
echo "已成功在 ${{WAN_IF}} (WAN_IP=${{WAN_IP}}) 启用 FULLCONENAT 规则"
"#
    );

    run_ssh_command(cfg, &script)
}

pub fn disable_fullcone(cfg: &SshConfig) -> Result<String, String> {
    let script = format!(
        r#"
{WAN_DETECT_SNIPPET}
iptables -t nat -S POSTROUTING 2>/dev/null | grep -E -- "-o ${{WAN_IF}} (.* )?-j FULLCONENAT" | sed 's/^-A /-D /' | while read -r rule; do
  iptables -t nat $rule 2>/dev/null || true
done
iptables -t nat -S PREROUTING 2>/dev/null | grep -E -- "-i ${{WAN_IF}} (.* )?-j FULLCONENAT" | sed 's/^-A /-D /' | while read -r rule; do
  iptables -t nat $rule 2>/dev/null || true
done
echo "已移除 ${{WAN_IF}} 上的 FULLCONENAT 规则，恢复默认 MASQUERADE"
"#
    );

    run_ssh_command(cfg, &script)
}
