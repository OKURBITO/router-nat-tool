#[cfg(windows)]
use std::os::windows::process::CommandExt;
use std::process::Command;

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

const FIREWALL_RULE_NAME: &str = "RouterNatTool";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FirewallState {
    Unknown,
    Allowed,
    NotAllowed,
}

/// Checks whether Windows Defender Firewall already has an enabled inbound Allow rule
/// matching the current executable path. Runs read-only with no UAC prompt.
#[cfg(windows)]
pub fn check_firewall_allowed() -> FirewallState {
    let Ok(exe_path) = std::env::current_exe() else {
        return FirewallState::Unknown;
    };
    let exe_str = exe_path.to_string_lossy().replace('\'', "''");

    let ps_script = format!(
        "$exe = '{exe_str}'; \
         $matched = Get-NetFirewallApplicationFilter -ErrorAction SilentlyContinue | \
           Where-Object {{ $_.Program -and ($_.Program -ieq $exe) }} | \
           ForEach-Object {{ $_ | Get-NetFirewallRule -ErrorAction SilentlyContinue }} | \
           Where-Object {{ $_.Direction -eq 'Inbound' -and $_.Action -eq 'Allow' -and $_.Enabled -eq 'True' }}; \
         if ($matched) {{ Write-Output 'ALLOWED' }} else {{ Write-Output 'NOT_ALLOWED' }}"
    );

    let mut cmd = Command::new("powershell");
    cmd.args(["-NoProfile", "-NonInteractive", "-Command", &ps_script]);
    cmd.creation_flags(CREATE_NO_WINDOW);

    match cmd.output() {
        Ok(out) if out.status.success() => {
            let stdout = String::from_utf8_lossy(&out.stdout);
            if stdout.lines().any(|l| l.trim() == "ALLOWED") {
                FirewallState::Allowed
            } else {
                FirewallState::NotAllowed
            }
        }
        _ => FirewallState::Unknown,
    }
}

#[cfg(not(windows))]
pub fn check_firewall_allowed() -> FirewallState {
    FirewallState::Allowed
}

/// Triggers a Windows UAC prompt to add an inbound Allow rule for the current executable
/// on both Private and Public profiles.
#[cfg(windows)]
pub fn request_firewall_allow() -> Result<String, String> {
    let exe_path = std::env::current_exe()
        .map_err(|e| format!("获取当前程序路径失败: {e}"))?;
    let exe_str = exe_path.to_string_lossy().replace('\'', "''");

    // Inner elevated script: remove stale rule of the same name, then add fresh inbound Allow rule.
    let inner_script = format!(
        "Remove-NetFirewallRule -DisplayName '{FIREWALL_RULE_NAME}' -ErrorAction SilentlyContinue; \
         New-NetFirewallRule -DisplayName '{FIREWALL_RULE_NAME}' -Direction Inbound -Action Allow \
           -Program '{exe_str}' -Profile Private,Public | Out-Null"
    );

    // Base64-encode as UTF-16LE for PowerShell -EncodedCommand to avoid any quoting/space issues.
    let utf16: Vec<u8> = inner_script
        .encode_utf16()
        .flat_map(|u| u.to_le_bytes())
        .collect();
    let encoded = base64_encode(&utf16);

    let launcher = format!(
        "$p = Start-Process -FilePath 'powershell.exe' \
         -ArgumentList '-NoProfile','-NonInteractive','-WindowStyle','Hidden','-EncodedCommand','{encoded}' \
         -Verb RunAs -Wait -PassThru; \
         exit $p.ExitCode"
    );

    let mut cmd = Command::new("powershell");
    cmd.args(["-NoProfile", "-NonInteractive", "-Command", &launcher]);
    cmd.creation_flags(CREATE_NO_WINDOW);

    let output = cmd
        .output()
        .map_err(|e| format!("启动 UAC 提权请求失败: {e}"))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        if stderr.contains("canceled by the user") || stderr.contains("已被用户取消") {
            return Err("用户取消了管理员授权".to_string());
        }
        return Err(format!(
            "防火墙放行失败 (exit {:?}): {}",
            output.status.code(),
            stderr.trim()
        ));
    }

    if check_firewall_allowed() == FirewallState::Allowed {
        Ok("已在 Windows 防火墙放行本程序（专用 + 公用网络入站）".to_string())
    } else {
        Err("命令已执行，但未检测到放行规则，请手动检查 Windows 防火墙".to_string())
    }
}

#[cfg(not(windows))]
pub fn request_firewall_allow() -> Result<String, String> {
    Ok("非 Windows 平台无需配置 Windows 防火墙".to_string())
}

#[cfg(windows)]
fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity((input.len() + 2) / 3 * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((triple >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3F) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((triple >> 6) & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(triple & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}
