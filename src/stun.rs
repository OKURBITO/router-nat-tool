use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4, ToSocketAddrs, UdpSocket};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const STUN_MAGIC_COOKIE: u32 = 0x2112_A442;
const STUN_BINDING_REQUEST: u16 = 0x0001;
const STUN_BINDING_SUCCESS: u16 = 0x0101;
const STUN_BINDING_ERROR: u16 = 0x0111;
const STUN_IO_TIMEOUT: Duration = Duration::from_millis(1200);

static TID_COUNTER: AtomicU64 = AtomicU64::new(1);

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NatType {
    OpenInternet,
    SymmetricUdpFirewall,
    FullCone,
    RestrictedCone,
    PortRestrictedCone,
    Symmetric,
    UdpBlocked,
    Unknown(String),
}

impl NatType {
    pub fn display_cn(&self) -> String {
        match self {
            NatType::OpenInternet => "公网直连 (Open Internet)".to_string(),
            NatType::SymmetricUdpFirewall => {
                "公网防火墙拦截 (Symmetric UDP Firewall)".to_string()
            }
            NatType::FullCone => "NAT1 — 全锥型 (Full Cone NAT)".to_string(),
            NatType::RestrictedCone => "NAT2 — 受限锥型 (Restricted Cone NAT)".to_string(),
            NatType::PortRestrictedCone => {
                "NAT3 — 端口受限锥型 (Port Restricted Cone NAT)".to_string()
            }
            NatType::Symmetric => "NAT4 — 对称型 (Symmetric NAT)".to_string(),
            NatType::UdpBlocked => "UDP 受阻 / STUN 无响应".to_string(),
            NatType::Unknown(s) => format!("未知 ({s})"),
        }
    }
}

#[derive(Clone, Debug)]
pub struct StunTestResult {
    pub nat_type: NatType,
    #[allow(dead_code)]
    pub server: String,
    pub local_addr: String,
    pub mapped_addr: Option<String>,
    pub detail_logs: Vec<String>,
}

#[derive(Debug)]
struct StunReply {
    src: SocketAddrV4,
    mapped: Option<SocketAddrV4>,
    changed: Option<SocketAddrV4>,
}

fn make_tid() -> [u8; 12] {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0);
    let cnt = TID_COUNTER.fetch_add(1, Ordering::Relaxed);
    let mut tid = [0u8; 12];
    tid[0..8].copy_from_slice(&nanos.to_be_bytes());
    tid[8..12].copy_from_slice(&(cnt as u32).to_be_bytes());
    tid
}

fn stun_request(
    sock: &UdpSocket,
    target: SocketAddrV4,
    change_ip: bool,
    change_port: bool,
    retries: usize,
) -> Option<StunReply> {
    let tid = make_tid();
    let mut pkt = Vec::with_capacity(28);
    let has_change = change_ip || change_port;
    let attr_len: u16 = if has_change { 8 } else { 0 };

    pkt.extend_from_slice(&STUN_BINDING_REQUEST.to_be_bytes());
    pkt.extend_from_slice(&attr_len.to_be_bytes());
    pkt.extend_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
    pkt.extend_from_slice(&tid);

    if has_change {
        let mut flags: u32 = 0;
        if change_ip {
            flags |= 0x04;
        }
        if change_port {
            flags |= 0x02;
        }
        pkt.extend_from_slice(&0x0003u16.to_be_bytes()); // CHANGE-REQUEST
        pkt.extend_from_slice(&4u16.to_be_bytes());
        pkt.extend_from_slice(&flags.to_be_bytes());
    }

    let mut buf = [0u8; 2048];
    for _ in 0..retries {
        if sock.send_to(&pkt, target).is_err() {
            continue;
        }
        let deadline = Instant::now() + STUN_IO_TIMEOUT;
        loop {
            let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
                break;
            };
            if remaining.is_zero() {
                break;
            }
            let _ = sock.set_read_timeout(Some(remaining));

            match sock.recv_from(&mut buf) {
                Ok((n, SocketAddr::V4(src))) if n >= 20 => {
                    if buf[8..20] != tid {
                        // Ignore stale packets from previous tests
                        continue;
                    }
                    let msg_type = u16::from_be_bytes([buf[0], buf[1]]);
                    if msg_type == STUN_BINDING_ERROR {
                        return None;
                    }
                    if msg_type != STUN_BINDING_SUCCESS {
                        continue;
                    }

                    let mut plain_mapped = None;
                    let mut xor_mapped = None;
                    let mut changed = None;
                    let mut pos = 20usize;
                    while pos + 4 <= n {
                        let atype = u16::from_be_bytes([buf[pos], buf[pos + 1]]);
                        let alen = u16::from_be_bytes([buf[pos + 2], buf[pos + 3]]) as usize;
                        pos += 4;
                        if pos + alen > n {
                            break;
                        }
                        let val = &buf[pos..pos + alen];
                        if alen >= 8 && val[1] == 0x01 {
                            // IPv4 address family (0x01)
                            match atype {
                                0x0001 => {
                                    // MAPPED-ADDRESS
                                    let port = u16::from_be_bytes([val[2], val[3]]);
                                    let ip = Ipv4Addr::new(val[4], val[5], val[6], val[7]);
                                    plain_mapped = Some(SocketAddrV4::new(ip, port));
                                }
                                0x0020 => {
                                    // XOR-MAPPED-ADDRESS
                                    let port = u16::from_be_bytes([val[2], val[3]])
                                        ^ ((STUN_MAGIC_COOKIE >> 16) as u16);
                                    let raw_ip =
                                        u32::from_be_bytes([val[4], val[5], val[6], val[7]]);
                                    let ip = Ipv4Addr::from(raw_ip ^ STUN_MAGIC_COOKIE);
                                    xor_mapped = Some(SocketAddrV4::new(ip, port));
                                }
                                0x0005 | 0x802c => {
                                    // CHANGED-ADDRESS / OTHER-ADDRESS
                                    let port = u16::from_be_bytes([val[2], val[3]]);
                                    let ip = Ipv4Addr::new(val[4], val[5], val[6], val[7]);
                                    changed = Some(SocketAddrV4::new(ip, port));
                                }
                                _ => {}
                            }
                        }
                        pos += (alen + 3) & !3;
                    }
                    return Some(StunReply {
                        src,
                        mapped: xor_mapped.or(plain_mapped),
                        changed,
                    });
                }
                Ok(_) => continue,
                Err(_) => break, // timeout -> retry send
            }
        }
    }
    None
}

fn get_local_outbound_ip(target: SocketAddrV4) -> Option<Ipv4Addr> {
    let s = UdpSocket::bind("0.0.0.0:0").ok()?;
    s.connect(target).ok()?;
    match s.local_addr().ok()?.ip() {
        IpAddr::V4(v4) => Some(v4),
        _ => None,
    }
}

pub fn detect_nat_type(server_str: &str) -> StunTestResult {
    let mut logs = Vec::new();
    let server_clean = server_str.trim();
    let target_str = if server_clean.contains(':') {
        server_clean.to_string()
    } else {
        format!("{server_clean}:3478")
    };

    let resolved: Vec<SocketAddrV4> = match target_str.to_socket_addrs() {
        Ok(iter) => iter
            .filter_map(|a| match a {
                SocketAddr::V4(v4) => Some(v4),
                _ => None,
            })
            .collect(),
        Err(e) => {
            logs.push(format!("DNS 解析失败 ({target_str}): {e}"));
            return StunTestResult {
                nat_type: NatType::UdpBlocked,
                server: target_str,
                local_addr: "-".to_string(),
                mapped_addr: None,
                detail_logs: logs,
            };
        }
    };

    let Some(server_addr) = resolved.first().copied() else {
        logs.push(format!("未解析到 IPv4 地址: {target_str}"));
        return StunTestResult {
            nat_type: NatType::UdpBlocked,
            server: target_str,
            local_addr: "-".to_string(),
            mapped_addr: None,
            detail_logs: logs,
        };
    };

    logs.push(format!("STUN 服务器: {target_str} -> {server_addr}"));

    let sock = match UdpSocket::bind("0.0.0.0:0") {
        Ok(s) => s,
        Err(e) => {
            logs.push(format!("绑定本地 UDP 端口失败: {e}"));
            return StunTestResult {
                nat_type: NatType::Unknown(e.to_string()),
                server: target_str,
                local_addr: "-".to_string(),
                mapped_addr: None,
                detail_logs: logs,
            };
        }
    };
    let _ = sock.set_read_timeout(Some(STUN_IO_TIMEOUT));
    let _ = sock.set_write_timeout(Some(STUN_IO_TIMEOUT));

    let local_port = sock.local_addr().map(|a| a.port()).unwrap_or(0);
    let local_ip = get_local_outbound_ip(server_addr).unwrap_or(Ipv4Addr::UNSPECIFIED);
    let local_addr_str = format!("{local_ip}:{local_port}");
    logs.push(format!("本地端点: {local_addr_str}"));

    // Test I: Binding Request to primary IP:Port
    let Some(r1) = stun_request(&sock, server_addr, false, false, 3) else {
        logs.push("Test I 超时：未收到 STUN 服务器响应".to_string());
        return StunTestResult {
            nat_type: NatType::UdpBlocked,
            server: target_str,
            local_addr: local_addr_str,
            mapped_addr: None,
            detail_logs: logs,
        };
    };

    let Some(mapped1) = r1.mapped else {
        logs.push("Test I 响应缺少 MAPPED-ADDRESS".to_string());
        return StunTestResult {
            nat_type: NatType::Unknown("缺少映射地址".to_string()),
            server: target_str,
            local_addr: local_addr_str,
            mapped_addr: None,
            detail_logs: logs,
        };
    };

    logs.push(format!(
        "Test I 成功: 公网映射={mapped1}, 备用节点={:?}",
        r1.changed
    ));

    if *mapped1.ip() == local_ip && mapped1.port() == local_port {
        logs.push("本地地址与公网映射地址一致，继续 Test II 检查防火墙...".to_string());
        if let Some(r2) = stun_request(&sock, server_addr, true, true, 2) {
            if r2.src.ip() != server_addr.ip() && r2.src.port() != server_addr.port() {
                logs.push(format!("Test II 成功 ({}) -> Open Internet", r2.src));
                return StunTestResult {
                    nat_type: NatType::OpenInternet,
                    server: target_str,
                    local_addr: local_addr_str,
                    mapped_addr: Some(mapped1.to_string()),
                    detail_logs: logs,
                };
            }
        }
        logs.push("Test II 未收到异源回包 -> Symmetric UDP Firewall".to_string());
        return StunTestResult {
            nat_type: NatType::SymmetricUdpFirewall,
            server: target_str,
            local_addr: local_addr_str,
            mapped_addr: Some(mapped1.to_string()),
            detail_logs: logs,
        };
    }

    // Test II: Change IP + Change Port
    let mut rfc3489_unsupported = false;
    if let Some(r2) = stun_request(&sock, server_addr, true, true, 2) {
        if r2.src.ip() != server_addr.ip() && r2.src.port() != server_addr.port() {
            logs.push(format!(
                "Test II 成功: 收到不同 IP 与端口 ({}) 的回包 -> NAT1 (Full Cone)",
                r2.src
            ));
            return StunTestResult {
                nat_type: NatType::FullCone,
                server: target_str,
                local_addr: local_addr_str,
                mapped_addr: Some(mapped1.to_string()),
                detail_logs: logs,
            };
        } else {
            rfc3489_unsupported = true;
            logs.push(format!(
                "Test II 收到同源回复 ({})，该 STUN 服务器不支持 RFC 3489 换 IP 测试，建议更换 stun.miwifi.com:3478",
                r2.src
            ));
        }
    } else {
        logs.push("Test II (换 IP + 换端口) 超时无回包".to_string());
    }

    // Test I-B: Send Binding Request to CHANGED-ADDRESS to distinguish Symmetric NAT
    let mut test_1b_ok = false;
    if let Some(changed_addr) = r1.changed {
        if let Some(r1b) = stun_request(&sock, changed_addr, false, false, 2) {
            if let Some(mapped2) = r1b.mapped {
                test_1b_ok = true;
                logs.push(format!("Test I-B ({changed_addr}) 映射={mapped2}"));
                if mapped2 != mapped1 {
                    logs.push("两次映射地址/端口不同 -> NAT4 (Symmetric NAT)".to_string());
                    return StunTestResult {
                        nat_type: NatType::Symmetric,
                        server: target_str,
                        local_addr: local_addr_str,
                        mapped_addr: Some(mapped1.to_string()),
                        detail_logs: logs,
                    };
                }
            }
        } else {
            logs.push(format!("Test I-B ({changed_addr}) 超时"));
        }
    } else {
        rfc3489_unsupported = true;
        logs.push("STUN 服务器未返回 CHANGED-ADDRESS，无法区分对称型 NAT".to_string());
    }

    if rfc3489_unsupported || !test_1b_ok {
        return StunTestResult {
            nat_type: NatType::Unknown("STUN 服务器不支持完整 RFC 3489 检测或备用节点不可达".to_string()),
            server: target_str,
            local_addr: local_addr_str,
            mapped_addr: Some(mapped1.to_string()),
            detail_logs: logs,
        };
    }

    // Test III: Change Port only
    if let Some(r3) = stun_request(&sock, server_addr, false, true, 2) {
        if r3.src.port() != server_addr.port() {
            logs.push(format!(
                "Test III 成功: 收到同 IP 不同端口 ({}) 回包 -> NAT2 (Restricted Cone)",
                r3.src
            ));
            return StunTestResult {
                nat_type: NatType::RestrictedCone,
                server: target_str,
                local_addr: local_addr_str,
                mapped_addr: Some(mapped1.to_string()),
                detail_logs: logs,
            };
        }
    } else {
        logs.push("Test III (仅换端口) 超时无回包 -> NAT3 (Port Restricted Cone)".to_string());
    }

    StunTestResult {
        nat_type: NatType::PortRestrictedCone,
        server: target_str,
        local_addr: local_addr_str,
        mapped_addr: Some(mapped1.to_string()),
        detail_logs: logs,
    }
}
