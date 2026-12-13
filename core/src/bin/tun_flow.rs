//! Milestone: TUN mode in Rust — utun + L3 forwarding + local DNS.
//!
//! usage: sudo env ZJU_CONNECT_PASSWORD=... tun_flow <server:port> <username>
//!          [--route <host-or-cidr>]... [--test <url>] [--seconds N]
//!
//! Needs root: utun creation, the <clientIP>:53 DNS listener and routes.

use std::collections::HashMap;
use std::net::{Ipv4Addr, UdpSocket, ToSocketAddrs};
use std::sync::{mpsc, Arc, Mutex};
use std::time::{Duration, Instant};

fn main() {
    let mut args = std::env::args().skip(1);
    let server = args.next().unwrap_or_else(|| "vpn.example.com:4430".into());
    let username = args.next().unwrap_or_default();
    let password = std::env::var("ZJU_CONNECT_PASSWORD").unwrap_or_default();
    let mut routes: Vec<String> = Vec::new();
    let mut test_url: Option<String> = None;
    let mut seconds = 45u64;
    while let Some(flag) = args.next() {
        match flag.as_str() {
            "--route" => routes.push(args.next().unwrap_or_default()),
            "--test" => test_url = args.next(),
            "--seconds" => {
                seconds = args
                    .next()
                    .and_then(|v| v.parse().ok())
                    .unwrap_or(45)
            }
            other => {
                eprintln!("unknown argument: {other}");
                std::process::exit(2);
            }
        }
    }
    if username.is_empty() || password.is_empty() {
        eprintln!("usage: tun_flow <server:port> <username> [--route host] [--test url] [--seconds N]");
        std::process::exit(2);
    }
    if let Err(e) = run(
        &server,
        &username,
        &password,
        &routes,
        test_url.as_deref(),
        seconds,
    ) {
        eprintln!("TUN FAILED: {e}");
        std::process::exit(1);
    }
}

fn run(
    server: &str,
    username: &str,
    password: &str,
    route_specs: &[String],
    test_url: Option<&str>,
    seconds: u64,
) -> Result<(), String> {
    let session = zju_connect_core::login(server, username, password)?;
    println!("login OK: token {} bytes", session.token.len());

    // Server-provided DNS from rclist.csp.
    let dns_xml = zju_connect_core::fetch(&session, "/por/rclist.csp")?;
    let dns_info = zju_connect_core::parse_server_info(&dns_xml);
    let dns_ip: Option<Ipv4Addr> = dns_info
        .dns_servers
        .iter()
        .map(|s| s.trim())
        .find(|s| !s.is_empty() && *s != "0.0.0.0")
        .and_then(|s| s.split(':').next().unwrap_or(s).parse().ok());
    println!(
        "rclist: {} dns server(s), {} dns rule(s), upstream {}",
        dns_info.dns_servers.len(),
        dns_info.dns_rules.len(),
        dns_ip
            .map(|ip| ip.to_string())
            .unwrap_or_else(|| "none".into())
    );

    // requestIP connection must stay open for the life of the session.
    let (ip, _ip_conn) = zju_connect_core::request_ip(&session)?;
    let ip_reverse = [ip[3], ip[2], ip[1], ip[0]];

    let send_conn = zju_connect_core::send_conn(&session, &ip_reverse)?;
    let recv_conn = zju_connect_core::recv_conn(&session, &ip_reverse)?;
    println!(
        "L3 tunnel up (client {}.{}.{}.{})",
        ip[0], ip[1], ip[2], ip[3]
    );

    let mut utun = zju_connect_core::Utun::create()?;
    utun.configure(ip, 1400)?;
    // The line zc-tun.sh greps for.
    println!("Interface Name: {}, index {}", utun.name, utun.index);

    let mut added: Vec<(String, bool)> = Vec::new();
    for spec in route_specs {
        let target = resolve_route_target(spec)?;
        let host = !target.contains('/');
        utun.add_route(&target, host)?;
        println!("route: {target} -> {}", utun.name);
        added.push((target, host));
    }

    let mut utun_write_file = utun.try_clone()?;
    let mut utun_read_file = utun.try_clone()?;

    let mut send_conn = send_conn;
    let mut recv_conn = recv_conn;
    send_conn.set_timeouts(None, None);
    recv_conn.set_timeouts(None, None);
    let (send_writer, _send_reader) = send_conn.split()?;
    let (_recv_writer, mut recv_reader) = recv_conn.split()?;
    let send_writer = Arc::new(Mutex::new(send_writer));
    let pending: Arc<Mutex<HashMap<u16, mpsc::Sender<Vec<u8>>>>> =
        Arc::new(Mutex::new(HashMap::new()));

    // One reader: DNS replies go to the DNS thread, everything else to utun.
    {
        let pending = Arc::clone(&pending);
        std::thread::spawn(move || {
            let mut buf = [0u8; 1600];
            loop {
                match recv_reader.read_app(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        if let Some(udp) = zju_connect_core::parse_ipv4_udp(&buf[..n]) {
                            if udp.sport == 53 {
                                let tx = pending.lock().unwrap().get(&udp.dport).cloned();
                                if let Some(tx) = tx {
                                    let _ = tx.send(udp.payload.to_vec());
                                    continue;
                                }
                            }
                        }
                        if zju_connect_core::write_utun_packet(&mut utun_write_file, &buf[..n]).is_err() {
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
        });
    }

    // utun -> server.
    {
        let send_writer = Arc::clone(&send_writer);
        std::thread::spawn(move || {
            let mut buf = [0u8; 1604];
            loop {
                match zju_connect_core::read_utun_packet(&mut utun_read_file, &mut buf) {
                    Ok(n) => {
                        if send_writer
                            .lock()
                            .unwrap()
                            .write_app(&buf[..n])
                            .is_err()
                        {
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
        });
    }

    // Local DNS on <clientIP>:53, as zc-tun.sh expects.
    if let Some(dns_ip) = dns_ip {
        let send_writer = Arc::clone(&send_writer);
        let pending = Arc::clone(&pending);
        std::thread::spawn(move || dns_loop(ip, dns_ip, pending, send_writer));
    }

    let started = Instant::now();
    if let Some(url) = test_url {
        std::thread::sleep(Duration::from_secs(1));
        // Resolve the test host through our own DNS path, so the test proves
        // both DNS and packet forwarding; curl then uses the literal IP.
        let url = match (url_host(url), dns_ip) {
            (Some(host), Some(dns_ip)) if host.parse::<Ipv4Addr>().is_err() => {
                let resolved =
                    resolve_via_tunnel(host, ip, dns_ip, &send_writer, &pending)?;
                println!("resolved {host} -> {resolved} via tunnel DNS");
                let target = resolved.to_string();
                utun.add_route(&target, true)?;
                added.push((target, true));
                url.replacen(host, &resolved.to_string(), 1)
            }
            _ => url.to_string(),
        };
        let url = url.as_str();
        let out = std::process::Command::new("/usr/bin/curl")
            .args([
                "-sS",
                "--max-time",
                "10",
                "--interface",
                &utun.name,
                "-o",
                "/dev/null",
                "-w",
                "HTTP %{http_code} in %{time_total}s\n",
                url,
            ])
            .output()
            .map_err(|e| format!("curl: {e}"))?;
        print!("{}", String::from_utf8_lossy(&out.stdout));
        eprint!("{}", String::from_utf8_lossy(&out.stderr));
    }

    let elapsed = started.elapsed();
    if elapsed < Duration::from_secs(seconds) {
        std::thread::sleep(Duration::from_secs(seconds) - elapsed);
    }

    for (target, host) in &added {
        utun.delete_route(target, *host);
    }
    println!("TUN SPIKE OK");
    Ok(())
}

fn dns_loop(
    client_ip: [u8; 4],
    dns_ip: Ipv4Addr,
    pending: Arc<Mutex<HashMap<u16, mpsc::Sender<Vec<u8>>>>>,
    send_writer: Arc<Mutex<zju_connect_core::FakeTlsWriter>>,
) {
    let bind_ip = format!(
        "{}.{}.{}.{}:53",
        client_ip[0], client_ip[1], client_ip[2], client_ip[3]
    );
    let socket = match bind_udp_reuse(client_ip, 53) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("DNS bind {bind_ip}: {e}");
            return;
        }
    };
    println!("Starting DNS server at {bind_ip}");

    let mut buf = [0u8; 1500];
    let mut next_port = 20000u16;
    loop {
        let (n, client) = match socket.recv_from(&mut buf) {
            Ok(v) => v,
            Err(e) => {
                eprintln!("DNS udp recv: {e}");
                continue;
            }
        };
        let sport = next_port;
        next_port = if next_port >= 60000 { 20000 } else { next_port + 1 };

        let (tx, rx) = mpsc::channel();
        pending.lock().unwrap().insert(sport, tx);
        let packet = zju_connect_core::ipv4_udp_packet(client_ip, dns_ip.octets(), sport, 53, &buf[..n]);
        let sent = send_writer.lock().unwrap().write_app(&packet).is_ok();
        if sent {
            if let Ok(reply) = rx.recv_timeout(Duration::from_secs(5)) {
                let _ = socket.send_to(&reply, client);
            } else {
                eprintln!("DNS timeout for {client}");
            }
        } else {
            eprintln!("DNS send failed for {client}");
        }
        pending.lock().unwrap().remove(&sport);
    }
}

/// Binds <ip>:53 with SO_REUSEADDR: macOS's mDNSResponder already holds
/// 0.0.0.0:53, and a plain bind on a specific address would fail.
fn bind_udp_reuse(ip: [u8; 4], port: u16) -> Result<UdpSocket, String> {
    use std::os::unix::io::FromRawFd;
    unsafe {
        let fd = libc::socket(libc::AF_INET, libc::SOCK_DGRAM, 0);
        if fd < 0 {
            return Err(format!("socket: {}", std::io::Error::last_os_error()));
        }
        let one: libc::c_int = 1;
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_REUSEADDR,
            &one as *const libc::c_int as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
        let addr = libc::sockaddr_in {
            sin_len: std::mem::size_of::<libc::sockaddr_in>() as u8,
            sin_family: libc::AF_INET as u8,
            sin_port: port.to_be(),
            sin_addr: libc::in_addr {
                s_addr: u32::from_ne_bytes(ip),
            },
            sin_zero: [0; 8],
        };
        let rc = libc::bind(
            fd,
            &addr as *const libc::sockaddr_in as *const libc::sockaddr,
            std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
        );
        if rc < 0 {
            let err = std::io::Error::last_os_error();
            libc::close(fd);
            return Err(format!("bind: {err}"));
        }
        Ok(UdpSocket::from_raw_fd(fd))
    }
}

fn url_host(url: &str) -> Option<&str> {
    let rest = url.split_once("://")?.1;
    let end = rest.find(['/', ':']).unwrap_or(rest.len());
    Some(&rest[..end])
}

fn resolve_via_tunnel(
    host: &str,
    client_ip: [u8; 4],
    dns_ip: Ipv4Addr,
    send_writer: &Arc<Mutex<zju_connect_core::FakeTlsWriter>>,
    pending: &Arc<Mutex<HashMap<u16, mpsc::Sender<Vec<u8>>>>>,
) -> Result<Ipv4Addr, String> {
    let sport = 40000 + (std::process::id() % 1000) as u16;
    let (tx, rx) = mpsc::channel();
    pending.lock().unwrap().insert(sport, tx);
    let query = zju_connect_core::build_dns_query(host, 0x2222);
    let packet = zju_connect_core::ipv4_udp_packet(client_ip, dns_ip.octets(), sport, 53, &query);
    send_writer
        .lock()
        .unwrap()
        .write_app(&packet)
        .map_err(|e| format!("DNS send: {e}"))?;
    let reply = rx
        .recv_timeout(Duration::from_secs(5))
        .map_err(|_| format!("DNS timeout for {host}"))?;
    pending.lock().unwrap().remove(&sport);
    let answer = zju_connect_core::parse_dns_answer(&reply)?;
    answer
        .answers
        .first()
        .copied()
        .ok_or_else(|| format!("no A record for {host}"))
}

/// Accepts an IPv4, a CIDR, or a host name (resolved to one IPv4).
fn resolve_route_target(spec: &str) -> Result<String, String> {
    if spec.contains('/') {
        return Ok(spec.to_string());
    }
    if spec.parse::<Ipv4Addr>().is_ok() {
        return Ok(spec.to_string());
    }
    let addrs = (spec, 0u16)
        .to_socket_addrs()
        .map_err(|e| format!("resolve {spec}: {e}"))?;
    addrs
        .filter_map(|a| match a.ip() {
            std::net::IpAddr::V4(v4) => Some(v4.to_string()),
            _ => None,
        })
        .next()
        .ok_or_else(|| format!("{spec}: no IPv4 address"))
}
