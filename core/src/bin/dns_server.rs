//! Local DNS forwarder over the L3 tunnel.
//!
//! Listens on a UDP address, forwards each query to the server-provided DNS
//! by crafting an IPv4/UDP packet on the L3 tunnel, and returns the reply.
//! The real binary binds this to <clientIP>:53 for zc-tun.sh.
//!
//! usage: dns_server <server:port> <username> [bind]  (default 127.0.0.1:5353)

use std::net::{Ipv4Addr, UdpSocket};
use std::time::Duration;

fn main() {
    let mut args = std::env::args().skip(1);
    let server = args.next().unwrap_or_else(|| "vpn.example.com:4430".into());
    let username = args.next().unwrap_or_default();
    let bind = args.next().unwrap_or_else(|| "127.0.0.1:5353".into());
    let password = std::env::var("ZJU_CONNECT_PASSWORD").unwrap_or_default();
    if username.is_empty() || password.is_empty() {
        eprintln!("usage: dns_server <server:port> <username> [bind]  (password from ZJU_CONNECT_PASSWORD)");
        std::process::exit(2);
    }
    if let Err(e) = run(&server, &username, &password, &bind) {
        eprintln!("DNS SERVER FAILED: {e}");
        std::process::exit(1);
    }
}

fn run(server: &str, username: &str, password: &str, bind: &str) -> Result<(), String> {
    let session = zju_connect_core::login(server, username, password)?;
    let xml = zju_connect_core::fetch(&session, "/por/rclist.csp")?;
    let info = zju_connect_core::parse_server_info(&xml);
    let dns_raw = info
        .dns_servers
        .iter()
        .map(|s| s.trim())
        .find(|s| !s.is_empty() && *s != "0.0.0.0")
        .ok_or("server did not provide a DNS address")?;
    let dns_ip: Ipv4Addr = dns_raw
        .split(':')
        .next()
        .unwrap_or(dns_raw)
        .parse()
        .map_err(|_| format!("DNS address is not IPv4: {dns_raw:?}"))?;
    println!(
        "upstream DNS: {} ({} rule(s))",
        dns_ip,
        info.dns_rules.len()
    );

    let (ip, _ip_conn) = zju_connect_core::request_ip(&session)?;
    let ip_reverse = [ip[3], ip[2], ip[1], ip[0]];
    let mut send_conn = zju_connect_core::send_conn(&session, &ip_reverse)?;
    let mut recv_conn = zju_connect_core::recv_conn(&session, &ip_reverse)?;
    recv_conn.set_timeouts(Some(Duration::from_secs(5)), None);

    let socket = UdpSocket::bind(bind).map_err(|e| format!("bind {bind}: {e}"))?;
    println!("DNS server listening on {bind}");

    let mut buf = [0u8; 1500];
    let mut next_port = 20000u16;
    loop {
        let (n, client) = match socket.recv_from(&mut buf) {
            Ok(v) => v,
            Err(e) => {
                eprintln!("udp recv: {e}");
                continue;
            }
        };
        let query = &buf[..n];
        let sport = next_port;
        next_port = if next_port >= 60000 { 20000 } else { next_port + 1 };

        let packet = zju_connect_core::ipv4_udp_packet(ip, dns_ip.octets(), sport, 53, query);
        if let Err(e) = send_conn.write_app(&packet) {
            eprintln!("send DNS query: {e}");
            continue;
        }

        let mut reply = [0u8; 2048];
        let mut answered = false;
        for _ in 0..8 {
            let n = match recv_conn.read_app(&mut reply) {
                Ok(0) => break,
                Ok(n) => n,
                Err(e) => {
                    eprintln!("recv DNS reply: {e}");
                    break;
                }
            };
            if let Some(udp) = zju_connect_core::parse_ipv4_udp(&reply[..n]) {
                if udp.sport == 53 && udp.dport == sport {
                    let _ = socket.send_to(udp.payload, client);
                    answered = true;
                    break;
                }
            }
        }
        if !answered {
            eprintln!("no DNS reply for {client}");
        }
    }
}
