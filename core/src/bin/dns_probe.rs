//! Parses rclist.csp for the server-provided DNS, then resolves a name by
//! sending a UDP DNS query through the L3 tunnel (no root, no TUN needed).

use std::net::Ipv4Addr;
use std::time::Duration;

fn main() {
    let mut args = std::env::args().skip(1);
    let server = args.next().unwrap_or_else(|| "vpn.example.com:4430".into());
    let username = args.next().unwrap_or_default();
    let name = args
        .next()
        .unwrap_or_else(|| "dev.example.internal".to_string());
    let password = std::env::var("ZJU_CONNECT_PASSWORD").unwrap_or_default();
    if username.is_empty() || password.is_empty() {
        eprintln!("usage: dns_probe <server:port> <username> [name]  (password from ZJU_CONNECT_PASSWORD)");
        std::process::exit(2);
    }
    match run(&server, &username, &password, &name) {
        Ok(()) => {}
        Err(e) => {
            eprintln!("DNS PROBE FAILED: {e}");
            std::process::exit(1);
        }
    }
}

fn run(server: &str, username: &str, password: &str, name: &str) -> Result<(), String> {
    let session = zju_connect_core::login(server, username, password)?;
    let xml = zju_connect_core::fetch(&session, "/por/rclist.csp")?;
    let info = zju_connect_core::parse_server_info(&xml);
    println!(
        "rclist: {} bytes, dns_servers={}, dns_rules={}",
        xml.len(),
        info.dns_servers.len(),
        info.dns_rules.len()
    );
    let dns_raw = info
        .dns_servers
        .iter()
        .map(|s| s.trim())
        .find(|s| !s.is_empty() && *s != "0.0.0.0")
        .ok_or("server did not provide a DNS address")?
        .to_string();
    if let Ok(path) = std::env::var("RCLIST_OUT") {
        let _ = std::fs::write(&path, &xml);
        println!("rclist written to {path}");
    }
    let cidrs = zju_connect_core::parse_resource_cidrs(&xml);
    println!("resource cidrs: {}", cidrs.len());
    println!("dns server string (hex): {}", zju_connect_core::hex(dns_raw.as_bytes()));
    let dns_ip: Ipv4Addr = dns_raw
        .split(':')
        .next()
        .unwrap_or(&dns_raw)
        .parse()
        .map_err(|_| format!("DNS address is not IPv4: {dns_raw:?}"))?;

    let (ip, _ip_conn) = zju_connect_core::request_ip(&session)?;
    let ip_reverse = [ip[3], ip[2], ip[1], ip[0]];
    let mut send_conn = zju_connect_core::send_conn(&session, &ip_reverse)?;
    let mut recv_conn = zju_connect_core::recv_conn(&session, &ip_reverse)?;
    recv_conn.set_timeouts(Some(Duration::from_secs(10)), None);

    let query = zju_connect_core::build_dns_query(name, 0x1234);
    let sport = 20000 + (std::process::id() % 20000) as u16;
    let packet = zju_connect_core::ipv4_udp_packet(ip, dns_ip.octets(), sport, 53, &query);
    send_conn.write_app(&packet)?;

    let mut response = None;
    let mut buf = [0u8; 2048];
    for _ in 0..10 {
        let n = recv_conn.read_app(&mut buf)?;
        if let Some(udp) = zju_connect_core::parse_ipv4_udp(&buf[..n]) {
            if udp.sport == 53 && udp.dport == sport {
                response = Some(udp.payload.to_vec());
                break;
            }
        }
    }
    let response = response.ok_or("no DNS reply on the L3 tunnel")?;
    let answer = zju_connect_core::parse_dns_answer(&response)?;
    println!(
        "DNS response: {} bytes, rcode={}, A records={}",
        response.len(),
        answer.rcode,
        answer.answers.len()
    );
    for ip in &answer.answers {
        println!("  {ip}");
    }
    if answer.answers.is_empty() {
        return Err(format!("no A record for {name}"));
    }
    Ok(())
}
