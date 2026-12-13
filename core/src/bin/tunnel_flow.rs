//! Milestone: login -> request IP -> SendConn -> RecvConn, all in Rust.
//!
//! Stops before carrying traffic. The request-IP connection must stay open;
//! the server ties the send/recv handshakes to it.

use std::time::Duration;

fn main() {
    let mut args = std::env::args().skip(1);
    let server = args.next().unwrap_or_else(|| "vpn.example.com:4430".into());
    let username = args.next().unwrap_or_default();
    let password = std::env::var("ZJU_CONNECT_PASSWORD").unwrap_or_default();
    if username.is_empty() || password.is_empty() {
        eprintln!("usage: tunnel_flow <server:port> <username>  (password from ZJU_CONNECT_PASSWORD)");
        std::process::exit(2);
    }
    match run(&server, &username, &password) {
        Ok(()) => println!("TUNNEL SETUP OK"),
        Err(e) => {
            eprintln!("TUNNEL SETUP FAILED: {e}");
            std::process::exit(1);
        }
    }
}

fn run(server: &str, username: &str, password: &str) -> Result<(), String> {
    // Upstream allows about a second between login and the IP request.
    let started = std::time::Instant::now();
    let session = zju_connect_core::login(server, username, password)?;
    println!("login OK: token {} bytes", session.token.len());

    let elapsed = started.elapsed();
    if elapsed < Duration::from_secs(1) {
        std::thread::sleep(Duration::from_secs(1) - elapsed);
    }

    let (ip, ip_conn) = zju_connect_core::request_ip(&session)?;
    println!(
        "RUST Client IP: {}.{}.{}.{} (raw {:02x}{:02x}{:02x}{:02x})",
        ip[0], ip[1], ip[2], ip[3], ip[0], ip[1], ip[2], ip[3]
    );
    // requestIP 连接不能关闭，否则 send/recv 握手会失败。
    let ip_reverse = [ip[3], ip[2], ip[1], ip[0]];

    let send_conn = zju_connect_core::send_conn(&session, &ip_reverse)?;
    println!("SendConn OK (server replied 0x02)");

    let recv_conn = zju_connect_core::recv_conn(&session, &ip_reverse)?;
    println!("RecvConn OK (server replied 0x01)");

    // Give the server a moment, then close everything by dropping it.
    std::thread::sleep(Duration::from_secs(2));
    drop(send_conn);
    drop(recv_conn);
    drop(ip_conn);
    Ok(())
}
