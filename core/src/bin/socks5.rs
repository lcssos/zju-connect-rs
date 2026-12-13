//! Milestone: a SOCKS5 server whose connections go through the EasyConnect
//! TCP tunnel (`TCPP` + C01/C02/C03), with no IP stack and no TUN.
//!
//! usage: socks5 <server:port> <username> [bind]
//!        password from ZJU_CONNECT_PASSWORD

use std::io::{Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream, ToSocketAddrs};
use std::sync::Arc;

fn main() {
    let mut args = std::env::args().skip(1);
    let server = args.next().unwrap_or_else(|| "vpn.example.com:4430".into());
    let username = args.next().unwrap_or_default();
    let bind = args.next().unwrap_or_else(|| "127.0.0.1:11080".into());
    let password = std::env::var("ZJU_CONNECT_PASSWORD").unwrap_or_default();
    if username.is_empty() || password.is_empty() {
        eprintln!("usage: socks5 <server:port> <username> [bind]  (password from ZJU_CONNECT_PASSWORD)");
        std::process::exit(2);
    }

    let session = match zju_connect_core::login(&server, &username, &password) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("login failed: {e}");
            std::process::exit(1);
        }
    };
    println!("login OK (TWFID {} chars); SOCKS5 listening on {bind}", session.twfid.len());

    let session = Arc::new((session.server.clone(), session.twfid.clone()));
    let listener = TcpListener::bind(&bind).expect("bind SOCKS port");
    for incoming in listener.incoming() {
        let client = match incoming {
            Ok(c) => c,
            Err(e) => {
                eprintln!("accept: {e}");
                continue;
            }
        };
        let session = Arc::clone(&session);
        std::thread::spawn(move || {
            if let Err(e) = handle(client, &session.0, &session.1) {
                eprintln!("socks: {e}");
            }
        });
    }
}

fn handle(client: TcpStream, server: &str, twfid: &str) -> Result<(), String> {
    client
        .set_read_timeout(Some(std::time::Duration::from_secs(30)))
        .ok();
    let mut client_read = client.try_clone().map_err(|e| e.to_string())?;

    // Greeting.
    let mut head = [0u8; 2];
    client_read
        .read_exact(&mut head)
        .map_err(|e| format!("greeting: {e}"))?;
    if head[0] != 0x05 {
        return Err(format!("not SOCKS5: {:#04x}", head[0]));
    }
    let mut methods = vec![0u8; head[1] as usize];
    client_read
        .read_exact(&mut methods)
        .map_err(|e| format!("methods: {e}"))?;
    (&client)
        .write_all(&[0x05, 0x00])
        .map_err(|e| format!("greeting reply: {e}"))?;

    // Request.
    let mut req = [0u8; 4];
    client_read
        .read_exact(&mut req)
        .map_err(|e| format!("request: {e}"))?;
    if req[0] != 0x05 || req[2] != 0x00 {
        return Err("bad SOCKS5 request header".into());
    }
    if req[1] != 0x01 {
        reply_error(&client, 0x07)?; // command not supported
        return Err(format!("command {:#04x} not supported", req[1]));
    }
    let (host, port) = match req[3] {
        0x01 => {
            let mut ip = [0u8; 4];
            client_read
                .read_exact(&mut ip)
                .map_err(|e| format!("ipv4: {e}"))?;
            let mut p = [0u8; 2];
            client_read
                .read_exact(&mut p)
                .map_err(|e| format!("port: {e}"))?;
            (format!("{}.{}.{}.{}", ip[0], ip[1], ip[2], ip[3]), u16::from_be_bytes(p))
        }
        0x03 => {
            let mut len = [0u8; 1];
            client_read
                .read_exact(&mut len)
                .map_err(|e| format!("domain len: {e}"))?;
            let mut name = vec![0u8; len[0] as usize];
            client_read
                .read_exact(&mut name)
                .map_err(|e| format!("domain: {e}"))?;
            let mut p = [0u8; 2];
            client_read
                .read_exact(&mut p)
                .map_err(|e| format!("port: {e}"))?;
            (
                String::from_utf8(name).map_err(|_| "domain is not UTF-8")?,
                u16::from_be_bytes(p),
            )
        }
        0x04 => {
            reply_error(&client, 0x08)?; // address type not supported
            return Err("IPv6 destinations are not supported by the TCP tunnel".into());
        }
        other => {
            reply_error(&client, 0x08)?;
            return Err(format!("address type {other:#04x}"));
        }
    };

    // The TCP tunnel takes an IPv4 destination, so resolve names locally.
    let dst_ip = if host.parse::<std::net::Ipv4Addr>().is_ok() {
        host
    } else {
        let addrs: Vec<_> = (host.as_str(), port)
            .to_socket_addrs()
            .map_err(|e| format!("resolve {host}: {e}"))?
            .collect();
        let v4 = addrs
            .iter()
            .find_map(|a| match a.ip() {
                std::net::IpAddr::V4(v4) => Some(v4.to_string()),
                _ => None,
            })
            .ok_or_else(|| format!("{host}: no IPv4 address"))?;
        v4
    };

    let tunnel = match zju_connect_core::dial_tcp(server, &dst_ip, port, twfid) {
        Ok(t) => t,
        Err(e) => {
            reply_error(&client, 0x05)?; // connection refused
            return Err(e);
        }
    };
    let mut tunnel = tunnel;
    tunnel.set_timeouts(None, None);

    (&client)
        .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
        .map_err(|e| format!("success reply: {e}"))?;
    client.set_read_timeout(None).ok();

    let (mut writer, mut reader) = tunnel.split()?;

    // Tunnel -> client.
    let mut client_for_reader = client.try_clone().map_err(|e| e.to_string())?;
    std::thread::spawn(move || {
        let mut buf = [0u8; 16384];
        loop {
            match reader.read_app(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    if client_for_reader.write_all(&buf[..n]).is_err() {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
        let _ = client_for_reader.shutdown(Shutdown::Write);
    });

    // Client -> tunnel.
    let mut buf = [0u8; 16384];
    loop {
        match client_read.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                if writer.write_app(&buf[..n]).is_err() {
                    break;
                }
            }
            Err(_) => break,
        }
    }
    writer.shutdown();
    let _ = client.shutdown(Shutdown::Both);
    Ok(())
}

fn reply_error(client: &TcpStream, code: u8) -> Result<(), String> {
    (&*client)
        .write_all(&[0x05, code, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
        .map_err(|e| e.to_string())
}
