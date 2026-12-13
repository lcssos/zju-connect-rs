//! Spike: the login HTTPS connection needs the server's TLS session id.
//! zju-connect derives its token from `ServerHello.SessionId`; rustls does not
//! expose that value, OpenSSL does. This checks we can read it in Rust.

use std::io::Write;
use std::net::TcpStream;

use openssl::ssl::{SslConnector, SslMethod, SslVerifyMode};

fn main() {
    let addr = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "vpn.example.com:4430".to_string());

    let mut builder = SslConnector::builder(SslMethod::tls()).expect("TLS context");
    builder.set_verify(SslVerifyMode::NONE);
    let connector = builder.build();

    let stream = TcpStream::connect(&addr).expect("dial");
    let mut ssl = connector.connect("vpn.example.com", stream).expect("handshake");

    let version = ssl.ssl().version_str().to_string();
    let cipher = ssl
        .ssl()
        .current_cipher()
        .map(|c| c.name().to_string())
        .unwrap_or_default();
    let session_id = ssl
        .ssl()
        .session()
        .map(|s| s.id().to_vec())
        .unwrap_or_default();

    println!(
        "login TLS OK: version={version} cipher={cipher} session_id={} ({} bytes)",
        hex(&session_id),
        session_id.len()
    );

    // The login request itself needs a TWFID from a real login; this spike only
    // proves the TLS layer and the value the token is built from.
    ssl.write_all(b"HEAD / HTTP/1.0\r\n\r\n").ok();
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
