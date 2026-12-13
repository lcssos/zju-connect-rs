//! Verifies the fake-TLS transport alone (no login, no credentials).

fn main() {
    let addr = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "vpn.example.com:4430".to_string());
    match zju_connect_core::FakeTls::connect(&addr) {
        Ok(_) => println!("OK: server accepted our Rust TLS 1.1 handshake"),
        Err(e) => {
            eprintln!("FAILED: {e}");
            std::process::exit(1);
        }
    }
}
