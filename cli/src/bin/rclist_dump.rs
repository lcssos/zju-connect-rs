//! Debug: fetches rclist.csp and reports what the resource parser sees.

use zju_connect_core as zc;

fn main() {
    let mut args = std::env::args().skip(1);
    let server = args.next().unwrap_or_else(|| "vpn.example.com:4430".into());
    let username = args.next().unwrap_or_default();
    let password = std::env::var("ZJU_CONNECT_PASSWORD").unwrap_or_default();
    if username.is_empty() || password.is_empty() {
        eprintln!("usage: rclist_dump <server:port> <username>");
        std::process::exit(2);
    }
    let session = match zc::login(&server, &username, &password) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("login failed: {e}");
            std::process::exit(1);
        }
    };
    let xml = match zc::fetch(&session, "/por/rclist.csp") {
        Ok(x) => x,
        Err(e) => {
            eprintln!("fetch failed: {e}");
            std::process::exit(1);
        }
    };
    let _ = std::fs::write("/tmp/rclist.xml", &xml);
    let cidrs = zc::parse_resource_cidrs(&xml);
    println!("rclist {} bytes, cidrs {}", xml.len(), cidrs.len());
    for c in cidrs.iter().take(12) {
        println!("  {c}");
    }
}
