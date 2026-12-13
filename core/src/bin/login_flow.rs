//! Login flow: login_auth -> login_psw -> conf/rclist -> token.

fn main() {
    let mut args = std::env::args().skip(1);
    let server = args.next().unwrap_or_else(|| "vpn.example.com:4430".into());
    let username = args.next().unwrap_or_default();
    let password = std::env::var("ZJU_CONNECT_PASSWORD").unwrap_or_default();
    if username.is_empty() || password.is_empty() {
        eprintln!("usage: login_flow <server:port> <username>  (password from ZJU_CONNECT_PASSWORD)");
        std::process::exit(2);
    }
    match zju_connect_core::login(&server, &username, &password) {
        Ok(session) => {
            println!("TWFID authorized ({} chars)", session.twfid.len());
            println!("token ready ({} bytes)", session.token.len());
            println!("LOGIN OK");
        }
        Err(e) => {
            eprintln!("LOGIN FAILED: {e}");
            std::process::exit(1);
        }
    }
}
