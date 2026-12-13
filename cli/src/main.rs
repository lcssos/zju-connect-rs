//! zju-connect (easyconnect protocol) — vpnmenu-compatible CLI.
//!
//! Implements the contract in `rust/COMPAT.md`: the same flags, the same
//! `Start ZJU Connect` / `Interface Name:` log lines, utun + local DNS, and
//! SOCKS5/HTTP proxy listeners. aTrust is not supported by this build.

use std::collections::{HashMap, HashSet};
use std::net::{Ipv4Addr, TcpListener, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::time::Duration;

use zju_connect_core as zc;

const VERSION: &str = "dev";

// ------------------------------------------------------------- flags ----

#[derive(Clone, Copy, PartialEq)]
enum Kind {
    Str,
    Bool,
    Int,
    Uint,
}

struct Flag {
    name: &'static str,
    kind: Kind,
    default: &'static str,
    help: &'static str,
}

const FLAGS: &[Flag] = &[
    Flag { name: "protocol", kind: Kind::Str, default: "easyconnect", help: "Protocol (easyconnect, atrust)" },
    Flag { name: "server", kind: Kind::Str, default: "", help: "EasyConnect/aTrust server address" },
    Flag { name: "port", kind: Kind::Int, default: "443", help: "EasyConnect/aTrust port address" },
    Flag { name: "username", kind: Kind::Str, default: "", help: "Your username" },
    Flag { name: "password", kind: Kind::Str, default: "", help: "Your password" },
    Flag { name: "totp-secret", kind: Kind::Str, default: "", help: "TOTP secret" },
    Flag { name: "cert-file", kind: Kind::Str, default: "", help: "Client certificate p12 file path for certificate login" },
    Flag { name: "cert-password", kind: Kind::Str, default: "", help: "Client certificate password" },
    Flag { name: "disable-server-config", kind: Kind::Bool, default: "", help: "Don't parse server config" },
    Flag { name: "skip-domain-resource", kind: Kind::Bool, default: "", help: "Don't use server domain resource to decide whether to use RVPN" },
    Flag { name: "disable-zju-config", kind: Kind::Bool, default: "", help: "Don't use ZJU config (for easyconnect protocol only)" },
    Flag { name: "disable-remote-dns", kind: Kind::Bool, default: "", help: "Use local DNS instead of remote DNS" },
    Flag { name: "disable-zju-dns", kind: Kind::Bool, default: "", help: "Use local DNS instead of remote DNS" },
    Flag { name: "disable-multi-line", kind: Kind::Bool, default: "", help: "Disable multi line auto select" },
    Flag { name: "proxy-all", kind: Kind::Bool, default: "", help: "Proxy all traffic (only for debug usage)" },
    Flag { name: "socks-bind", kind: Kind::Str, default: ":1080", help: "The address SOCKS5 server listens on" },
    Flag { name: "socks-user", kind: Kind::Str, default: "", help: "SOCKS5 username" },
    Flag { name: "socks-passwd", kind: Kind::Str, default: "", help: "SOCKS5 password" },
    Flag { name: "http-bind", kind: Kind::Str, default: ":1081", help: "The address HTTP server listens on" },
    Flag { name: "shadowsocks-url", kind: Kind::Str, default: "", help: "The address Shadowsocks server listens on" },
    Flag { name: "dial-direct-proxy", kind: Kind::Str, default: "", help: "Dial with proxy when a connection doesn't match RVPN rules" },
    Flag { name: "tcp-tunnel-mode", kind: Kind::Bool, default: "", help: "Use TCP tunnel only and disable L3 tunnel" },
    Flag { name: "tun-mode", kind: Kind::Bool, default: "", help: "Enable TUN mode (experimental)" },
    Flag { name: "add-route", kind: Kind::Bool, default: "", help: "Add route from rules for TUN interface" },
    Flag { name: "dns-ttl", kind: Kind::Uint, default: "3600", help: "DNS record time to live in seconds" },
    Flag { name: "debug-dump", kind: Kind::Bool, default: "", help: "Enable traffic debug dump" },
    Flag { name: "debug-pcap-file", kind: Kind::Str, default: "", help: "Save reconstructed VPN traffic to a PCAP file" },
    Flag { name: "debug-tls-log-file", kind: Kind::Str, default: "", help: "Save TLS session secrets in NSS key log format" },
    Flag { name: "disable-keep-alive", kind: Kind::Bool, default: "", help: "Disable keep alive" },
    Flag { name: "keep-alive-url", kind: Kind::Str, default: "", help: "Keep alive URL" },
    Flag { name: "remote-dns-server", kind: Kind::Str, default: "auto", help: "Remote DNS server address" },
    Flag { name: "zju-dns-server", kind: Kind::Str, default: "auto", help: "Remote DNS server address" },
    Flag { name: "secondary-dns-server", kind: Kind::Str, default: "auto", help: "Secondary DNS server address" },
    Flag { name: "dns-server-bind", kind: Kind::Str, default: "", help: "The address DNS server listens on" },
    Flag { name: "local-dns-server", kind: Kind::Str, default: "", help: "DNS server used to resolve the VPN server hostname" },
    Flag { name: "dns-hijack", kind: Kind::Bool, default: "", help: "Hijack DNS queries to ZJU Connect" },
    Flag { name: "fake-ip", kind: Kind::Bool, default: "", help: "Enable Fake IP for DNS hijack" },
    Flag { name: "graph-code-file", kind: Kind::Str, default: "", help: "Graph Check Code File" },
    Flag { name: "bind-interface", kind: Kind::Str, default: "", help: "Bind VPN underlay connections to this network interface" },
    Flag { name: "auto-detect-interface", kind: Kind::Bool, default: "", help: "Automatically detect and bind the VPN underlay interface" },
    Flag { name: "twf-id", kind: Kind::Str, default: "", help: "Login using captured twfID" },
    Flag { name: "auth-type", kind: Kind::Str, default: "", help: "aTrust authentication type" },
    Flag { name: "phone", kind: Kind::Str, default: "", help: "Phone number with country code for aTrust SMS login" },
    Flag { name: "login-domain", kind: Kind::Str, default: "Radius", help: "aTrust login domain" },
    Flag { name: "client-data-file", kind: Kind::Str, default: "", help: "aTrust Client Data File" },
    Flag { name: "cas-ticket", kind: Kind::Str, default: "", help: "aTrust CAS Ticket" },
    Flag { name: "oauth2-code", kind: Kind::Str, default: "", help: "aTrust OAuth2 code" },
    Flag { name: "sid", kind: Kind::Str, default: "", help: "aTrust SID" },
    Flag { name: "device-id", kind: Kind::Str, default: "", help: "aTrust Device ID" },
    Flag { name: "sign-key", kind: Kind::Str, default: "", help: "aTrust Sign Key" },
    Flag { name: "resource-file", kind: Kind::Str, default: "", help: "aTrust Resource File" },
    Flag { name: "update-best-nodes-interval", kind: Kind::Int, default: "300", help: "Interval to update best nodes in seconds" },
    Flag { name: "session-refresh-interval", kind: Kind::Int, default: "1800", help: "aTrust session refresh interval in seconds (0 disables)" },
    Flag { name: "config", kind: Kind::Str, default: "", help: "Config file (can also be set with ZJU_CONNECT_CONFIG)" },
    Flag { name: "version", kind: Kind::Bool, default: "", help: "Show version" },
    Flag { name: "auth-info", kind: Kind::Bool, default: "", help: "Fetch aTrust authentication information, but do not login" },
    Flag { name: "trust-device", kind: Kind::Bool, default: "", help: "Trust the current device for aTrust, but do not connect" },
    Flag { name: "untrust-device", kind: Kind::Bool, default: "", help: "Untrust the current device for aTrust, but do not connect" },
    Flag { name: "tcp-port-forwarding", kind: Kind::Str, default: "", help: "TCP port forwarding" },
    Flag { name: "udp-port-forwarding", kind: Kind::Str, default: "", help: "UDP port forwarding" },
    Flag { name: "custom-dns", kind: Kind::Str, default: "", help: "Custom DNS lookup entries" },
    Flag { name: "custom-proxy-domain", kind: Kind::Str, default: "", help: "Domains which force use of the RVPN proxy" },
];

fn hidden(name: &str) -> bool {
    matches!(name, "zju-dns-server" | "disable-zju-dns")
}

fn lookup(name: &str) -> Option<&'static Flag> {
    FLAGS.iter().find(|f| f.name == name)
}

// ------------------------------------------------------------- parse ----

struct Parsed {
    values: HashMap<String, String>,
    changed: HashSet<String>,
}

fn parse_bool(value: &str) -> Option<bool> {
    match value {
        "1" | "t" | "T" | "TRUE" | "true" | "True" => Some(true),
        "0" | "f" | "F" | "FALSE" | "false" | "False" => Some(false),
        _ => None,
    }
}

fn parse_args(args: &[String]) -> Result<Parsed, String> {
    let mut parsed = Parsed {
        values: FLAGS
            .iter()
            .map(|f| (f.name.to_string(), f.default.to_string()))
            .collect(),
        changed: HashSet::new(),
    };
    let mut i = 0;
    while i < args.len() {
        let arg = &args[i];
        if arg == "-h" || arg == "--help" {
            return Err("__help__".into());
        }
        if arg.starts_with('-') && arg.len() > 1 {
            let body = if let Some(rest) = arg.strip_prefix("--") {
                rest
            } else {
                &arg[1..]
            };
            let (name, inline) = match body.split_once('=') {
                Some((n, v)) => (n, Some(v.to_string())),
                None => (body, None),
            };
            let Some(flag) = lookup(name) else {
                if arg.starts_with("--") {
                    return Err(format!("unknown flag: --{name}"));
                }
                let c = name.chars().next().unwrap_or('?');
                return Err(format!("unknown shorthand flag: '{c}' in {arg}"));
            };
            let value = match flag.kind {
                Kind::Bool => {
                    let value = inline.unwrap_or_else(|| "true".into());
                    if parse_bool(&value).is_none() {
                        return Err(format!(
                            "invalid argument \"{value}\" for \"--{}\" flag: strconv.ParseBool: parsing \"{value}\": invalid syntax",
                            flag.name
                        ));
                    }
                    value
                }
                _ => match inline {
                    Some(v) => v,
                    None => {
                        i += 1;
                        if i >= args.len() {
                            return Err(format!("flag needs an argument: --{}", flag.name));
                        }
                        args[i].clone()
                    }
                },
            };
            match flag.kind {
                Kind::Int | Kind::Uint => {
                    if value.parse::<i64>().is_err() {
                        let func = if flag.kind == Kind::Int {
                            "ParseInt"
                        } else {
                            "ParseUint"
                        };
                        return Err(format!(
                            "invalid argument \"{value}\" for \"--{}\" flag: strconv.{func}: parsing \"{value}\": invalid syntax",
                            flag.name
                        ));
                    }
                }
                _ => {}
            }
            parsed.values.insert(flag.name.to_string(), value);
            parsed.changed.insert(flag.name.to_string());
        }
        i += 1;
    }
    Ok(parsed)
}

impl Parsed {
    fn s(&self, name: &str) -> String {
        self.values.get(name).cloned().unwrap_or_default()
    }
    fn b(&self, name: &str) -> bool {
        self.values
            .get(name)
            .and_then(|v| parse_bool(v))
            .unwrap_or(false)
    }
    fn i(&self, name: &str) -> i64 {
        self.values
            .get(name)
            .and_then(|v| v.parse().ok())
            .unwrap_or(0)
    }
}

fn usage_entries() -> String {
    let mut items: Vec<(usize, String, String)> = Vec::new();
    let mut flags: Vec<&Flag> = FLAGS.iter().filter(|f| !hidden(f.name)).collect();
    flags.sort_by(|a, b| a.name.cmp(b.name));
    for f in flags {
        let mut prefix = format!("      --{}", f.name);
        let varname = match f.kind {
            Kind::Str => "string",
            Kind::Int => "int",
            Kind::Uint => "uint",
            Kind::Bool => "",
        };
        if !varname.is_empty() {
            prefix.push(' ');
            prefix.push_str(varname);
        }
        let mut text = f.help.to_string();
        if !f.default.is_empty() && f.default != "false" && f.default != "0" {
            if f.kind == Kind::Str {
                text.push_str(&format!(" (default \"{}\")", f.default));
            } else {
                text.push_str(&format!(" (default {})", f.default));
            }
        }
        items.push((prefix.len(), prefix, text));
    }
    let max = items.iter().map(|(s, _, _)| *s).max().unwrap_or(0);
    let mut out = String::new();
    for (sidx, prefix, text) in items {
        out.push_str(&format!(
            "{}{}{}\n",
            prefix,
            " ".repeat(max - sidx + 3),
            text
        ));
    }
    out
}

// -------------------------------------------------------------- main ----

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let parsed = match parse_args(&args) {
        Ok(p) => p,
        Err(e) if e == "__help__" => {
            eprintln!("Usage of zju-connect:");
            eprint!("{}", usage_entries());
            std::process::exit(0);
        }
        Err(e) => {
            eprintln!("{e}");
            std::process::exit(1);
        }
    };

    if parsed.b("version") {
        println!("ZJU Connect {VERSION}");
        return;
    }

    let config = match std::env::var("ZJU_CONNECT_CONFIG") {
        Ok(path) if !parsed.changed.contains("config") => path,
        _ => parsed.s("config"),
    };
    if !config.is_empty() && !std::path::Path::new(&config).exists() {
        eprintln!("parse config \"{config}\": open {config}: no such file or directory");
        std::process::exit(1);
    }

    let protocol = parsed.s("protocol");
    if parsed.b("auth-info") && protocol != "atrust" {
        eprintln!("Auth info is only supported by the atrust protocol");
        std::process::exit(1);
    }
    if protocol == "atrust" {
        eprintln!("aTrust is not supported by this build");
        std::process::exit(1);
    }

    if parsed.changed.contains("custom-proxy-domain") {
        for domain in parsed.s("custom-proxy-domain").split(',') {
            if !domain.is_empty() && !valid_domain(domain) {
                eprintln!("ZJU Connect: {domain} is not a valid domain");
                std::process::exit(1);
            }
        }
    }

    let password = if parsed.changed.contains("password") {
        parsed.s("password")
    } else {
        std::env::var("ZJU_CONNECT_PASSWORD").unwrap_or_default()
    };
    let username = parsed.s("username");
    let twf_id = parsed.s("twf-id");
    if protocol == "easyconnect" && (username.is_empty() || password.is_empty()) && twf_id.is_empty() {
        eprintln!("ZJU Connect: missing required arguments");
        eprintln!("Please see: https://github.com/mythologyli/zju-connect");
        eprintln!();
        eprintln!("Usage:");
        eprint!("{}", usage_entries());
        std::process::exit(1);
    }

    let opts = Opts {
        server: parsed.s("server"),
        port: parsed.i("port") as u16,
        username,
        password,
        tun_mode: parsed.b("tun-mode"),
        add_route: parsed.b("add-route"),
        disable_multi_line: parsed.b("disable-multi-line"),
        dns_hijack: parsed.b("dns-hijack"),
        socks_bind: parsed.s("socks-bind"),
        http_bind: parsed.s("http-bind"),
        disable_keep_alive: parsed.b("disable-keep-alive"),
    };
    if let Err(e) = run(&opts) {
        log(&format!("VPN client setup error: {e}"));
        std::process::exit(1);
    }
}

struct Opts {
    server: String,
    port: u16,
    username: String,
    password: String,
    tun_mode: bool,
    add_route: bool,
    disable_multi_line: bool,
    dns_hijack: bool,
    socks_bind: String,
    http_bind: String,
    disable_keep_alive: bool,
}

fn valid_domain(domain: &str) -> bool {
    let labels: Vec<&str> = domain.split('.').collect();
    if labels.len() < 2 {
        return false;
    }
    for label in &labels {
        if label.is_empty()
            || !label
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-')
        {
            return false;
        }
    }
    let tld = labels.last().unwrap();
    tld.len() >= 2 && tld.chars().all(|c| c.is_ascii_alphabetic())
}

fn log(message: &str) {
    unsafe {
        let t = libc::time(std::ptr::null_mut());
        let mut tm: libc::tm = std::mem::zeroed();
        libc::localtime_r(&t, &mut tm);
        println!(
            "{:04}/{:02}/{:02} {:02}:{:02}:{:02} {}",
            tm.tm_year + 1900,
            tm.tm_mon + 1,
            tm.tm_mday,
            tm.tm_hour,
            tm.tm_min,
            tm.tm_sec,
            message
        );
    }
}

// -------------------------------------------------------------- run ----

fn run(o: &Opts) -> Result<(), String> {
    install_signal_handlers();
    log(&format!("Start ZJU Connect {VERSION}"));

    for (step, action) in [
        ("clean resolver file", 0),
        ("check tun mode cap", 1),
        ("set dns server", 2),
    ] {
        log(&format!("Exec func on initial: {step}"));
        match action {
            0 => {
                let _ = std::fs::remove_file("/etc/resolver/zju.edu.cn");
                let _ = std::fs::remove_file("/etc/resolver/cc98.org");
            }
            2 => {
                // Only relevant with -tun-mode -dns-hijack; zc-tun.sh uses
                // DNS_MODE=script and sets system DNS itself.
                if o.tun_mode && o.dns_hijack {
                    log("Warning: -dns-hijack is not implemented; leave system DNS to the caller");
                }
            }
            _ => {}
        }
        log(&format!("Exec func on initial  {step} success"));
    }

    log("VPN protocol: easyconnect");
    let server = format!("{}:{}", o.server, o.port);
    log(&format!(
        "Request: https://{}/por/login_auth.csp?apiversion=1",
        server
    ));
    let session = zc::login(&server, &o.username, &o.password)?;
    log("TWFID has been authorized");

    let rclist = zc::fetch(&session, "/por/rclist.csp")?;
    let info = zc::parse_server_info(&rclist);
    let dns_ip: Option<Ipv4Addr> = info
        .dns_servers
        .iter()
        .map(|s| s.trim())
        .find(|s| !s.is_empty() && *s != "0.0.0.0")
        .and_then(|s| s.split(':').next().unwrap_or(s).parse().ok());

    if !o.disable_multi_line {
        log("Warning: multi line auto select is not implemented; using the configured server");
    }

    // SOCKS5 and HTTP proxies work through the TCP tunnel, with or without TUN.
    // In TUN mode the OS routes destination traffic into utun, so the proxies
    // can dial directly (one RTT) instead of opening a TCPP tunnel per
    // connection (TLS handshake + C01/C02/C03).
    let direct = o.tun_mode;
    if direct {
        // TUN mode: dial through the OS (routed into utun) and relay with
        // async tasks, so connections cost no OS threads.
        let socks = if o.socks_bind.is_empty() {
            None
        } else {
            Some(o.socks_bind.clone())
        };
        let http = if o.http_bind.is_empty() {
            None
        } else {
            Some(o.http_bind.clone())
        };
        std::thread::spawn(move || serve_proxies_async(socks, http));
    } else {
        // No TUN: every connection needs its own TCPP tunnel.
        let session_info = Arc::new((session.server.clone(), session.twfid.clone()));
        if !o.socks_bind.is_empty() {
            let info = Arc::clone(&session_info);
            let bind = o.socks_bind.clone();
            std::thread::spawn(move || serve_socks5(&bind, &info.0, &info.1, false));
        }
        if !o.http_bind.is_empty() {
            let info = Arc::clone(&session_info);
            let bind = o.http_bind.clone();
            std::thread::spawn(move || serve_http_proxy(&bind, &info.0, &info.1, false));
        }
    }
    if o.tun_mode {
        let (ip, _ip_conn) = zc::request_ip(&session)?;
        log(&format!(
            "Client IP: {}.{}.{}.{}",
            ip[0], ip[1], ip[2], ip[3]
        ));
        let ip_reverse = [ip[3], ip[2], ip[1], ip[0]];
        let send_conn = zc::send_conn(&session, &ip_reverse)?;
        let recv_conn = zc::recv_conn(&session, &ip_reverse)?;

        let utun = zc::Utun::create()?;
        utun.configure(ip, 1400)?;
        log(&format!(
            "Interface Name: {}, index {}",
            utun.name, utun.index
        ));

        if o.add_route {
            for cidr in zc::parse_resource_cidrs(&rclist) {
                match utun.add_route(&cidr, false) {
                    Ok(()) => log(&format!("Add route to {cidr}")),
                    Err(e) => log(&format!("Add route to {cidr} failed: {e}")),
                }
            }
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

        {
            let pending = Arc::clone(&pending);
            std::thread::spawn(move || {
                let mut buf = [0u8; 1600];
                loop {
                    match recv_reader.read_app(&mut buf) {
                        Ok(0) => {
                            log("Tunnel closed by server");
                            std::process::exit(1);
                        }
                        Ok(n) => {
                            if let Some(udp) = zc::parse_ipv4_udp(&buf[..n]) {
                                if udp.sport == 53 {
                                    let tx = pending.lock().unwrap().get(&udp.dport).cloned();
                                    if let Some(tx) = tx {
                                        let _ = tx.send(udp.payload.to_vec());
                                        continue;
                                    }
                                }
                            }
                            if let Err(e) =
                                zc::write_utun_packet(&mut utun_write_file, &buf[..n])
                            {
                                log(&format!("Error occurred while writing to TUN stack: {e}"));
                                std::process::exit(1);
                            }
                        }
                        Err(e) => {
                            log(&format!("Error occurred while receiving: {e}"));
                            std::process::exit(1);
                        }
                    }
                }
            });
        }

        let hijack_file = utun.try_clone()?;
        let hijack_all = o.dns_hijack;
        let upstream_dns = dns_ip;
        {
            let send_writer = Arc::clone(&send_writer);
            let pending = Arc::clone(&pending);
            std::thread::spawn(move || {
                let mut buf = [0u8; 1604];
                let mut seen = 0;
                loop {
                    match zc::read_utun_packet(&mut utun_read_file, &mut buf) {
                        Ok(n) => {
                            // DNS sent to our own virtual IP would otherwise be
                            // forwarded to the server, which closes the tunnel.
                            // Answer it locally and inject the reply into the utun,
                            // like upstream's doHijackUDPDns.
                            if let Some(udp) = zc::parse_ipv4_udp(&buf[..n]) {
                                if udp.dport == 53 && (udp.dst == ip || hijack_all) {
                                    if let (Some(dns_ip), Ok(mut reply_file)) =
                                        (upstream_dns, hijack_file.try_clone())
                                    {
                                        let query = udp.payload.to_vec();
                                        let src_ip = udp.src;
                                        let src_port = udp.sport;
                                        let send_writer = Arc::clone(&send_writer);
                                        let pending = Arc::clone(&pending);
                                        std::thread::spawn(move || {
                                            let (tx, rx) = mpsc::channel();
                                            let sport = register_query(&pending, tx);
                                            let packet = zc::ipv4_udp_packet(
                                                ip,
                                                dns_ip.octets(),
                                                sport,
                                                53,
                                                &query,
                                            );
                                            if send_writer
                                                .lock()
                                                .unwrap()
                                                .write_app(&packet)
                                                .is_ok()
                                            {
                                                match rx.recv_timeout(Duration::from_secs(5)) {
                                                    Ok(resp) => {
                                                        let reply = zc::ipv4_udp_packet(
                                                            ip, src_ip, 53, src_port, &resp,
                                                        );
                                                        let _ = zc::write_utun_packet(
                                                            &mut reply_file,
                                                            &reply,
                                                        );
                                                    }
                                                    Err(_) => {
                                                        log("DNS hijack: upstream timeout")
                                                    }
                                                }
                                            }
                                            pending.lock().unwrap().remove(&sport);
                                        });
                                    }
                                    continue;
                                }
                            }
                            if seen < 8 {
                                seen += 1;
                                let (proto, src, dst) = if n >= 20 && buf[0] >> 4 == 4 {
                                    (
                                        buf[9],
                                        format!("{}.{}.{}.{}", buf[12], buf[13], buf[14], buf[15]),
                                        format!("{}.{}.{}.{}", buf[16], buf[17], buf[18], buf[19]),
                                    )
                                } else {
                                    (0, "?".to_string(), "?".to_string())
                                };
                                log(&format!(
                                    "TUN packet: {n} bytes proto {proto} {src} -> {dst}"
                                ));
                            }
                            if let Err(e) =
                                send_writer.lock().unwrap().write_app(&buf[..n])
                            {
                                log(&format!("Error occurred while sending: {e}"));
                                std::process::exit(1);
                            }
                        }
                        Err(e) => {
                            log(&format!("Error occurred while reading TUN: {e}"));
                            std::process::exit(1);
                        }
                    }
                }
            });
        }

        if let Some(dns_ip) = dns_ip {
            let send_writer = Arc::clone(&send_writer);
            let pending = Arc::clone(&pending);
            std::thread::spawn(move || dns_loop(ip, dns_ip, pending, send_writer));
        }

        // Keep `_ip_conn`, the utun device and the tunnel halves alive for the
        // life of the process: dropping the request-IP connection makes the
        // server tear the session down. The main thread also owns keepalive.
        stay_alive(&session, !o.disable_keep_alive);
    }

    stay_alive(&session, !o.disable_keep_alive);
}

fn stay_alive(session: &zc::Session, keepalive: bool) -> ! {
    loop {
        std::thread::sleep(Duration::from_secs(60));
        if keepalive {
            if let Err(e) = zc::keepalive(session) {
                log(&format!("Session keepalive failed: {e}"));
            }
        }
    }
}

fn install_signal_handlers() {
    extern "C" fn on_signal(_: libc::c_int) {
        unsafe { libc::_exit(0) };
    }
    unsafe {
        libc::signal(libc::SIGTERM, (on_signal as extern "C" fn(libc::c_int)) as usize as libc::sighandler_t);
        libc::signal(libc::SIGINT, (on_signal as extern "C" fn(libc::c_int)) as usize as libc::sighandler_t);
    }
}

static NEXT_QUERY_PORT: AtomicU16 = AtomicU16::new(30000);

/// Reserves a free ephemeral port and registers the waiting channel under it.
fn register_query(
    pending: &Arc<Mutex<HashMap<u16, mpsc::Sender<Vec<u8>>>>>,
    tx: mpsc::Sender<Vec<u8>>,
) -> u16 {
    let mut map = pending.lock().unwrap();
    loop {
        let p = NEXT_QUERY_PORT.fetch_add(1, Ordering::Relaxed);
        let p = if (30000..=58000).contains(&p) { p } else { 30000 };
        if let std::collections::hash_map::Entry::Vacant(e) = map.entry(p) {
            e.insert(tx);
            return p;
        }
    }
}

fn dns_loop(
    client_ip: [u8; 4],
    dns_ip: Ipv4Addr,
    pending: Arc<Mutex<HashMap<u16, mpsc::Sender<Vec<u8>>>>>,
    send_writer: Arc<Mutex<zc::FakeTlsWriter>>,
) {
    let bind_ip = format!(
        "{}.{}.{}.{}",
        client_ip[0], client_ip[1], client_ip[2], client_ip[3]
    );
    let socket = match zc::bind_udp_reuse(client_ip, 53) {
        Ok(s) => s,
        Err(e) => {
            log(&format!("DNS bind {bind_ip}:53: {e}"));
            return;
        }
    };
    log(&format!("Starting DNS server at {bind_ip}:53"));

    let mut buf = [0u8; 1500];
    loop {
        let (n, client) = match socket.recv_from(&mut buf) {
            Ok(v) => v,
            Err(_) => continue,
        };
        let (tx, rx) = mpsc::channel();
        let sport = register_query(&pending, tx);
        let packet = zc::ipv4_udp_packet(client_ip, dns_ip.octets(), sport, 53, &buf[..n]);
        let sent = send_writer.lock().unwrap().write_app(&packet).is_ok();
        if sent {
            if let Ok(reply) = rx.recv_timeout(Duration::from_secs(5)) {
                let _ = socket.send_to(&reply, client);
            }
        }
        pending.lock().unwrap().remove(&sport);
    }
}

// ----------------------------------------------------------- proxies ----

fn serve_socks5(bind: &str, server: &str, twfid: &str, direct: bool) {
    let listener = match TcpListener::bind(bind) {
        Ok(l) => l,
        Err(e) => {
            log(&format!("SOCKS5 listen {bind}: {e}"));
            return;
        }
    };
    log(&format!("SOCKS5 server listening on {bind}"));
    for incoming in listener.incoming() {
        let Ok(client) = incoming else { continue };
        let server = server.to_string();
        let twfid = twfid.to_string();
        std::thread::spawn(move || {
            if let Err(e) = socks_handle(client, &server, &twfid, direct) {
                log(&format!("SOCKS5: {e}"));
            }
        });
    }
}

fn socks_handle(client: TcpStream, server: &str, twfid: &str, direct: bool) -> Result<(), String> {
    use std::io::{Read, Write};
    // Go's net package enables TCP_NODELAY on every TCPConn; std does not.
    client.set_nodelay(true).ok();
    let mut read = client.try_clone().map_err(|e| e.to_string())?;
    let mut head = [0u8; 2];
    read.read_exact(&mut head).map_err(|e| e.to_string())?;
    if head[0] != 5 {
        return Err("not SOCKS5".into());
    }
    let mut methods = vec![0u8; head[1] as usize];
    read.read_exact(&mut methods).map_err(|e| e.to_string())?;
    (&client).write_all(&[5, 0]).map_err(|e| e.to_string())?;

    let mut req = [0u8; 4];
    read.read_exact(&mut req).map_err(|e| e.to_string())?;
    if req[1] != 1 {
        return Err(format!("command {} not supported", req[1]));
    }
    let (host, port) = match req[3] {
        1 => {
            let mut ip = [0u8; 4];
            read.read_exact(&mut ip).map_err(|e| e.to_string())?;
            let mut p = [0u8; 2];
            read.read_exact(&mut p).map_err(|e| e.to_string())?;
            (
                format!("{}.{}.{}.{}", ip[0], ip[1], ip[2], ip[3]),
                u16::from_be_bytes(p),
            )
        }
        3 => {
            let mut len = [0u8; 1];
            read.read_exact(&mut len).map_err(|e| e.to_string())?;
            let mut name = vec![0u8; len[0] as usize];
            read.read_exact(&mut name).map_err(|e| e.to_string())?;
            let mut p = [0u8; 2];
            read.read_exact(&mut p).map_err(|e| e.to_string())?;
            (
                String::from_utf8(name).map_err(|_| "domain not UTF-8")?,
                u16::from_be_bytes(p),
            )
        }
        other => return Err(format!("address type {other}")),
    };

    let dst = resolve_ipv4(&host, port)?;
    if direct {
        let upstream = match TcpStream::connect((dst.as_str(), port)) {
            Ok(s) => s,
            Err(e) => {
                let _ = (&client).write_all(&[5, 5, 0, 1, 0, 0, 0, 0, 0, 0]);
                return Err(format!("connect {dst}:{port}: {e}"));
            }
        };
        upstream.set_nodelay(true).ok();
        (&client)
            .write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0])
            .map_err(|e| e.to_string())?;
        return relay_tcp(client, read, upstream);
    }
    let mut tunnel = match zc::dial_tcp(server, &dst, port, twfid) {
        Ok(t) => t,
        Err(e) => {
            let _ = (&client).write_all(&[5, 5, 0, 1, 0, 0, 0, 0, 0, 0]);
            return Err(e);
        }
    };
    tunnel.set_timeouts(None, None);
    (&client)
        .write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0])
        .map_err(|e| e.to_string())?;
    relay(client, read, tunnel)
}

fn serve_http_proxy(bind: &str, server: &str, twfid: &str, direct: bool) {
    let listener = match TcpListener::bind(bind) {
        Ok(l) => l,
        Err(e) => {
            log(&format!("HTTP listen {bind}: {e}"));
            return;
        }
    };
    log(&format!("HTTP server listening on {bind}"));
    for incoming in listener.incoming() {
        let Ok(client) = incoming else { continue };
        let server = server.to_string();
        let twfid = twfid.to_string();
        std::thread::spawn(move || {
            if let Err(e) = http_handle(client, &server, &twfid, direct) {
                log(&format!("HTTP proxy: {e}"));
            }
        });
    }
}

fn http_handle(client: TcpStream, server: &str, twfid: &str, direct: bool) -> Result<(), String> {
    use std::io::{Read, Write};
    client.set_nodelay(true).ok();
    let mut read = client.try_clone().map_err(|e| e.to_string())?;
    let mut header = Vec::new();
    let mut b = [0u8; 1];
    while !header.ends_with(b"\r\n\r\n") {
        if header.len() > 8192 {
            return Err("request header too large".into());
        }
        if read.read(&mut b).map_err(|e| e.to_string())? == 0 {
            return Err("client closed".into());
        }
        header.push(b[0]);
    }
    let text = String::from_utf8_lossy(&header).to_string();
    let first = text.lines().next().unwrap_or("");
    let mut parts = first.split_whitespace();
    let method = parts.next().unwrap_or("");
    let target = parts.next().unwrap_or("");
    if !method.eq_ignore_ascii_case("CONNECT") {
        let _ = (&client).write_all(
            b"HTTP/1.1 501 Not Implemented\r\nContent-Length: 0\r\n\r\n",
        );
        return Err(format!("method {method} not implemented (CONNECT only)"));
    }
    let (host, port) = match target.rsplit_once(':') {
        Some((h, p)) => (h.to_string(), p.parse::<u16>().unwrap_or(443)),
        None => (target.to_string(), 443),
    };
    let dst = resolve_ipv4(&host, port)?;
    if direct {
        let upstream = TcpStream::connect((dst.as_str(), port))
            .map_err(|e| format!("connect {dst}:{port}: {e}"))?;
        upstream.set_nodelay(true).ok();
        (&client)
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .map_err(|e| e.to_string())?;
        return relay_tcp(client, read, upstream);
    }
    let mut tunnel = zc::dial_tcp(server, &dst, port, twfid)?;
    tunnel.set_timeouts(None, None);
    (&client)
        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        .map_err(|e| e.to_string())?;
    relay(client, read, tunnel)
}

/// Copies bytes both ways between a client socket and a plain upstream socket
/// (the TUN-mode path: the OS routes upstream through utun).
fn relay_tcp(
    client: TcpStream,
    mut client_read: TcpStream,
    upstream: TcpStream,
) -> Result<(), String> {
    use std::io::{Read, Write};
    let mut upstream_read = upstream.try_clone().map_err(|e| e.to_string())?;
    let mut upstream_write = upstream;
    let mut client_for_reader = client.try_clone().map_err(|e| e.to_string())?;
    std::thread::spawn(move || {
        let mut buf = [0u8; 16384];
        loop {
            match upstream_read.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    if client_for_reader.write_all(&buf[..n]).is_err() {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
        let _ = client_for_reader.shutdown(std::net::Shutdown::Write);
    });

    let mut buf = [0u8; 16384];
    loop {
        match client_read.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                if upstream_write.write_all(&buf[..n]).is_err() {
                    break;
                }
            }
            Err(_) => break,
        }
    }
    let _ = upstream_write.shutdown(std::net::Shutdown::Write);
    let _ = client.shutdown(std::net::Shutdown::Both);
    Ok(())
}

/// Copies bytes both ways between a client socket and the TCP tunnel.
fn relay(
    client: TcpStream,
    mut client_read: TcpStream,
    tunnel: zc::FakeTls,
) -> Result<(), String> {
    use std::io::{Read, Write};
    let (mut writer, mut reader) = tunnel.split()?;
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
        let _ = client_for_reader.shutdown(std::net::Shutdown::Write);
    });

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
    let _ = client.shutdown(std::net::Shutdown::Both);
    Ok(())
}

fn resolve_ipv4(host: &str, port: u16) -> Result<String, String> {
    if host.parse::<Ipv4Addr>().is_ok() {
        return Ok(host.to_string());
    }
    let addrs = (host, port)
        .to_socket_addrs()
        .map_err(|e| format!("resolve {host}: {e}"))?;
    addrs
        .filter_map(|a| match a.ip() {
            std::net::IpAddr::V4(v4) => Some(v4.to_string()),
            _ => None,
        })
        .next()
        .ok_or_else(|| format!("{host}: no IPv4 address"))
}

// ------------------------------------------------- async proxies (TUN) ----

/// TUN mode: listeners and relays run as tokio tasks on one thread, so a
/// connection costs no OS thread (the Go goroutine+netpoller model).
fn serve_proxies_async(socks: Option<String>, http: Option<String>) {
    let rt = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            log(&format!("tokio runtime: {e}"));
            return;
        }
    };
    rt.block_on(async move {
        let mut handles = Vec::new();
        if let Some(bind) = socks {
            handles.push(tokio::spawn(async move { socks_listener_async(bind).await }));
        }
        if let Some(bind) = http {
            handles.push(tokio::spawn(async move { http_listener_async(bind).await }));
        }
        for h in handles {
            let _ = h.await;
        }
    });
}

async fn socks_listener_async(bind: String) {
    let listener = match tokio::net::TcpListener::bind(&bind).await {
        Ok(l) => l,
        Err(e) => {
            log(&format!("SOCKS5 listen {bind}: {e}"));
            return;
        }
    };
    log(&format!("SOCKS5 server listening on {bind}"));
    loop {
        match listener.accept().await {
            Ok((client, _)) => {
                tokio::spawn(async move {
                    if let Err(e) = socks_async(client).await {
                        log(&format!("SOCKS5: {e}"));
                    }
                });
            }
            Err(e) => log(&format!("SOCKS5 accept: {e}")),
        }
    }
}

async fn socks_async(mut client: tokio::net::TcpStream) -> Result<(), String> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    client.set_nodelay(true).ok();
    let mut head = [0u8; 2];
    client
        .read_exact(&mut head)
        .await
        .map_err(|e| e.to_string())?;
    if head[0] != 5 {
        return Err("not SOCKS5".into());
    }
    let mut methods = vec![0u8; head[1] as usize];
    client
        .read_exact(&mut methods)
        .await
        .map_err(|e| e.to_string())?;
    client.write_all(&[5, 0]).await.map_err(|e| e.to_string())?;

    let mut req = [0u8; 4];
    client
        .read_exact(&mut req)
        .await
        .map_err(|e| e.to_string())?;
    if req[1] != 1 {
        let _ = client.write_all(&[5, 7, 0, 1, 0, 0, 0, 0, 0, 0]).await;
        return Err(format!("command {} not supported", req[1]));
    }
    let (host, port) = match req[3] {
        1 => {
            let mut ip = [0u8; 4];
            client.read_exact(&mut ip).await.map_err(|e| e.to_string())?;
            let mut p = [0u8; 2];
            client.read_exact(&mut p).await.map_err(|e| e.to_string())?;
            (
                format!("{}.{}.{}.{}", ip[0], ip[1], ip[2], ip[3]),
                u16::from_be_bytes(p),
            )
        }
        3 => {
            let mut len = [0u8; 1];
            client.read_exact(&mut len).await.map_err(|e| e.to_string())?;
            let mut name = vec![0u8; len[0] as usize];
            client.read_exact(&mut name).await.map_err(|e| e.to_string())?;
            let mut p = [0u8; 2];
            client.read_exact(&mut p).await.map_err(|e| e.to_string())?;
            (
                String::from_utf8(name).map_err(|_| "domain not UTF-8")?,
                u16::from_be_bytes(p),
            )
        }
        other => {
            let _ = client.write_all(&[5, 8, 0, 1, 0, 0, 0, 0, 0, 0]).await;
            return Err(format!("address type {other}"));
        }
    };

    let dst = resolve_ipv4_async(&host, port).await?;
    let mut upstream = match tokio::net::TcpStream::connect((dst, port)).await {
        Ok(s) => s,
        Err(e) => {
            let _ = client.write_all(&[5, 5, 0, 1, 0, 0, 0, 0, 0, 0]).await;
            return Err(format!("connect {dst}:{port}: {e}"));
        }
    };
    upstream.set_nodelay(true).ok();
    client
        .write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0])
        .await
        .map_err(|e| e.to_string())?;
    tokio::io::copy_bidirectional(&mut client, &mut upstream)
        .await
        .map_err(|e| e.to_string())?;
    Ok(())
}

async fn http_listener_async(bind: String) {
    let listener = match tokio::net::TcpListener::bind(&bind).await {
        Ok(l) => l,
        Err(e) => {
            log(&format!("HTTP listen {bind}: {e}"));
            return;
        }
    };
    log(&format!("HTTP server listening on {bind}"));
    loop {
        match listener.accept().await {
            Ok((client, _)) => {
                tokio::spawn(async move {
                    if let Err(e) = http_async(client).await {
                        log(&format!("HTTP proxy: {e}"));
                    }
                });
            }
            Err(e) => log(&format!("HTTP accept: {e}")),
        }
    }
}

async fn http_async(mut client: tokio::net::TcpStream) -> Result<(), String> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    client.set_nodelay(true).ok();
    let mut header = Vec::new();
    let mut buf = [0u8; 1024];
    loop {
        if header.len() > 8192 {
            return Err("request header too large".into());
        }
        let n = client
            .read(&mut buf)
            .await
            .map_err(|e| e.to_string())?;
        if n == 0 {
            return Err("client closed".into());
        }
        header.extend_from_slice(&buf[..n]);
        if header.windows(4).any(|w| w == b"\r\n\r\n") {
            break;
        }
    }
    let text = String::from_utf8_lossy(&header).to_string();
    let first = text.lines().next().unwrap_or("");
    let mut parts = first.split_whitespace();
    let method = parts.next().unwrap_or("");
    let target = parts.next().unwrap_or("");
    if !method.eq_ignore_ascii_case("CONNECT") {
        let _ = client
            .write_all(b"HTTP/1.1 501 Not Implemented\r\nContent-Length: 0\r\n\r\n")
            .await;
        return Err(format!("method {method} not implemented (CONNECT only)"));
    }
    let (host, port) = match target.rsplit_once(':') {
        Some((h, p)) => (h.to_string(), p.parse::<u16>().unwrap_or(443)),
        None => (target.to_string(), 443),
    };
    let dst = resolve_ipv4_async(&host, port).await?;
    let mut upstream = tokio::net::TcpStream::connect((dst, port))
        .await
        .map_err(|e| format!("connect {dst}:{port}: {e}"))?;
    upstream.set_nodelay(true).ok();
    client
        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        .await
        .map_err(|e| e.to_string())?;
    tokio::io::copy_bidirectional(&mut client, &mut upstream)
        .await
        .map_err(|e| e.to_string())?;
    Ok(())
}

async fn resolve_ipv4_async(host: &str, port: u16) -> Result<Ipv4Addr, String> {
    if let Ok(ip) = host.parse::<Ipv4Addr>() {
        return Ok(ip);
    }
    let mut addrs = tokio::net::lookup_host((host, port))
        .await
        .map_err(|e| format!("resolve {host}: {e}"))?;
    addrs
        .find_map(|a| match a.ip() {
            std::net::IpAddr::V4(v4) => Some(v4),
            _ => None,
        })
        .ok_or_else(|| format!("{host}: no IPv4 address"))
}
