//! EasyConnect client pieces proven against the real server:
//! login over HTTPS, the token, Sangfor's fake-TLS (TLS 1.1 + RC4) transport,
//! and the tunnel control frames (request IP / send / recv).

use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::Duration;

use hmac::{Hmac, Mac};
use md5::Md5;
use openssl::ssl::{SslConnector, SslMethod, SslVerifyMode};
use rsa::pkcs8::DecodePublicKey;
use rsa::traits::PublicKeyParts;
use rsa::{BigUint, Pkcs1v15Encrypt, RsaPublicKey};
use sha1::{Digest, Sha1};
use x509_parser::prelude::*;

type HmacSha1 = Hmac<Sha1>;

#[cfg(feature = "async-tls")]
pub mod async_tls;

pub struct Session {
    pub server: String,
    pub host: String,
    pub token: Vec<u8>,
    pub twfid: String,
}

// ---------------------------------------------------------------- login ----

pub fn login(server: &str, username: &str, password: &str) -> Result<Session, String> {
    let host = server.split(':').next().unwrap_or(server).to_string();

    let (status, body) = https(
        &host,
        server,
        "GET",
        "/por/login_auth.csp?apiversion=1",
        None,
        None,
    )?;
    let body = String::from_utf8_lossy(&body).to_string();
    if status != 200 {
        return Err(format!("login_auth status {status}"));
    }
    let twf_id = tag(&body, "TwfID")
        .ok_or("no TwfID in login_auth")?
        .to_string();
    let rsa_key = tag(&body, "RSA_ENCRYPT_KEY")
        .ok_or("no RSA_ENCRYPT_KEY")?
        .to_string();
    let rsa_exp = tag(&body, "RSA_ENCRYPT_EXP").unwrap_or("65537").to_string();
    let csrf = tag(&body, "CSRF_RAND_CODE").unwrap_or("").to_string();
    let rnd_img = tag(&body, "RndImg").unwrap_or("0").to_string();
    if rnd_img == "1" {
        return Err("captcha required; not handled yet".into());
    }

    let n = BigUint::parse_bytes(rsa_key.as_bytes(), 16).ok_or("bad RSA modulus")?;
    let e = BigUint::parse_bytes(rsa_exp.as_bytes(), 10).ok_or("bad RSA exponent")?;
    let pub_key = RsaPublicKey::new(n, e).map_err(|e| format!("RSA key: {e}"))?;
    let mut secret = password.to_string();
    if !csrf.is_empty() {
        secret.push('_');
        secret.push_str(&csrf);
    }
    let mut rng = rand::thread_rng();
    let encrypted = pub_key
        .encrypt(&mut rng, Pkcs1v15Encrypt, secret.as_bytes())
        .map_err(|e| format!("RSA encrypt: {e}"))?;

    let form = [
        ("svpn_rand_code", "".to_string()),
        ("mitm", "".to_string()),
        ("svpn_req_randcode", csrf),
        ("svpn_name", username.to_string()),
        ("svpn_password", hex(&encrypted)),
    ]
    .iter()
    .map(|(k, v)| format!("{}={}", form_encode(k), form_encode(v)))
    .collect::<Vec<_>>()
    .join("&");
    let cookie = format!("TWFID={twf_id}");
    let (status, body) = https(
        &host,
        server,
        "POST",
        "/por/login_psw.csp?anti_replay=1&encrypt=1&type=cs",
        Some(&[
            ("Content-Type", "application/x-www-form-urlencoded"),
            ("Cookie", cookie.as_str()),
        ]),
        Some(&form),
    )?;
    let body = String::from_utf8_lossy(&body).to_string();
    if status != 200 {
        return Err(format!("login_psw status {status}"));
    }
    if body.contains("<NextService>auth/sms</NextService>") {
        return Err("server requires SMS code".into());
    }
    if body.contains("<NextService>auth/token</NextService>") {
        return Err("server requires TOTP".into());
    }
    if !body.contains("<Result>1</Result>") {
        let msg = tag(&body, "ErrorMsg").unwrap_or("no ErrorMsg");
        let code = tag(&body, "ErrorCode").unwrap_or("?");
        return Err(format!("login failed: {code} {msg}"));
    }
    let twf_id = tag(&body, "TwfID").unwrap_or(&twf_id).to_string();

    let (session_id, _) = token_connection(&host, server, &twf_id)?;
    if session_id.len() != 32 {
        return Err(format!("unexpected session id length {}", session_id.len()));
    }
    let token = format!("{}\0{}", &hex(&session_id)[..31], twf_id).into_bytes();
    if token.len() != 48 {
        return Err(format!(
            "token length {} (twfID {} chars), expected 48",
            token.len(),
            twf_id.len()
        ));
    }

    Ok(Session {
        server: server.to_string(),
        host,
        token,
        twfid: twf_id,
    })
}

fn token_connection(
    host: &str,
    server: &str,
    twf_id: &str,
) -> Result<(Vec<u8>, Vec<u8>), String> {
    let mut builder = SslConnector::builder(SslMethod::tls()).map_err(|e| e.to_string())?;
    builder.set_verify(SslVerifyMode::NONE);
    let connector = builder.build();
    let stream = TcpStream::connect(server).map_err(|e| format!("dial {server}: {e}"))?;
    let mut ssl = connector
        .connect(host, stream)
        .map_err(|e| format!("token TLS: {e}"))?;
    let req = format!(
        "GET /por/conf.csp HTTP/1.1\r\nHost: {server}\r\nCookie: TWFID={twf_id}\r\nUser-Agent: EasyConnect_windows\r\n\r\n\
         GET /por/rclist.csp HTTP/1.1\r\nHost: {server}\r\nCookie: TWFID={twf_id}\r\nUser-Agent: EasyConnect_windows\r\n\r\n"
    );
    ssl.write_all(req.as_bytes())
        .map_err(|e| format!("token write: {e}"))?;
    let mut first = [0u8; 8];
    let n = ssl.read(&mut first).map_err(|e| format!("token read: {e}"))?;
    let session_id = ssl
        .ssl()
        .session()
        .map(|s| s.id().to_vec())
        .unwrap_or_default();
    Ok((session_id, first[..n].to_vec()))
}

/// Minimal HTTPS over OpenSSL: `Connection: close`, Content-Length or chunked.
fn https(
    host: &str,
    server: &str,
    method: &str,
    path: &str,
    headers: Option<&[(&str, &str)]>,
    body: Option<&str>,
) -> Result<(u16, Vec<u8>), String> {
    let mut builder = SslConnector::builder(SslMethod::tls()).map_err(|e| e.to_string())?;
    builder.set_verify(SslVerifyMode::NONE);
    let connector = builder.build();
    let stream = TcpStream::connect(server).map_err(|e| format!("dial {server}: {e}"))?;
    let mut ssl = connector.connect(host, stream).map_err(|e| format!("TLS: {e}"))?;

    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {server}\r\nUser-Agent: EasyConnect_windows\r\nConnection: close\r\n"
    );
    if let Some(hs) = headers {
        for (k, v) in hs {
            req.push_str(&format!("{k}: {v}\r\n"));
        }
    }
    if let Some(body) = body {
        req.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    req.push_str("\r\n");
    if let Some(body) = body {
        req.push_str(body);
    }
    ssl.write_all(req.as_bytes()).map_err(|e| format!("write: {e}"))?;

    let mut raw = Vec::new();
    ssl.read_to_end(&mut raw).map_err(|e| format!("read: {e}"))?;
    parse_http(&raw)
}

fn parse_http(raw: &[u8]) -> Result<(u16, Vec<u8>), String> {
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or("no HTTP header terminator")?;
    let head = String::from_utf8_lossy(&raw[..split]);
    let mut lines = head.lines();
    let status = lines
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or("bad status line")?;
    let mut content_length = None;
    let mut chunked = false;
    for line in lines {
        let Some((k, v)) = line.split_once(':') else {
            continue;
        };
        match k.trim().to_ascii_lowercase().as_str() {
            "content-length" => content_length = v.trim().parse::<usize>().ok(),
            "transfer-encoding" if v.to_ascii_lowercase().contains("chunked") => chunked = true,
            _ => {}
        }
    }
    let mut body = raw[split + 4..].to_vec();
    if chunked {
        body = dechunk(&body)?;
    } else if let Some(n) = content_length {
        body.truncate(n);
    }
    Ok((status, body))
}

fn dechunk(mut data: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    loop {
        let line_end = data
            .windows(2)
            .position(|w| w == b"\r\n")
            .ok_or("bad chunk")?;
        let size_str = String::from_utf8_lossy(&data[..line_end]);
        let size = usize::from_str_radix(size_str.split(';').next().unwrap_or("").trim(), 16)
            .map_err(|_| "bad chunk size")?;
        data = &data[line_end + 2..];
        if size == 0 {
            break;
        }
        if data.len() < size + 2 {
            return Err("short chunk".into());
        }
        out.extend_from_slice(&data[..size]);
        data = &data[size + 2..];
    }
    Ok(out)
}

fn tag<'a>(s: &'a str, name: &str) -> Option<&'a str> {
    let open = format!("<{name}>");
    let close = format!("</{name}>");
    let start = s.find(&open)? + open.len();
    let end = s[start..].find(&close)? + start;
    Some(&s[start..end])
}

fn form_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                out.push(b as char)
            }
            b' ' => out.push('+'),
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

// ------------------------------------------------------------- fake TLS ----

pub struct FakeTls {
    stream: TcpStream,
    client_rc4: Rc4,
    server_rc4: Rc4,
    client_mac: Vec<u8>,
    server_mac: Vec<u8>,
    client_seq: u64,
    server_seq: u64,
    pending: Vec<u8>,
}

impl FakeTls {
    pub fn connect(addr: &str) -> Result<Self, String> {
        Self::connect_with_tunnel_type(addr, b"L3IP")
    }

    /// `tunnel_type` goes into the fake TLS session id: "L3IP" for the IP
    /// tunnel, "TCPP" for the per-connection TCP tunnel.
    pub fn connect_with_tunnel_type(addr: &str, tunnel_type: &[u8; 4]) -> Result<Self, String> {
        let mut rng = rand::thread_rng();
        let mut stream = TcpStream::connect(addr).map_err(|e| format!("dial {addr}: {e}"))?;
        // Go's net.Dial enables TCP_NODELAY; std's TcpStream does not. The
        // fake-TLS handshake is several small writes, so Nagle would add RTTs.
        stream.set_nodelay(true).ok();
        stream.set_read_timeout(Some(Duration::from_secs(10))).ok();
        stream.set_write_timeout(Some(Duration::from_secs(10))).ok();

        let mut client_random = [0u8; 32];
        rand::RngCore::fill_bytes(&mut rng, &mut client_random);

        let client_hello = build_client_hello(&client_random, tunnel_type);
        write_plain_record(&mut stream, 0x16, 0x0301, &client_hello)?;

        let mut transcript = client_hello.clone();
        let mut server_random = [0u8; 32];
        let mut saw_hello_done = false;
        let mut server_cert_der: Option<Vec<u8>> = None;
        let mut saw_server_hello = false;
        let mut hs_buf: Vec<u8> = Vec::new();

        while !saw_hello_done {
            let (rec_type, payload) = read_record(&mut stream)?;
            if rec_type != 0x16 {
                return Err(format!("unexpected record type {rec_type:#x} during handshake"));
            }
            hs_buf.extend_from_slice(&payload);
            while hs_buf.len() >= 4 {
                let msg_len = u32::from_be_bytes([0, hs_buf[1], hs_buf[2], hs_buf[3]]) as usize;
                if hs_buf.len() < 4 + msg_len {
                    break;
                }
                let msg: Vec<u8> = hs_buf.drain(..4 + msg_len).collect();
                let body = &msg[4..];
                transcript.extend_from_slice(&msg);
                match msg[0] {
                    0x02 => {
                        saw_server_hello = true;
                        if body.len() < 38 {
                            return Err("short ServerHello".into());
                        }
                        server_random.copy_from_slice(&body[2..34]);
                        let sid_len = body[34] as usize;
                        let off = 35 + sid_len;
                        if body.len() < off + 3 {
                            return Err("short ServerHello".into());
                        }
                        let cipher = u16::from_be_bytes([body[off], body[off + 1]]);
                        if cipher != 0x0005 {
                            return Err(format!(
                                "server chose cipher {cipher:#06x}, expected RC4-SHA"
                            ));
                        }
                    }
                    0x0b => {
                        if body.len() < 3 {
                            return Err("short Certificate".into());
                        }
                        let total = u32::from_be_bytes([0, body[0], body[1], body[2]]) as usize;
                        if body.len() < 3 + total {
                            return Err("short Certificate".into());
                        }
                        let end = 3 + total;
                        let mut p = 3;
                        if p + 3 <= end {
                            let n =
                                u32::from_be_bytes([0, body[p], body[p + 1], body[p + 2]]) as usize;
                            p += 3;
                            if p + n > end {
                                return Err("bad certificate length".into());
                            }
                            server_cert_der = Some(body[p..p + n].to_vec());
                        }
                    }
                    0x0e => saw_hello_done = true,
                    0x0c => {
                        return Err("server sent ServerKeyExchange (not plain RSA)".into());
                    }
                    _ => {}
                }
            }
        }
        if !saw_server_hello {
            return Err("no ServerHello".into());
        }
        let cert_der = server_cert_der.ok_or("no certificate")?;
        let (_, cert) = X509Certificate::from_der(&cert_der)
            .map_err(|e| format!("x509: {e}"))?;
        let rsa_pub = RsaPublicKey::from_public_key_der(cert.public_key().raw)
            .map_err(|e| format!("server RSA key: {e}"))?;
        let _ = rsa_pub.n().bits();

        let mut premaster = [0u8; 48];
        premaster[0] = 0x03;
        premaster[1] = 0x02;
        rand::RngCore::fill_bytes(&mut rng, &mut premaster[2..]);
        let encrypted = rsa_pub
            .encrypt(&mut rng, Pkcs1v15Encrypt, &premaster)
            .map_err(|e| format!("RSA encrypt: {e}"))?;
        let mut cke_body = Vec::with_capacity(2 + encrypted.len());
        cke_body.extend_from_slice(&(encrypted.len() as u16).to_be_bytes());
        cke_body.extend_from_slice(&encrypted);
        let cke = handshake_message(0x10, &cke_body);
        transcript.extend_from_slice(&cke);
        write_plain_record(&mut stream, 0x16, 0x0302, &cke)?;

        let master = prf(&premaster, b"master secret", &[&client_random, &server_random], 48);
        let key_block = prf(
            &master,
            b"key expansion",
            &[&server_random, &client_random],
            2 * 16 + 2 * 20,
        );
        // RFC 2246 key block: client MAC, server MAC, client key, server key.
        let client_mac = key_block[0..20].to_vec();
        let server_mac = key_block[20..40].to_vec();
        let client_key = &key_block[40..56];
        let server_key = &key_block[56..72];

        let mut client_rc4 = Rc4::new(client_key);
        let mut server_rc4 = Rc4::new(server_key);

        stream
            .write_all(&[0x14, 0x03, 0x02, 0x00, 0x01, 0x01])
            .map_err(|e| format!("send CCS: {e}"))?;

        let verify = prf(
            &master,
            b"client finished",
            &[&md5_digest(&transcript), &sha1_digest(&transcript)],
            12,
        );
        let mut finished_msg = handshake_message(0x14, &verify);
        let finished_record = seal_record(0x16, &mut finished_msg, &mut client_rc4, &client_mac, 0);
        stream
            .write_all(&finished_record)
            .map_err(|e| format!("send Finished: {e}"))?;
        transcript.extend_from_slice(&handshake_message(0x14, &verify));

        let (t, payload) = read_record(&mut stream)?;
        if t == 0x15 {
            return Err(format!(
                "server alert: level {} description {}",
                payload.first().copied().unwrap_or(0),
                payload.get(1).copied().unwrap_or(0)
            ));
        }
        if t != 0x14 || payload != [0x01] {
            return Err(format!("expected server CCS, got type {t:#x}"));
        }
        let (t, payload) = read_record(&mut stream)?;
        if t != 0x16 {
            return Err(format!("expected server Finished, got type {t:#x}"));
        }
        let plain = open_record(&payload, &mut server_rc4, &server_mac, 0, 0x16)?;
        if plain.len() < 16 || plain[0] != 0x14 {
            return Err("bad server Finished".into());
        }
        let got = &plain[4..4 + 12];
        let want = prf(
            &master,
            b"server finished",
            &[&md5_digest(&transcript), &sha1_digest(&transcript)],
            12,
        );
        if got != want.as_slice() {
            return Err("server Finished mismatch".into());
        }

        Ok(Self {
            stream,
            client_rc4,
            server_rc4,
            client_mac,
            server_mac,
            client_seq: 1,
            server_seq: 1,
            pending: Vec::new(),
        })
    }

    pub fn write_app(&mut self, data: &[u8]) -> Result<(), String> {
        let mut offset = 0;
        while offset < data.len() {
            let end = (offset + 16384).min(data.len());
            let mut fragment = data[offset..end].to_vec();
            let record = seal_record(
                0x17,
                &mut fragment,
                &mut self.client_rc4,
                &self.client_mac,
                self.client_seq,
            );
            self.client_seq += 1;
            self.stream
                .write_all(&record)
                .map_err(|e| format!("write app: {e}"))?;
            offset = end;
        }
        Ok(())
    }

    pub fn read_app(&mut self, buf: &mut [u8]) -> Result<usize, String> {
        while self.pending.is_empty() {
            let (t, payload) = read_record_any(&mut self.stream)?;
            if t == 0x15 {
                return Err(format!(
                    "server alert: level {} description {}",
                    payload.first().copied().unwrap_or(0),
                    payload.get(1).copied().unwrap_or(0)
                ));
            }
            if t != 0x17 {
                continue;
            }
            let plain = open_record(
                &payload,
                &mut self.server_rc4,
                &self.server_mac,
                self.server_seq,
                t,
            )?;
            self.server_seq += 1;
            self.pending.extend_from_slice(&plain);
        }
        let n = buf.len().min(self.pending.len());
        buf[..n].copy_from_slice(&self.pending[..n]);
        self.pending.drain(..n);
        Ok(n)
    }

    pub fn read_exact_app(&mut self, n: usize) -> Result<Vec<u8>, String> {
        let mut out = Vec::with_capacity(n);
        let mut tmp = [0u8; 512];
        while out.len() < n {
            let want = (n - out.len()).min(tmp.len());
            let got = self.read_app(&mut tmp[..want])?;
            if got == 0 {
                return Err("connection closed".into());
            }
            out.extend_from_slice(&tmp[..got]);
        }
        Ok(out)
    }

    pub fn set_timeouts(&mut self, read: Option<Duration>, write: Option<Duration>) {
        self.stream.set_read_timeout(read).ok();
        self.stream.set_write_timeout(write).ok();
    }

    /// Splits the stream into a reader and a writer half. The TLS state is
    /// already split (client RC4/MAC only writes, server RC4/MAC only reads),
    /// so two threads can use the halves without a lock.
    pub fn split(self) -> Result<(FakeTlsWriter, FakeTlsReader), String> {
        let read_stream = self
            .stream
            .try_clone()
            .map_err(|e| format!("clone stream: {e}"))?;
        Ok((
            FakeTlsWriter {
                stream: self.stream,
                rc4: self.client_rc4,
                mac: self.client_mac,
                seq: self.client_seq,
            },
            FakeTlsReader {
                stream: read_stream,
                rc4: self.server_rc4,
                mac: self.server_mac,
                seq: self.server_seq,
                pending: self.pending,
            },
        ))
    }
}

pub struct FakeTlsWriter {
    stream: TcpStream,
    rc4: Rc4,
    mac: Vec<u8>,
    seq: u64,
}

impl FakeTlsWriter {
    pub fn write_app(&mut self, data: &[u8]) -> Result<(), String> {
        let mut offset = 0;
        while offset < data.len() {
            let end = (offset + 16384).min(data.len());
            let mut fragment = data[offset..end].to_vec();
            let record = seal_record(0x17, &mut fragment, &mut self.rc4, &self.mac, self.seq);
            self.seq += 1;
            self.stream
                .write_all(&record)
                .map_err(|e| format!("write app: {e}"))?;
            offset = end;
        }
        Ok(())
    }

    pub fn shutdown(&mut self) {
        let _ = self.stream.shutdown(std::net::Shutdown::Write);
    }
}

pub struct FakeTlsReader {
    stream: TcpStream,
    rc4: Rc4,
    mac: Vec<u8>,
    seq: u64,
    pending: Vec<u8>,
}

impl FakeTlsReader {
    pub fn read_app(&mut self, buf: &mut [u8]) -> Result<usize, String> {
        while self.pending.is_empty() {
            let (t, payload) = read_record_any(&mut self.stream)?;
            if t == 0x15 {
                return Err(format!(
                    "server alert: level {} description {}",
                    payload.first().copied().unwrap_or(0),
                    payload.get(1).copied().unwrap_or(0)
                ));
            }
            if t != 0x17 {
                continue;
            }
            let plain = open_record(&payload, &mut self.rc4, &self.mac, self.seq, t)?;
            self.seq += 1;
            self.pending.extend_from_slice(&plain);
        }
        let n = buf.len().min(self.pending.len());
        buf[..n].copy_from_slice(&self.pending[..n]);
        self.pending.drain(..n);
        Ok(n)
    }
}

// -------------------------------------------------------- tunnel frames ----

pub fn request_ip(session: &Session) -> Result<([u8; 4], FakeTls), String> {
    let mut conn = FakeTls::connect(&session.server)?;
    let mut msg = Vec::with_capacity(64);
    msg.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]);
    msg.extend_from_slice(&session.token);
    msg.extend_from_slice(&[0u8; 8]);
    msg.extend_from_slice(&[0xff, 0xff, 0xff, 0xff]);
    conn.write_app(&msg)?;
    let reply = conn.read_exact_app(8)?;
    if reply[0] != 0x00 {
        return Err(format!("unexpected request IP reply: {:#04x}", reply[0]));
    }
    let mut ip = [0u8; 4];
    ip.copy_from_slice(&reply[4..8]);
    Ok((ip, conn))
}

pub fn send_conn(session: &Session, ip_reverse: &[u8; 4]) -> Result<FakeTls, String> {
    let mut conn = FakeTls::connect(&session.server)?;
    let mut msg = Vec::with_capacity(64);
    msg.extend_from_slice(&[0x05, 0x00, 0x00, 0x00]);
    msg.extend_from_slice(&session.token);
    msg.extend_from_slice(&[0u8; 8]);
    msg.extend_from_slice(ip_reverse);
    conn.write_app(&msg)?;
    let reply = conn.read_exact_app(1)?;
    match reply[0] {
        0x02 => Ok(conn),
        0x08 => Err("SendConn: server returned SHUTDOWN (0x08)".into()),
        0x05 | 0x06 | 0x07 | 0x09 => Err(format!(
            "SendConn: server returned RECONNECTLATER ({:#04x})",
            reply[0]
        )),
        other => Err(format!("unexpected send handshake reply: {other:#04x}")),
    }
}

pub fn recv_conn(session: &Session, ip_reverse: &[u8; 4]) -> Result<FakeTls, String> {
    let mut conn = FakeTls::connect(&session.server)?;
    let mut msg = Vec::with_capacity(64);
    msg.extend_from_slice(&[0x06, 0x00, 0x00, 0x00]);
    msg.extend_from_slice(&session.token);
    msg.extend_from_slice(&[0u8; 8]);
    msg.extend_from_slice(ip_reverse);
    conn.write_app(&msg)?;
    let reply = conn.read_exact_app(1)?;
    if reply[0] != 0x01 {
        return Err(format!(
            "unexpected recv handshake reply: {:#04x}",
            reply[0]
        ));
    }
    Ok(conn)
}

/// Opens a per-connection TCP tunnel (`TCPP`) to `dst:port`, using the
/// C01/C02/C03 ASCII handshake. After it returns, the stream carries the raw
/// TCP payload — no IP stack needed.
pub fn dial_tcp(
    server: &str,
    dst: &str,
    port: u16,
    twfid: &str,
) -> Result<FakeTls, String> {
    let mut conn = FakeTls::connect_with_tunnel_type(server, b"TCPP")?;
    let commands = [
        ("C01", "C01 HELLO\r\nCLIENT: WINDOWS/10.0\r\n\r\n".to_string()),
        (
            "C02",
            format!("C02 AUTH SESSION\r\nID: {twfid}\r\n\r\n"),
        ),
        (
            "C03",
            format!(
                "C03 CONNECT RESOURCE\r\nVER: 4\r\nDST: {dst} {port}\r\nTYPE: GENERAL\r\n\r\n"
            ),
        ),
    ];
    for (code, message) in commands {
        conn.write_app(message.as_bytes())?;
        let header = read_header(&mut conn)?;
        let ok = format!("{code} OK\r\n");
        if !header.starts_with(&ok) {
            return Err(format!("TCP tunnel {code}: unexpected response {header:?}"));
        }
    }
    Ok(conn)
}

fn read_header(conn: &mut FakeTls) -> Result<String, String> {
    let mut reply = Vec::new();
    let mut b = [0u8; 1];
    while !reply.ends_with(b"\r\n\r\n") {
        if reply.len() >= 4096 {
            return Err("TCP tunnel: response header too large".into());
        }
        let n = conn.read_app(&mut b)?;
        if n == 0 {
            return Err("TCP tunnel: connection closed while reading header".into());
        }
        reply.push(b[0]);
    }
    String::from_utf8(reply).map_err(|e| format!("TCP tunnel: header not UTF-8: {e}"))
}

// ------------------------------------------------------------ TLS 1.1 ----

fn build_client_hello(client_random: &[u8; 32], tunnel_type: &[u8; 4]) -> Vec<u8> {
    let mut body = Vec::with_capacity(82);
    body.extend_from_slice(&[0x03, 0x02]);
    body.extend_from_slice(client_random);
    body.push(32);
    let mut session_id = [0u8; 32];
    session_id[..4].copy_from_slice(tunnel_type);
    body.extend_from_slice(&session_id);
    body.extend_from_slice(&[0x00, 0x04, 0x00, 0x05, 0x00, 0xff]);
    body.extend_from_slice(&[0x01, 0x00]);
    body.extend_from_slice(&[0x00, 0x05, 0x00, 0x0f, 0x00, 0x01, 0x01]);
    handshake_message(0x01, &body)
}

fn handshake_message(msg_type: u8, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + body.len());
    out.push(msg_type);
    out.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
    out.extend_from_slice(body);
    out
}

fn write_plain_record(
    stream: &mut TcpStream,
    rec_type: u8,
    version: u16,
    payload: &[u8],
) -> Result<(), String> {
    let mut rec = Vec::with_capacity(5 + payload.len());
    rec.push(rec_type);
    rec.extend_from_slice(&version.to_be_bytes());
    rec.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    rec.extend_from_slice(payload);
    stream.write_all(&rec).map_err(|e| format!("write: {e}"))
}

fn read_record(stream: &mut TcpStream) -> Result<(u8, Vec<u8>), String> {
    read_record_any(stream)
}

fn read_record_any(stream: &mut TcpStream) -> Result<(u8, Vec<u8>), String> {
    let mut header = [0u8; 5];
    stream
        .read_exact(&mut header)
        .map_err(|e| format!("read record header: {e}"))?;
    let len = u16::from_be_bytes([header[3], header[4]]) as usize;
    let mut payload = vec![0u8; len];
    stream
        .read_exact(&mut payload)
        .map_err(|e| format!("read record body: {e}"))?;
    Ok((header[0], payload))
}

fn seal_record(
    rec_type: u8,
    fragment: &mut [u8],
    rc4: &mut Rc4,
    mac_key: &[u8],
    seq: u64,
) -> Vec<u8> {
    let mac = record_mac(mac_key, seq, rec_type, fragment);
    let mut plain = fragment.to_vec();
    plain.extend_from_slice(&mac);
    let cipher = rc4.apply(&plain);
    let mut rec = Vec::with_capacity(5 + cipher.len());
    rec.push(rec_type);
    rec.extend_from_slice(&[0x03, 0x02]);
    rec.extend_from_slice(&(cipher.len() as u16).to_be_bytes());
    rec.extend_from_slice(&cipher);
    rec
}

fn open_record(
    payload: &[u8],
    rc4: &mut Rc4,
    mac_key: &[u8],
    seq: u64,
    rec_type: u8,
) -> Result<Vec<u8>, String> {
    let plain = rc4.apply(payload);
    if plain.len() < 20 {
        return Err("record too short for MAC".into());
    }
    let (fragment, mac) = plain.split_at(plain.len() - 20);
    let want = record_mac(mac_key, seq, rec_type, fragment);
    if mac != want.as_slice() {
        return Err("record MAC mismatch".into());
    }
    Ok(fragment.to_vec())
}

fn record_mac(mac_key: &[u8], seq: u64, rec_type: u8, fragment: &[u8]) -> [u8; 20] {
    let mut mac = HmacSha1::new_from_slice(mac_key).expect("any key length");
    mac.update(&seq.to_be_bytes());
    mac.update(&[rec_type, 0x03, 0x02]);
    mac.update(&(fragment.len() as u16).to_be_bytes());
    mac.update(fragment);
    let out = mac.finalize().into_bytes();
    let mut result = [0u8; 20];
    result.copy_from_slice(&out);
    result
}

fn md5_digest(data: &[u8]) -> Vec<u8> {
    let mut h = Md5::new();
    h.update(data);
    h.finalize().to_vec()
}

fn sha1_digest(data: &[u8]) -> Vec<u8> {
    let mut h = Sha1::new();
    h.update(data);
    h.finalize().to_vec()
}

fn prf(secret: &[u8], label: &[u8], seeds: &[&[u8]], out_len: usize) -> Vec<u8> {
    let half = secret.len().div_ceil(2);
    let s1 = &secret[..half];
    let s2 = &secret[secret.len() - half..];
    let mut seed = Vec::new();
    seed.extend_from_slice(label);
    for s in seeds {
        seed.extend_from_slice(s);
    }
    let md5 = p_hash_md5(s1, &seed, out_len);
    let sha1 = p_hash_sha1(s2, &seed, out_len);
    md5.iter().zip(sha1.iter()).map(|(a, b)| a ^ b).collect()
}

fn p_hash_md5(secret: &[u8], seed: &[u8], out_len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(out_len);
    let mut a = hmac_md5(secret, seed);
    while out.len() < out_len {
        let mut msg = a.clone();
        msg.extend_from_slice(seed);
        out.extend_from_slice(&hmac_md5(secret, &msg));
        a = hmac_md5(secret, &a);
    }
    out.truncate(out_len);
    out
}

fn p_hash_sha1(secret: &[u8], seed: &[u8], out_len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(out_len);
    let mut a = hmac_sha1(secret, seed);
    while out.len() < out_len {
        let mut msg = a.clone();
        msg.extend_from_slice(seed);
        out.extend_from_slice(&hmac_sha1(secret, &msg));
        a = hmac_sha1(secret, &a);
    }
    out.truncate(out_len);
    out
}

fn hmac_md5(key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut m = Hmac::<Md5>::new_from_slice(key).expect("any key length");
    m.update(data);
    m.finalize().into_bytes().to_vec()
}

fn hmac_sha1(key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut m = HmacSha1::new_from_slice(key).expect("any key length");
    m.update(data);
    m.finalize().into_bytes().to_vec()
}

struct Rc4 {
    s: [u8; 256],
    i: u8,
    j: u8,
}

impl Rc4 {
    fn new(key: &[u8]) -> Self {
        let mut s = [0u8; 256];
        for (i, v) in s.iter_mut().enumerate() {
            *v = i as u8;
        }
        let mut j = 0u8;
        for i in 0..256 {
            j = j.wrapping_add(s[i]).wrapping_add(key[i % key.len()]);
            s.swap(i, j as usize);
        }
        Self { s, i: 0, j: 0 }
    }

    fn apply(&mut self, data: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(data.len());
        for &b in data {
            self.i = self.i.wrapping_add(1);
            self.j = self.j.wrapping_add(self.s[self.i as usize]);
            self.s.swap(self.i as usize, self.j as usize);
            let k =
                self.s[(self.s[self.i as usize].wrapping_add(self.s[self.j as usize])) as usize];
            out.push(b ^ k);
        }
        out
    }
}

// ------------------------------------------------------------ macOS utun ----

pub struct Utun {
    file: std::fs::File,
    pub name: String,
    pub index: u32,
}

#[repr(C)]
struct CtlInfo {
    ctl_id: u32,
    ctl_name: [libc::c_char; 96],
}

#[repr(C)]
struct SockaddrCtl {
    sc_len: u8,
    sc_family: u8,
    ss_sysaddr: u16,
    sc_id: u32,
    sc_unit: u32,
    sc_reserved: [u32; 5],
}

const CTLIOCGINFO: libc::c_ulong = 0xc0644e03;

impl Utun {
    /// Creates the first free utun device. Needs root.
    pub fn create() -> Result<Self, String> {
        use std::os::unix::io::FromRawFd;

        let mut last_err = String::new();
        for unit in 1u32..64 {
            let fd = unsafe { libc::socket(libc::AF_SYSTEM, libc::SOCK_DGRAM, 2) };
            if fd < 0 {
                return Err(format!(
                    "utun socket: {} (creating utun needs root)",
                    std::io::Error::last_os_error()
                ));
            }
            let mut info = CtlInfo {
                ctl_id: 0,
                ctl_name: [0; 96],
            };
            let ctl_name = b"com.apple.net.utun_control";
            for (i, b) in ctl_name.iter().enumerate() {
                info.ctl_name[i] = *b as libc::c_char;
            }
            let rc = unsafe { libc::ioctl(fd, CTLIOCGINFO, &mut info) };
            if rc < 0 {
                last_err = format!("ioctl CTLIOCGINFO: {}", std::io::Error::last_os_error());
                unsafe { libc::close(fd) };
                continue;
            }
            let addr = SockaddrCtl {
                sc_len: std::mem::size_of::<SockaddrCtl>() as u8,
                sc_family: libc::AF_SYSTEM as u8,
                ss_sysaddr: 2, // AF_SYS_CONTROL
                sc_id: info.ctl_id,
                sc_unit: unit,
                sc_reserved: [0; 5],
            };
            let rc = unsafe {
                libc::connect(
                    fd,
                    &addr as *const SockaddrCtl as *const libc::sockaddr,
                    std::mem::size_of::<SockaddrCtl>() as u32,
                )
            };
            if rc == 0 {
                let name = format!("utun{}", unit - 1);
                let cname = std::ffi::CString::new(name.clone()).unwrap();
                let index = unsafe { libc::if_nametoindex(cname.as_ptr()) };
                let file = unsafe { std::fs::File::from_raw_fd(fd) };
                return Ok(Self { file, name, index });
            }
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EPERM) {
                unsafe { libc::close(fd) };
                return Err("utun creation needs root: run the binary with sudo".into());
            }
            last_err = format!("utun unit {unit}: {err}");
            unsafe { libc::close(fd) };
        }
        Err(last_err)
    }

    /// ifconfig <name> inet <ip> <ip> mtu <mtu> up
    pub fn configure(&self, ip: [u8; 4], mtu: u32) -> Result<(), String> {
        let ip_s = format!("{}.{}.{}.{}", ip[0], ip[1], ip[2], ip[3]);
        let out = std::process::Command::new("/sbin/ifconfig")
            .args([&self.name, "inet", &ip_s, &ip_s, "mtu", &mtu.to_string(), "up"])
            .output()
            .map_err(|e| format!("ifconfig: {e}"))?;
        if !out.status.success() {
            return Err(format!(
                "ifconfig failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            ));
        }
        Ok(())
    }

    /// Reads one IP packet; macOS prefixes a 4-byte address family we strip.
    pub fn read_packet(&mut self, buf: &mut [u8]) -> Result<usize, String> {
        read_utun_packet(&mut self.file, buf)
    }

    /// Writes one IP packet with the 4-byte address family prefix.
    pub fn write_packet(&mut self, packet: &[u8]) -> Result<(), String> {
        write_utun_packet(&mut self.file, packet)
    }

    pub fn try_clone(&self) -> Result<std::fs::File, String> {
        self.file
            .try_clone()
            .map_err(|e| format!("clone utun: {e}"))
    }

    pub fn add_route(&self, target: &str, host: bool) -> Result<(), String> {
        route_cmd("add", target, host, &self.name)
    }

    pub fn delete_route(&self, target: &str, host: bool) {
        let _ = route_cmd("delete", target, host, &self.name);
    }
}

pub fn read_utun_packet(file: &mut std::fs::File, buf: &mut [u8]) -> Result<usize, String> {
    let n = file.read(buf).map_err(|e| format!("utun read: {e}"))?;
    if n < 4 {
        return Err("utun read: short packet".into());
    }
    buf.copy_within(4..n, 0);
    Ok(n - 4)
}

pub fn write_utun_packet(file: &mut std::fs::File, packet: &[u8]) -> Result<(), String> {
    if packet.is_empty() {
        return Ok(());
    }
    let af: u32 = if packet[0] >> 4 == 6 { 30 } else { 2 };
    let mut framed = Vec::with_capacity(4 + packet.len());
    framed.extend_from_slice(&af.to_be_bytes());
    framed.extend_from_slice(packet);
    file.write_all(&framed)
        .map_err(|e| format!("utun write: {e}"))
}

fn route_cmd(action: &str, target: &str, host: bool, iface: &str) -> Result<(), String> {
    let kind = if host { "-host" } else { "-net" };
    let out = std::process::Command::new("/sbin/route")
        .args(["-n", action, kind, target, "-interface", iface])
        .output()
        .map_err(|e| format!("route: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "route {action} {target}: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(())
}

// ------------------------------------------------------- server config ----

pub fn fetch(session: &Session, path: &str) -> Result<String, String> {
    let cookie = format!("TWFID={}", session.twfid);
    let (status, body) = https(
        &session.host,
        &session.server,
        "GET",
        path,
        Some(&[("Cookie", cookie.as_str())]),
        None,
    )?;
    if status != 200 {
        return Err(format!("{path}: status {status}"));
    }
    Ok(String::from_utf8_lossy(&body).to_string())
}

pub struct ServerInfo {
    pub dns_servers: Vec<String>,
    pub dns_rules: Vec<(String, String)>,
}

/// Parses the `<Dns dnsserver="..." data="..."/>` element of rclist.csp.
pub fn parse_server_info(xml: &str) -> ServerInfo {
    let tag = xml
        .find("<Dns")
        .map(|start| {
            let end = xml[start..]
                .find('>')
                .map(|e| start + e + 1)
                .unwrap_or(xml.len());
            &xml[start..end]
        })
        .unwrap_or("");
    let mut dns_servers = Vec::new();
    let mut dns_rules = Vec::new();
    for (name, value) in attributes(tag) {
        match name.as_str() {
            "dnsserver" => {
                dns_servers = value
                    .split(';')
                    .filter(|s| !s.is_empty())
                    .map(|s| s.to_string())
                    .collect();
            }
            "data" => {
                for entry in value.split(';').filter(|s| !s.is_empty()) {
                    let parts: Vec<&str> = entry.split(':').collect();
                    if parts.len() == 3 {
                        dns_rules.push((parts[1].to_string(), parts[2].to_string()));
                    }
                }
            }
            _ => {}
        }
    }
    ServerInfo {
        dns_servers,
        dns_rules,
    }
}

fn attributes(tag: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let bytes = tag.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        while i < bytes.len() && !(bytes[i] as char).is_ascii_alphabetic() {
            i += 1;
        }
        let start = i;
        while i < bytes.len() && ((bytes[i] as char).is_ascii_alphanumeric() || bytes[i] == b'_') {
            i += 1;
        }
        if start == i {
            break;
        }
        let name = &tag[start..i];
        while i < bytes.len() && (bytes[i] as char).is_whitespace() {
            i += 1;
        }
        if i >= bytes.len() || bytes[i] != b'=' {
            continue;
        }
        i += 1;
        while i < bytes.len() && (bytes[i] as char).is_whitespace() {
            i += 1;
        }
        if i >= bytes.len() || (bytes[i] != b'"' && bytes[i] != b'\'') {
            continue;
        }
        let quote = bytes[i];
        i += 1;
        let vstart = i;
        while i < bytes.len() && bytes[i] != quote {
            i += 1;
        }
        out.push((name.to_string(), tag[vstart..i].to_string()));
        i += 1;
    }
    out
}

// ------------------------------------------------------------- DNS -------------------------------------------------------------

/// Sends one DNS query to `dns_ip:53` over the TCP tunnel (RFC 1035 TCP
/// framing) and returns the raw DNS response.
pub fn dns_query_over_tcp(
    session: &Session,
    dns_ip: &str,
    query: &[u8],
) -> Result<Vec<u8>, String> {
    let mut conn = dial_tcp(&session.server, dns_ip, 53, &session.twfid)?;
    let mut framed = Vec::with_capacity(2 + query.len());
    framed.extend_from_slice(&(query.len() as u16).to_be_bytes());
    framed.extend_from_slice(query);
    conn.write_app(&framed)?;
    let len = conn.read_exact_app(2)?;
    let n = u16::from_be_bytes([len[0], len[1]]) as usize;
    conn.read_exact_app(n)
}

pub fn build_dns_query(name: &str, id: u16) -> Vec<u8> {
    let mut q = Vec::with_capacity(32 + name.len());
    q.extend_from_slice(&id.to_be_bytes());
    q.extend_from_slice(&[0x01, 0x00]); // recursion desired
    q.extend_from_slice(&[0x00, 0x01]); // QDCOUNT
    q.extend_from_slice(&[0x00, 0x00, 0x00, 0x00, 0x00, 0x00]); // AN/NS/AR
    for label in name.trim_end_matches('.').split('.') {
        q.push(label.len() as u8);
        q.extend_from_slice(label.as_bytes());
    }
    q.push(0);
    q.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]); // A, IN
    q
}

pub struct DnsAnswer {
    pub rcode: u8,
    pub answers: Vec<std::net::Ipv4Addr>,
}

/// Just enough DNS to read A records from a response.
pub fn parse_dns_answer(msg: &[u8]) -> Result<DnsAnswer, String> {
    if msg.len() < 12 {
        return Err("short DNS response".into());
    }
    let rcode = msg[3] & 0x0f;
    let qd = u16::from_be_bytes([msg[4], msg[5]]) as usize;
    let an = u16::from_be_bytes([msg[6], msg[7]]) as usize;
    let mut p = 12;
    for _ in 0..qd {
        p = skip_dns_name(msg, p)?;
        p += 4;
        if p > msg.len() {
            return Err("bad DNS question".into());
        }
    }
    let mut answers = Vec::new();
    for _ in 0..an {
        p = skip_dns_name(msg, p)?;
        if p + 10 > msg.len() {
            return Err("bad DNS answer".into());
        }
        let rtype = u16::from_be_bytes([msg[p], msg[p + 1]]);
        let rdlen = u16::from_be_bytes([msg[p + 8], msg[p + 9]]) as usize;
        p += 10;
        if p + rdlen > msg.len() {
            return Err("bad DNS rdata".into());
        }
        if rtype == 1 && rdlen == 4 {
            answers.push(std::net::Ipv4Addr::new(
                msg[p],
                msg[p + 1],
                msg[p + 2],
                msg[p + 3],
            ));
        }
        p += rdlen;
    }
    Ok(DnsAnswer { rcode, answers })
}

fn skip_dns_name(msg: &[u8], mut p: usize) -> Result<usize, String> {
    loop {
        if p >= msg.len() {
            return Err("DNS name past end".into());
        }
        let len = msg[p] as usize;
        if len == 0 {
            return Ok(p + 1);
        }
        if len & 0xc0 == 0xc0 {
            return Ok(p + 2);
        }
        p += 1 + len;
    }
}

// ------------------------------------------------------------- IPv4/UDP ----

pub struct UdpPacket<'a> {
    pub src: [u8; 4],
    pub dst: [u8; 4],
    pub sport: u16,
    pub dport: u16,
    pub payload: &'a [u8],
}

pub fn ipv4_udp_packet(
    src: [u8; 4],
    dst: [u8; 4],
    sport: u16,
    dport: u16,
    payload: &[u8],
) -> Vec<u8> {
    let udp_len = 8 + payload.len();
    let total = 20 + udp_len;
    let mut pkt = Vec::with_capacity(total);
    pkt.extend_from_slice(&[0x45, 0x00]);
    pkt.extend_from_slice(&(total as u16).to_be_bytes());
    pkt.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]); // id, flags/fragment
    pkt.push(64); // TTL
    pkt.push(17); // UDP
    pkt.extend_from_slice(&[0x00, 0x00]); // header checksum
    pkt.extend_from_slice(&src);
    pkt.extend_from_slice(&dst);
    let ip_sum = checksum(&pkt[..20]);
    pkt[10..12].copy_from_slice(&ip_sum.to_be_bytes());

    let udp_start = pkt.len();
    pkt.extend_from_slice(&sport.to_be_bytes());
    pkt.extend_from_slice(&dport.to_be_bytes());
    pkt.extend_from_slice(&(udp_len as u16).to_be_bytes());
    pkt.extend_from_slice(&[0x00, 0x00]); // UDP checksum
    pkt.extend_from_slice(payload);

    let mut pseudo = Vec::with_capacity(12 + udp_len);
    pseudo.extend_from_slice(&src);
    pseudo.extend_from_slice(&dst);
    pseudo.push(0);
    pseudo.push(17);
    pseudo.extend_from_slice(&(udp_len as u16).to_be_bytes());
    pseudo.extend_from_slice(&pkt[udp_start..]);
    let mut udp_sum = checksum(&pseudo);
    if udp_sum == 0 {
        udp_sum = 0xffff;
    }
    pkt[udp_start + 6..udp_start + 8].copy_from_slice(&udp_sum.to_be_bytes());
    pkt
}

pub fn parse_ipv4_udp(packet: &[u8]) -> Option<UdpPacket<'_>> {
    if packet.len() < 28 || packet[0] >> 4 != 4 {
        return None;
    }
    let ihl = ((packet[0] & 0x0f) as usize) * 4;
    if ihl < 20 || packet[9] != 17 || packet.len() < ihl + 8 {
        return None;
    }
    let total = u16::from_be_bytes([packet[2], packet[3]]) as usize;
    let end = total.min(packet.len());
    if end < ihl + 8 {
        return None;
    }
    let udp = &packet[ihl..end];
    let udp_len = (u16::from_be_bytes([udp[4], udp[5]]) as usize).min(udp.len());
    if udp_len < 8 {
        return None;
    }
    Some(UdpPacket {
        src: [packet[12], packet[13], packet[14], packet[15]],
        dst: [packet[16], packet[17], packet[18], packet[19]],
        sport: u16::from_be_bytes([udp[0], udp[1]]),
        dport: u16::from_be_bytes([udp[2], udp[3]]),
        payload: &udp[8..udp_len],
    })
}

fn checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut chunks = data.chunks_exact(2);
    for c in &mut chunks {
        sum += u16::from_be_bytes([c[0], c[1]]) as u32;
    }
    if let Some(&last) = chunks.remainder().first() {
        sum += (last as u32) << 8;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

// ------------------------------------------------------ CLI support ----

/// Binds a UDP socket with SO_REUSEADDR (macOS mDNSResponder holds 0.0.0.0:53).
pub fn bind_udp_reuse(ip: [u8; 4], port: u16) -> Result<std::net::UdpSocket, String> {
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
        Ok(std::net::UdpSocket::from_raw_fd(fd))
    }
}

/// IP ranges from rclist.csp `<Rc host="a~b;c~d">` as CIDR prefixes.
pub fn parse_resource_cidrs(xml: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = xml;
    while let Some(pos) = rest.find("<Rc ") {
        let tail = &rest[pos..];
        let end = tail.find('>').map(|e| e + 1).unwrap_or(tail.len());
        let tag = &tail[..end];
        for (name, value) in attributes(tag) {
            if name != "host" {
                continue;
            }
            for entry in value.split(';') {
                let entry = entry.trim();
                if entry.is_empty() {
                    continue;
                }
                // Some entries are URLs; routes only make sense for their host.
                let candidate = match entry.split_once("://") {
                    Some((_, rest)) => rest.split('/').next().unwrap_or(rest),
                    None => entry,
                };
                if let Some((a, b)) = candidate.split_once('~') {
                    let (Ok(a), Ok(b)) =
                        (a.parse::<std::net::Ipv4Addr>(), b.parse::<std::net::Ipv4Addr>())
                    else {
                        continue;
                    };
                    let mut start = u32::from(a) as u64;
                    let end = u32::from(b) as u64;
                    if start > end {
                        continue;
                    }
                    while start <= end {
                        let align = if start == 0 {
                            1u64 << 32
                        } else {
                            start & start.wrapping_neg()
                        };
                        let remaining = end - start + 1;
                        let size = align.min(1u64 << (63 - remaining.leading_zeros()));
                        let size = size.min(remaining);
                        let bits = 32 - (size.trailing_zeros() as u32);
                        let ip = std::net::Ipv4Addr::from(start as u32);
                        out.push(format!("{ip}/{bits}"));
                        start += size;
                    }
                } else if let Ok(ip) = candidate.parse::<std::net::Ipv4Addr>() {
                    out.push(format!("{ip}/32"));
                }
            }
        }
        rest = &tail[end..];
    }
    out.sort();
    out.dedup();
    out
}

pub fn keepalive(session: &Session) -> Result<(), String> {
    let path = format!(
        "/por/update_session.csp?twfid={}&apiversion=1",
        session.twfid
    );
    let cookie = format!("TWFID={}", session.twfid);
    let (status, _) = https(
        &session.host,
        &session.server,
        "GET",
        &path,
        Some(&[("Cookie", cookie.as_str())]),
        None,
    )?;
    if status != 200 {
        return Err(format!("update_session status {status}"));
    }
    Ok(())
}
