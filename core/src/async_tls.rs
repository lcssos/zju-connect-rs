//! Tokio (async) variant of the fake-TLS transport, used by the non-TUN
//! TCPP proxy path so per-connection tunnels cost no OS threads.

use std::time::Duration;

use rsa::pkcs8::DecodePublicKey;
use rsa::{Pkcs1v15Encrypt, RsaPublicKey};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use x509_parser::prelude::*;

use crate::{
    build_client_hello, handshake_message, md5_digest, open_record, prf, seal_record, sha1_digest,
    Rc4,
};

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

async fn write_with_timeout<W: AsyncWrite + Unpin>(stream: &mut W, data: &[u8]) -> Result<(), String> {
    tokio::time::timeout(HANDSHAKE_TIMEOUT, stream.write_all(data))
        .await
        .map_err(|_| "write timeout".to_string())?
        .map_err(|e| format!("write: {e}"))
}

async fn read_exact_with_timeout<R: AsyncRead + Unpin>(
    stream: &mut R,
    buf: &mut [u8],
) -> Result<(), String> {
    tokio::time::timeout(HANDSHAKE_TIMEOUT, stream.read_exact(buf))
        .await
        .map_err(|_| "read timeout".to_string())?
        .map(|_| ())
        .map_err(|e| format!("read: {e}"))
}

async fn awrite_plain_record(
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
    write_with_timeout(stream, &rec).await
}

async fn aread_record(stream: &mut TcpStream) -> Result<(u8, Vec<u8>), String> {
    let mut header = [0u8; 5];
    read_exact_with_timeout(stream, &mut header)
        .await
        .map_err(|e| format!("read record header: {e}"))?;
    let len = u16::from_be_bytes([header[3], header[4]]) as usize;
    let mut payload = vec![0u8; len];
    read_exact_with_timeout(stream, &mut payload)
        .await
        .map_err(|e| format!("read record body: {e}"))?;
    Ok((header[0], payload))
}

pub struct FakeTlsAsync {
    stream: TcpStream,
    client_rc4: Rc4,
    server_rc4: Rc4,
    client_mac: Vec<u8>,
    server_mac: Vec<u8>,
    client_seq: u64,
    server_seq: u64,
    pending: Vec<u8>,
}

impl FakeTlsAsync {
    pub async fn connect_tcp(addr: &str) -> Result<Self, String> {
        Self::connect_with_tunnel_type(addr, b"TCPP").await
    }

    pub async fn connect_with_tunnel_type(
        addr: &str,
        tunnel_type: &[u8; 4],
    ) -> Result<Self, String> {
        let mut stream = tokio::time::timeout(HANDSHAKE_TIMEOUT, TcpStream::connect(addr))
            .await
            .map_err(|_| format!("dial {addr}: timeout"))?
            .map_err(|e| format!("dial {addr}: {e}"))?;
        stream.set_nodelay(true).ok();

        let mut client_random = [0u8; 32];
        rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut client_random);

        let client_hello = build_client_hello(&client_random, tunnel_type);
        awrite_plain_record(&mut stream, 0x16, 0x0301, &client_hello).await?;

        let mut transcript = client_hello.clone();
        let mut server_random = [0u8; 32];
        let mut saw_hello_done = false;
        let mut server_cert_der: Option<Vec<u8>> = None;
        let mut saw_server_hello = false;
        let mut hs_buf: Vec<u8> = Vec::new();

        while !saw_hello_done {
            let (rec_type, payload) = aread_record(&mut stream).await?;
            if rec_type != 0x16 {
                return Err(format!(
                    "unexpected record type {rec_type:#x} during handshake"
                ));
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
        let (_, cert) =
            X509Certificate::from_der(&cert_der).map_err(|e| format!("x509: {e}"))?;
        let rsa_pub = RsaPublicKey::from_public_key_der(cert.public_key().raw)
            .map_err(|e| format!("server RSA key: {e}"))?;

        let mut premaster = [0u8; 48];
        premaster[0] = 0x03;
        premaster[1] = 0x02;
        rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut premaster[2..]);
        let encrypted = rsa_pub
            .encrypt(&mut rand::thread_rng(), Pkcs1v15Encrypt, &premaster)
            .map_err(|e| format!("RSA encrypt: {e}"))?;
        let mut cke_body = Vec::with_capacity(2 + encrypted.len());
        cke_body.extend_from_slice(&(encrypted.len() as u16).to_be_bytes());
        cke_body.extend_from_slice(&encrypted);
        let cke = handshake_message(0x10, &cke_body);
        transcript.extend_from_slice(&cke);
        awrite_plain_record(&mut stream, 0x16, 0x0302, &cke).await?;

        let master = prf(&premaster, b"master secret", &[&client_random, &server_random], 48);
        let key_block = prf(
            &master,
            b"key expansion",
            &[&server_random, &client_random],
            2 * 16 + 2 * 20,
        );
        let client_mac = key_block[0..20].to_vec();
        let server_mac = key_block[20..40].to_vec();
        let client_key = &key_block[40..56];
        let server_key = &key_block[56..72];

        let mut client_rc4 = Rc4::new(client_key);
        let mut server_rc4 = Rc4::new(server_key);

        write_with_timeout(&mut stream, &[0x14, 0x03, 0x02, 0x00, 0x01, 0x01])
            .await
            .map_err(|e| format!("send CCS: {e}"))?;

        let verify = prf(
            &master,
            b"client finished",
            &[&md5_digest(&transcript), &sha1_digest(&transcript)],
            12,
        );
        let mut finished_msg = handshake_message(0x14, &verify);
        let finished_record = seal_record(0x16, &mut finished_msg, &mut client_rc4, &client_mac, 0);
        write_with_timeout(&mut stream, &finished_record)
            .await
            .map_err(|e| format!("send Finished: {e}"))?;
        transcript.extend_from_slice(&handshake_message(0x14, &verify));

        let (t, payload) = aread_record(&mut stream).await?;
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
        let (t, payload) = aread_record(&mut stream).await?;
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

    pub async fn write_app(&mut self, data: &[u8]) -> Result<(), String> {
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
                .await
                .map_err(|e| format!("write app: {e}"))?;
            offset = end;
        }
        Ok(())
    }

    pub async fn read_app(&mut self, buf: &mut [u8]) -> Result<usize, String> {
        while self.pending.is_empty() {
            let mut header = [0u8; 5];
            self.stream
                .read_exact(&mut header)
                .await
                .map_err(|e| format!("read record header: {e}"))?;
            let len = u16::from_be_bytes([header[3], header[4]]) as usize;
            let mut payload = vec![0u8; len];
            self.stream
                .read_exact(&mut payload)
                .await
                .map_err(|e| format!("read record body: {e}"))?;
            let t = header[0];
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

    pub async fn read_exact_app(&mut self, n: usize) -> Result<Vec<u8>, String> {
        let mut out = Vec::with_capacity(n);
        let mut tmp = [0u8; 512];
        while out.len() < n {
            let want = (n - out.len()).min(tmp.len());
            let got = self.read_app(&mut tmp[..want]).await?;
            if got == 0 {
                return Err("connection closed".into());
            }
            out.extend_from_slice(&tmp[..got]);
        }
        Ok(out)
    }

    pub fn split(self) -> (FakeTlsAsyncWriter, FakeTlsAsyncReader) {
        let (read_stream, write_stream) = self.stream.into_split();
        (
            FakeTlsAsyncWriter {
                stream: write_stream,
                rc4: self.client_rc4,
                mac: self.client_mac,
                seq: self.client_seq,
            },
            FakeTlsAsyncReader {
                stream: read_stream,
                rc4: self.server_rc4,
                mac: self.server_mac,
                seq: self.server_seq,
                pending: self.pending,
            },
        )
    }
}

pub struct FakeTlsAsyncWriter {
    stream: tokio::net::tcp::OwnedWriteHalf,
    rc4: Rc4,
    mac: Vec<u8>,
    seq: u64,
}

impl FakeTlsAsyncWriter {
    pub async fn write_app(&mut self, data: &[u8]) -> Result<(), String> {
        let mut offset = 0;
        while offset < data.len() {
            let end = (offset + 16384).min(data.len());
            let mut fragment = data[offset..end].to_vec();
            let record = seal_record(0x17, &mut fragment, &mut self.rc4, &self.mac, self.seq);
            self.seq += 1;
            self.stream
                .write_all(&record)
                .await
                .map_err(|e| format!("write app: {e}"))?;
            offset = end;
        }
        Ok(())
    }

    pub async fn shutdown(&mut self) {
        let _ = self.stream.shutdown().await;
    }
}

pub struct FakeTlsAsyncReader {
    stream: tokio::net::tcp::OwnedReadHalf,
    rc4: Rc4,
    mac: Vec<u8>,
    seq: u64,
    pending: Vec<u8>,
}

impl FakeTlsAsyncReader {
    pub async fn read_app(&mut self, buf: &mut [u8]) -> Result<usize, String> {
        while self.pending.is_empty() {
            let mut header = [0u8; 5];
            self.stream
                .read_exact(&mut header)
                .await
                .map_err(|e| format!("read record header: {e}"))?;
            let len = u16::from_be_bytes([header[3], header[4]]) as usize;
            let mut payload = vec![0u8; len];
            self.stream
                .read_exact(&mut payload)
                .await
                .map_err(|e| format!("read record body: {e}"))?;
            let t = header[0];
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

/// Async version of [`crate::dial_tcp`]: opens a per-connection TCP tunnel
/// (`TCPP`) with the C01/C02/C03 ASCII handshake.
pub async fn dial_tcp_async(
    server: &str,
    dst: &str,
    port: u16,
    twfid: &str,
) -> Result<FakeTlsAsync, String> {
    let mut conn = FakeTlsAsync::connect_with_tunnel_type(server, b"TCPP").await?;
    let commands = [
        ("C01", "C01 HELLO\r\nCLIENT: WINDOWS/10.0\r\n\r\n".to_string()),
        ("C02", format!("C02 AUTH SESSION\r\nID: {twfid}\r\n\r\n")),
        (
            "C03",
            format!(
                "C03 CONNECT RESOURCE\r\nVER: 4\r\nDST: {dst} {port}\r\nTYPE: GENERAL\r\n\r\n"
            ),
        ),
    ];
    for (code, message) in commands {
        let header = tokio::time::timeout(HANDSHAKE_TIMEOUT, async {
            conn.write_app(message.as_bytes()).await?;
            read_header_async(&mut conn).await
        })
        .await
        .map_err(|_| format!("TCP tunnel {code}: timeout"))??;
        let ok = format!("{code} OK\r\n");
        if !header.starts_with(&ok) {
            return Err(format!(
                "TCP tunnel {code}: unexpected response {header:?}"
            ));
        }
    }
    Ok(conn)
}

async fn read_header_async(conn: &mut FakeTlsAsync) -> Result<String, String> {
    let mut reply = Vec::new();
    let mut b = [0u8; 1];
    while !reply.ends_with(b"\r\n\r\n") {
        if reply.len() >= 4096 {
            return Err("TCP tunnel: response header too large".into());
        }
        let n = conn.read_app(&mut b).await?;
        if n == 0 {
            return Err("TCP tunnel: connection closed while reading header".into());
        }
        reply.push(b[0]);
    }
    String::from_utf8(reply).map_err(|e| format!("TCP tunnel: header not UTF-8: {e}"))
}
