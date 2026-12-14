//! HTTP/1.1 wire framing, endpoint parsing, and chunked body reader for [`super::DoClient`].
use super::{Connection, DoError, Endpoint};
use std::collections::BTreeMap;
use std::io::{self, BufRead, BufReader, Read};

pub(super) const HEADER_LIMIT: usize = 16 * 1024;
const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";

pub(super) fn parse_endpoint(raw: &str) -> Result<Endpoint, DoError> {
    let invalid = || DoError::Invalid(format!("invalid worker_url {raw:?}"));
    let (rest, tls) = if let Some(rest) = raw.strip_prefix("https://") {
        (rest, true)
    } else if let Some(rest) = raw.strip_prefix("http://") {
        (rest, false)
    } else {
        return Err(invalid());
    };
    let default_port = if tls { 443 } else { 80 };
    let (authority, base_path) = match rest.split_once('/') {
        Some((auth, path)) => {
            let trimmed = path.trim_end_matches('/');
            let base = if trimmed.is_empty() {
                String::new()
            } else {
                format!("/{trimmed}")
            };
            (auth, base)
        }
        None => (rest, String::new()),
    };
    if authority.is_empty() || authority.contains('@') {
        return Err(invalid());
    }
    let (host, port) = if let Some(bracketed) = authority.strip_prefix('[') {
        let (addr, after) = bracketed.split_once(']').ok_or_else(invalid)?;
        let port = match after.strip_prefix(':') {
            Some(p) => p.parse::<u16>().map_err(|_| invalid())?,
            None if after.is_empty() => default_port,
            None => return Err(invalid()),
        };
        (addr, port)
    } else {
        match authority.rsplit_once(':') {
            Some((h, p)) => (h, p.parse::<u16>().map_err(|_| invalid())?),
            None => (authority, default_port),
        }
    };
    if host.is_empty() || port == 0 {
        return Err(invalid());
    }
    Ok(Endpoint {
        host: host.to_owned(),
        port,
        host_header: authority.to_owned(),
        base_path,
        tls,
    })
}

pub(super) fn percent_encode_segment(s: &str) -> String {
    let mut out = Vec::with_capacity(s.len());
    for byte in s.bytes() {
        if byte.is_ascii_alphanumeric() || b"._-~".contains(&byte) {
            out.push(byte);
        } else {
            out.push(b'%');
            out.push(HEX_LOWER[((byte >> 4) & 0xf) as usize]);
            out.push(HEX_LOWER[(byte & 0xf) as usize]);
        }
    }
    String::from_utf8(out).expect("percent-encoded segment is ASCII")
}

pub(super) enum Framing {
    Length(u64),
    Chunked,
    Close,
    None,
}

pub(super) fn response_framing(
    method: &str,
    status: u16,
    headers: &BTreeMap<String, String>,
) -> Result<Framing, String> {
    if method == "HEAD" || status == 204 || status == 304 {
        return Ok(Framing::None);
    }
    match (
        headers.get("content-length"),
        headers.get("transfer-encoding"),
    ) {
        (Some(len), None) => Ok(Framing::Length(
            len.parse::<u64>()
                .map_err(|_| format!("bad content-length {len:?}"))?,
        )),
        (None, Some(te)) if te.eq_ignore_ascii_case("chunked") => Ok(Framing::Chunked),
        (None, None) => Ok(Framing::Close),
        _ => Err("ambiguous HTTP reply framing".to_owned()),
    }
}

pub(super) fn is_reusable(
    version: &str,
    until_close: bool,
    reader: &BufReader<&mut Connection>,
    headers: &BTreeMap<String, String>,
) -> bool {
    version == "HTTP/1.1"
        && !until_close
        && reader.buffer().is_empty()
        && !headers
            .get("connection")
            .is_some_and(|v| v.split(',').any(|t| t.trim().eq_ignore_ascii_case("close")))
}

pub(super) fn read_head(
    reader: &mut impl BufRead,
) -> Result<(&'static str, u16, BTreeMap<String, String>), String> {
    let mut remaining = HEADER_LIMIT;
    let mut buf = Vec::with_capacity(256);
    let version;
    let status;
    {
        let line = read_http_line_into(reader, &mut remaining, &mut buf)?;
        let mut words = line.splitn(3, ' ');
        version = match words.next() {
            Some("HTTP/1.1") => "HTTP/1.1",
            Some("HTTP/1.0") => "HTTP/1.0",
            _ => return Err(format!("bad HTTP version in {line:?}")),
        };
        status = words
            .next()
            .filter(|s| s.len() == 3)
            .and_then(|s| s.parse::<u16>().ok())
            .filter(|s| (200..=599).contains(s))
            .ok_or_else(|| format!("bad HTTP status in {line:?}"))?;
    }
    let mut headers = BTreeMap::new();
    loop {
        let line = read_http_line_into(reader, &mut remaining, &mut buf)?;
        if line.is_empty() {
            return Ok((version, status, headers));
        }
        let (name, val) = line.split_once(':').ok_or("malformed reply header")?;
        headers.insert(name.trim().to_ascii_lowercase(), val.trim().to_owned());
    }
}

fn read_http_line_into<'a>(
    reader: &mut impl BufRead,
    remaining: &mut usize,
    buf: &'a mut Vec<u8>,
) -> Result<&'a str, String> {
    buf.clear();
    let n = reader
        .take(*remaining as u64 + 1)
        .read_until(b'\n', buf)
        .map_err(|e| format!("reply read: {e}"))?;
    if n == 0 {
        return Err("connection closed before reply".to_owned());
    }
    if n > *remaining || !buf.ends_with(b"\r\n") {
        return Err("reply line too long or unterminated".to_owned());
    }
    *remaining -= n;
    buf.truncate(n - 2);
    std::str::from_utf8(buf).map_err(|_| "reply line not UTF-8".to_owned())
}

pub(super) fn read_body_into(
    reader: &mut impl BufRead,
    framing: Framing,
    out: &mut Vec<u8>,
    limit: u64,
) -> Result<(), String> {
    if let Framing::Length(len) = framing {
        if len > limit {
            return Err("reply body exceeded limit".to_owned());
        }
        let n = len as usize;
        if n == 0 {
            return Ok(());
        }
        out.resize(n, 0);
        return reader
            .read_exact(out)
            .map_err(|e| format!("body: truncated content-length body: {e}"));
    }
    let mut stream = FramedStream {
        reader,
        framing,
        chunk_left: 0,
        done: false,
    };
    let mut buf = [0u8; 16 * 1024];
    loop {
        let n = stream.read(&mut buf).map_err(|e| format!("body: {e}"))?;
        if n == 0 {
            return Ok(());
        }
        if (out.len() as u64) + (n as u64) > limit {
            return Err("reply body exceeded limit".to_owned());
        }
        out.extend_from_slice(&buf[..n]);
    }
}

pub(super) struct FramedStream<'a, R: BufRead> {
    pub(super) reader: &'a mut R,
    pub(super) framing: Framing,
    pub(super) chunk_left: u64,
    pub(super) done: bool,
}

impl<R: BufRead> Read for FramedStream<'_, R> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if self.done || out.is_empty() {
            return Ok(0);
        }
        match &mut self.framing {
            Framing::None => {
                self.done = true;
                Ok(0)
            }
            Framing::Close => {
                let n = self.reader.read(out)?;
                if n == 0 {
                    self.done = true;
                }
                Ok(n)
            }
            Framing::Length(left) => {
                if *left == 0 {
                    self.done = true;
                    return Ok(0);
                }
                let want = out.len().min(*left as usize);
                let n = self.reader.read(&mut out[..want])?;
                if n == 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::ConnectionAborted,
                        "truncated content-length body",
                    ));
                }
                *left -= n as u64;
                if *left == 0 {
                    self.done = true;
                }
                Ok(n)
            }
            Framing::Chunked => {
                if self.chunk_left == 0 {
                    let mut rem = 128;
                    let mut line_buf = Vec::with_capacity(32);
                    let size = {
                        let line = read_http_line_into(self.reader, &mut rem, &mut line_buf)
                            .map_err(|e| io::Error::new(io::ErrorKind::ConnectionAborted, e))?;
                        let size_hex = line.split(';').next().unwrap_or("");
                        u64::from_str_radix(size_hex.trim(), 16)
                            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "chunk size"))?
                    };
                    if size == 0 {
                        let mut rem = HEADER_LIMIT;
                        while !read_http_line_into(self.reader, &mut rem, &mut line_buf)
                            .map_err(|e| io::Error::new(io::ErrorKind::ConnectionAborted, e))?
                            .is_empty()
                        {}
                        self.done = true;
                        return Ok(0);
                    }
                    self.chunk_left = size;
                }
                let want = out.len().min(self.chunk_left as usize);
                let n = self.reader.read(&mut out[..want])?;
                if n == 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::ConnectionAborted,
                        "truncated chunk",
                    ));
                }
                self.chunk_left -= n as u64;
                if self.chunk_left == 0 {
                    let mut crlf = [0u8; 2];
                    self.reader.read_exact(&mut crlf).map_err(|e| {
                        if e.kind() == io::ErrorKind::UnexpectedEof {
                            io::Error::new(io::ErrorKind::ConnectionAborted, "truncated chunk CRLF")
                        } else {
                            e
                        }
                    })?;
                    if crlf != *b"\r\n" {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "missing chunk CRLF",
                        ));
                    }
                }
                Ok(n)
            }
        }
    }
}

pub(super) fn has_ctl_or_crlf(s: &str) -> bool {
    s.bytes()
        .any(|b| b == b'\r' || b == b'\n' || b == 0 || b.is_ascii_control())
}
