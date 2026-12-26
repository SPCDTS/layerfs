//! HTTP/1.1 wire framing, endpoint parsing, and chunked body reader for [`super::DoClient`].
use super::{Connection, DoError, Endpoint};
use std::collections::BTreeMap;
use std::io::{self, BufRead, BufReader, Read};

pub(super) const HEADER_LIMIT: usize = 16 * 1024;
const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";

#[derive(Debug)]
pub(super) struct WireError {
    pub(super) message: String,
    pub(super) kind: Option<io::ErrorKind>,
}

impl WireError {
    pub(super) fn protocol(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            kind: None,
        }
    }

    pub(super) fn io(prefix: &str, err: io::Error) -> Self {
        let kind = err.kind();
        Self {
            message: format!("{prefix}: {err}"),
            kind: Some(kind),
        }
    }

    pub(super) fn is_timeout(&self) -> bool {
        matches!(
            self.kind,
            Some(io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock)
        )
    }
}

pub(crate) const VALID_LOCATION_HINTS: &[&str] = &[
    "wnam", "enam", "sam", "weur", "eeur", "apac", "oc", "afr", "me",
];

pub(crate) fn validate_location_hint(raw: &str) -> Result<String, DoError> {
    let normalized = raw.trim().to_ascii_lowercase();
    if VALID_LOCATION_HINTS.contains(&normalized.as_str()) {
        Ok(normalized)
    } else {
        Err(DoError::Invalid(format!(
            "invalid location hint {raw:?}; expected one of wnam|enam|sam|weur|eeur|apac|oc|afr|me"
        )))
    }
}

fn extract_location_query(query: &str) -> Result<Option<String>, DoError> {
    let mut found = None;
    for pair in query.split('&').filter(|p| !p.is_empty()) {
        if let Some((k, v)) = pair.split_once('=') {
            if k == "location" {
                found = Some(validate_location_hint(v)?);
            }
        }
    }
    Ok(found)
}

pub(super) fn parse_endpoint(raw: &str) -> Result<Endpoint, DoError> {
    let invalid = || DoError::Invalid(format!("invalid worker_url {raw:?}"));
    let (rest, tls) = if let Some(rest) = raw.strip_prefix("https://") {
        (rest, true)
    } else if let Some(rest) = raw.strip_prefix("http://") {
        (rest, false)
    } else {
        return Err(invalid());
    };
    let (rest_no_query, location_hint) = match rest.split_once('?') {
        Some((before, query)) => (before, extract_location_query(query)?),
        None => (rest, None),
    };
    let default_port = if tls { 443 } else { 80 };
    let (authority, base_path) = match rest_no_query.split_once('/') {
        Some((auth, path)) => {
            let trimmed = path.trim_end_matches('/');
            let base = if trimmed.is_empty() {
                String::new()
            } else {
                format!("/{trimmed}")
            };
            (auth, base)
        }
        None => (rest_no_query, String::new()),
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
        location_hint,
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
) -> Result<(&'static str, u16, BTreeMap<String, String>), WireError> {
    let mut remaining = HEADER_LIMIT;
    let mut buf = Vec::with_capacity(256);
    let version;
    let status;
    {
        let line =
            read_http_line_into(reader, &mut remaining, &mut buf).map_err(|(m, k)| WireError {
                message: m,
                kind: k,
            })?;
        let mut words = line.splitn(3, ' ');
        version = match words.next() {
            Some("HTTP/1.1") => "HTTP/1.1",
            Some("HTTP/1.0") => "HTTP/1.0",
            _ => return Err(WireError::protocol(format!("bad HTTP version in {line:?}"))),
        };
        status = words
            .next()
            .filter(|s| s.len() == 3)
            .and_then(|s| s.parse::<u16>().ok())
            .filter(|s| (200..=599).contains(s))
            .ok_or_else(|| WireError::protocol(format!("bad HTTP status in {line:?}")))?;
    }
    let mut headers = BTreeMap::new();
    loop {
        let line =
            read_http_line_into(reader, &mut remaining, &mut buf).map_err(|(m, k)| WireError {
                message: m,
                kind: k,
            })?;
        if line.is_empty() {
            return Ok((version, status, headers));
        }
        let (name, val) = line
            .split_once(':')
            .ok_or_else(|| WireError::protocol("malformed reply header"))?;
        headers.insert(name.trim().to_ascii_lowercase(), val.trim().to_owned());
    }
}

fn read_http_line_into<'a>(
    reader: &mut impl BufRead,
    remaining: &mut usize,
    buf: &'a mut Vec<u8>,
) -> Result<&'a str, (String, Option<io::ErrorKind>)> {
    buf.clear();
    let n = reader
        .take(*remaining as u64 + 1)
        .read_until(b'\n', buf)
        .map_err(|e| (format!("reply read: {e}"), Some(e.kind())))?;
    if n == 0 {
        return Err(("connection closed before reply".to_owned(), None));
    }
    if n > *remaining || !buf.ends_with(b"\r\n") {
        return Err(("reply line too long or unterminated".to_owned(), None));
    }
    *remaining -= n;
    buf.truncate(n - 2);
    std::str::from_utf8(buf).map_err(|_| ("reply line not UTF-8".to_owned(), None))
}

pub(super) fn read_body_into(
    reader: &mut impl BufRead,
    framing: Framing,
    out: &mut Vec<u8>,
    limit: u64,
) -> Result<(), WireError> {
    if let Framing::Length(len) = framing {
        if len > limit {
            return Err(WireError::protocol("reply body exceeded limit"));
        }
        let n = len as usize;
        if n == 0 {
            return Ok(());
        }
        out.resize(n, 0);
        return reader
            .read_exact(out)
            .map_err(|e| WireError::io("body: truncated content-length body", e));
    }
    let mut stream = FramedStream {
        reader,
        framing,
        chunk_left: 0,
        done: false,
    };
    let mut buf = [0u8; 16 * 1024];
    loop {
        let n = stream
            .read(&mut buf)
            .map_err(|e| WireError::io("body", e))?;
        if n == 0 {
            return Ok(());
        }
        if (out.len() as u64) + (n as u64) > limit {
            return Err(WireError::protocol("reply body exceeded limit"));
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
                            .map_err(|(e, kind)| {
                                io::Error::new(kind.unwrap_or(io::ErrorKind::ConnectionAborted), e)
                            })?;
                        let size_hex = line.split(';').next().unwrap_or("");
                        u64::from_str_radix(size_hex.trim(), 16)
                            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "chunk size"))?
                    };
                    if size == 0 {
                        let mut rem = HEADER_LIMIT;
                        while !read_http_line_into(self.reader, &mut rem, &mut line_buf)
                            .map_err(|(e, kind)| {
                                io::Error::new(kind.unwrap_or(io::ErrorKind::ConnectionAborted), e)
                            })?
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

const GZIP_WINDOW_SIZE: usize = 32 * 1024;
const GZIP_WINDOW_MASK: usize = GZIP_WINDOW_SIZE - 1;
const MAX_HUFF_BITS: usize = 15;

const CL_ORDER: [usize; 19] = [
    16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
];

const LEN_BASE: [usize; 29] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131,
    163, 195, 227, 258,
];
const LEN_EXTRA: [u32; 29] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
];

const DIST_BASE: [usize; 30] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
    2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
];
const DIST_EXTRA: [u32; 30] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13,
    13,
];

const CRC32_TABLE: [u32; 256] = {
    let mut table = [0u32; 256];
    let mut i = 0usize;
    while i < 256 {
        let mut c = i as u32;
        let mut k = 0;
        while k < 8 {
            c = if (c & 1) != 0 {
                0xedb8_8320 ^ (c >> 1)
            } else {
                c >> 1
            };
            k += 1;
        }
        table[i] = c;
        i += 1;
    }
    table
};

fn crc32_update(mut crc: u32, bytes: &[u8]) -> u32 {
    for &b in bytes {
        crc = CRC32_TABLE[((crc ^ u32::from(b)) & 0xff) as usize] ^ (crc >> 8);
    }
    crc
}

fn gz_invalid(msg: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg)
}

fn gz_eof(msg: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::UnexpectedEof, msg)
}

struct HuffTable {
    lut: Vec<u16>,
    max_bits: u8,
}

impl HuffTable {
    fn build(lengths: &[u8]) -> io::Result<Self> {
        let mut bl_count = [0u16; MAX_HUFF_BITS + 1];
        let mut max_bits = 0usize;
        for &len in lengths {
            let l = usize::from(len);
            if l > MAX_HUFF_BITS {
                return Err(gz_invalid("deflate code length exceeds 15"));
            }
            if l > 0 {
                bl_count[l] += 1;
                if l > max_bits {
                    max_bits = l;
                }
            }
        }
        if max_bits == 0 {
            return Ok(Self {
                lut: Vec::new(),
                max_bits: 0,
            });
        }
        let mut left = 1i32;
        for &cnt in &bl_count[1..=max_bits] {
            left = (left << 1) - i32::from(cnt);
            if left < 0 {
                return Err(gz_invalid("oversubscribed deflate Huffman tree"));
            }
        }
        let mut next_code = [0u32; MAX_HUFF_BITS + 1];
        let mut code = 0u32;
        for bits in 1..=max_bits {
            code = (code + u32::from(bl_count[bits - 1])) << 1;
            next_code[bits] = code;
        }
        let mut lut = vec![0u16; 1usize << max_bits];
        for (sym, &len) in lengths.iter().enumerate() {
            let l = usize::from(len);
            if l == 0 {
                continue;
            }
            let c = next_code[l];
            next_code[l] += 1;
            let rev = (c.reverse_bits() >> (32 - l)) as usize;
            let entry = ((sym as u16) << 5) | u16::from(len);
            let step = 1usize << l;
            let mut idx = rev;
            while idx < lut.len() {
                lut[idx] = entry;
                idx += step;
            }
        }
        Ok(Self {
            lut,
            max_bits: max_bits as u8,
        })
    }

    fn fixed_pair() -> io::Result<(Self, Self)> {
        let mut lit = [8u8; 288];
        lit[144..=255].fill(9);
        lit[256..=279].fill(7);
        let dist = [5u8; 32];
        Ok((Self::build(&lit)?, Self::build(&dist)?))
    }
}

enum GzState {
    MemberHeader {
        first: bool,
    },
    BlockHeader,
    Stored {
        left: usize,
        bfinal: bool,
    },
    Huffman {
        lit_len: HuffTable,
        dist: HuffTable,
        bfinal: bool,
        copy_len: usize,
        copy_dist: usize,
    },
    Done,
}

/// Pure safe Rust RFC 1952 + RFC 1951 streaming GZIP reader for `GET /v1/snapshot`.
pub(super) struct GzipReader<R: Read> {
    inner: R,
    bit_buf: u64,
    bit_cnt: u32,
    window: Box<[u8; GZIP_WINDOW_SIZE]>,
    win_pos: usize,
    win_filled: usize,
    crc: u32,
    member_bytes: u64,
    state: GzState,
}

impl<R: Read> GzipReader<R> {
    pub(super) fn new(inner: R) -> Self {
        Self {
            inner,
            bit_buf: 0,
            bit_cnt: 0,
            window: Box::new([0u8; GZIP_WINDOW_SIZE]),
            win_pos: 0,
            win_filled: 0,
            crc: 0xffff_ffff,
            member_bytes: 0,
            state: GzState::MemberHeader { first: true },
        }
    }

    pub(super) fn into_inner(self) -> R {
        self.inner
    }

    fn align_byte(&mut self) {
        let drop = self.bit_cnt & 7;
        self.bit_buf >>= drop;
        self.bit_cnt -= drop;
    }

    fn read_aligned_byte(&mut self) -> io::Result<Option<u8>> {
        self.align_byte();
        if self.bit_cnt >= 8 {
            let b = (self.bit_buf & 0xff) as u8;
            self.bit_buf >>= 8;
            self.bit_cnt -= 8;
            return Ok(Some(b));
        }
        let mut buf = [0u8; 1];
        match self.inner.read(&mut buf)? {
            0 => Ok(None),
            _ => Ok(Some(buf[0])),
        }
    }

    fn read_aligned_exact(&mut self, dst: &mut [u8]) -> io::Result<()> {
        self.align_byte();
        let mut pos = 0usize;
        while pos < dst.len() && self.bit_cnt >= 8 {
            dst[pos] = (self.bit_buf & 0xff) as u8;
            self.bit_buf >>= 8;
            self.bit_cnt -= 8;
            pos += 1;
        }
        if pos < dst.len() {
            self.inner.read_exact(&mut dst[pos..])?;
        }
        Ok(())
    }

    fn skip_aligned(&mut self, mut count: usize) -> io::Result<()> {
        let mut scratch = [0u8; 256];
        while count > 0 {
            let step = count.min(scratch.len());
            self.read_aligned_exact(&mut scratch[..step])?;
            count -= step;
        }
        Ok(())
    }

    fn skip_cstring(&mut self) -> io::Result<()> {
        loop {
            match self.read_aligned_byte()? {
                Some(0) => return Ok(()),
                Some(_) => {}
                None => return Err(gz_eof("truncated gzip header string")),
            }
        }
    }

    fn read_bits(&mut self, n: u32) -> io::Result<u32> {
        if n == 0 {
            return Ok(0);
        }
        while self.bit_cnt < n {
            let mut b = [0u8; 1];
            if self.inner.read(&mut b)? == 0 {
                return Err(gz_eof("truncated deflate bitstream"));
            }
            self.bit_buf |= u64::from(b[0]) << self.bit_cnt;
            self.bit_cnt += 8;
        }
        let val = (self.bit_buf as u32) & ((1u32 << n) - 1);
        self.bit_buf >>= n;
        self.bit_cnt -= n;
        Ok(val)
    }

    fn decode_huff(&mut self, table: &HuffTable) -> io::Result<u16> {
        if table.max_bits == 0 {
            return Err(gz_invalid("symbol decoded from empty Huffman alphabet"));
        }
        let want = u32::from(table.max_bits);
        while self.bit_cnt < want {
            let mut b = [0u8; 1];
            if self.inner.read(&mut b)? == 0 {
                break;
            }
            self.bit_buf |= u64::from(b[0]) << self.bit_cnt;
            self.bit_cnt += 8;
        }
        let idx = (self.bit_buf as usize) & ((1usize << table.max_bits) - 1);
        let entry = table.lut[idx];
        let len = u32::from(entry & 0x1f);
        if len == 0 {
            return Err(gz_invalid("unassigned deflate Huffman code"));
        }
        if len > self.bit_cnt {
            return Err(gz_eof("truncated deflate Huffman code"));
        }
        self.bit_buf >>= len;
        self.bit_cnt -= len;
        Ok(entry >> 5)
    }

    fn read_dynamic_tables(&mut self) -> io::Result<(HuffTable, HuffTable)> {
        let hlit = (self.read_bits(5)? as usize) + 257;
        let hdist = (self.read_bits(5)? as usize) + 1;
        let hclen = (self.read_bits(4)? as usize) + 4;
        if hlit > 286 || hdist > 32 {
            return Err(gz_invalid("deflate dynamic table counts out of bounds"));
        }
        let mut cl_lens = [0u8; 19];
        for i in 0..hclen {
            cl_lens[CL_ORDER[i]] = self.read_bits(3)? as u8;
        }
        let cl_table = HuffTable::build(&cl_lens)?;
        let total = hlit + hdist;
        let mut lens = [0u8; 320];
        let mut idx = 0usize;
        while idx < total {
            let sym = self.decode_huff(&cl_table)?;
            match sym {
                0..=15 => {
                    lens[idx] = sym as u8;
                    idx += 1;
                }
                16 => {
                    if idx == 0 {
                        return Err(gz_invalid("deflate repeat length with no predecessor"));
                    }
                    let rep = (self.read_bits(2)? as usize) + 3;
                    if idx + rep > total {
                        return Err(gz_invalid("deflate repeat length overflow"));
                    }
                    let prev = lens[idx - 1];
                    lens[idx..idx + rep].fill(prev);
                    idx += rep;
                }
                17 => {
                    let rep = (self.read_bits(3)? as usize) + 3;
                    if idx + rep > total {
                        return Err(gz_invalid("deflate zero run overflow"));
                    }
                    idx += rep;
                }
                18 => {
                    let rep = (self.read_bits(7)? as usize) + 11;
                    if idx + rep > total {
                        return Err(gz_invalid("deflate long zero run overflow"));
                    }
                    idx += rep;
                }
                _ => return Err(gz_invalid("invalid deflate code-length symbol")),
            }
        }
        if lens[256] == 0 {
            return Err(gz_invalid(
                "deflate dynamic block missing end-of-block code",
            ));
        }
        let lit_len = HuffTable::build(&lens[..hlit])?;
        let dist = HuffTable::build(&lens[hlit..total])?;
        Ok((lit_len, dist))
    }

    fn finish_member(&mut self) -> io::Result<()> {
        let mut trailer = [0u8; 8];
        self.read_aligned_exact(&mut trailer)?;
        let expected_crc = u32::from_le_bytes([trailer[0], trailer[1], trailer[2], trailer[3]]);
        let expected_isize = u32::from_le_bytes([trailer[4], trailer[5], trailer[6], trailer[7]]);
        let actual_crc = !self.crc;
        if actual_crc != expected_crc || (self.member_bytes as u32) != expected_isize {
            return Err(gz_invalid("gzip trailer CRC32 or ISIZE mismatch"));
        }
        self.state = GzState::MemberHeader { first: false };
        Ok(())
    }

    fn push_window_slice(&mut self, bytes: &[u8]) {
        self.crc = crc32_update(self.crc, bytes);
        self.member_bytes = self.member_bytes.wrapping_add(bytes.len() as u64);
        for &b in bytes {
            self.window[self.win_pos] = b;
            self.win_pos = (self.win_pos + 1) & GZIP_WINDOW_MASK;
        }
        self.win_filled = self
            .win_filled
            .saturating_add(bytes.len())
            .min(GZIP_WINDOW_SIZE);
    }
}

impl<R: Read> Read for GzipReader<R> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }
        let mut written = 0usize;
        while written < out.len() {
            match &mut self.state {
                GzState::Done => break,
                GzState::MemberHeader { first } => {
                    let is_first = *first;
                    let Some(id1) = self.read_aligned_byte()? else {
                        if is_first {
                            return Err(gz_eof("empty gzip stream"));
                        }
                        self.state = GzState::Done;
                        break;
                    };
                    if id1 != 0x1f {
                        return Err(gz_invalid("bad gzip ID1 magic"));
                    }
                    let mut hdr = [0u8; 9];
                    self.read_aligned_exact(&mut hdr)?;
                    if hdr[0] != 0x8b || hdr[1] != 0x08 {
                        return Err(gz_invalid("bad gzip ID2/CM header"));
                    }
                    let flg = hdr[2];
                    if (flg & 0xe0) != 0 {
                        return Err(gz_invalid("reserved gzip header flags set"));
                    }
                    if (flg & 0x04) != 0 {
                        let mut xlen_buf = [0u8; 2];
                        self.read_aligned_exact(&mut xlen_buf)?;
                        self.skip_aligned(usize::from(u16::from_le_bytes(xlen_buf)))?;
                    }
                    if (flg & 0x08) != 0 {
                        self.skip_cstring()?;
                    }
                    if (flg & 0x10) != 0 {
                        self.skip_cstring()?;
                    }
                    if (flg & 0x02) != 0 {
                        self.skip_aligned(2)?;
                    }
                    self.crc = 0xffff_ffff;
                    self.member_bytes = 0;
                    self.win_pos = 0;
                    self.win_filled = 0;
                    self.state = GzState::BlockHeader;
                }
                GzState::BlockHeader => {
                    let bfinal = self.read_bits(1)? != 0;
                    match self.read_bits(2)? {
                        0 => {
                            let mut hdr = [0u8; 4];
                            self.read_aligned_exact(&mut hdr)?;
                            let len = u16::from_le_bytes([hdr[0], hdr[1]]);
                            let nlen = u16::from_le_bytes([hdr[2], hdr[3]]);
                            if len != !nlen {
                                return Err(gz_invalid("deflate stored LEN/NLEN mismatch"));
                            }
                            self.state = GzState::Stored {
                                left: usize::from(len),
                                bfinal,
                            };
                        }
                        1 => {
                            let (lit_len, dist) = HuffTable::fixed_pair()?;
                            self.state = GzState::Huffman {
                                lit_len,
                                dist,
                                bfinal,
                                copy_len: 0,
                                copy_dist: 0,
                            };
                        }
                        2 => {
                            let (lit_len, dist) = self.read_dynamic_tables()?;
                            self.state = GzState::Huffman {
                                lit_len,
                                dist,
                                bfinal,
                                copy_len: 0,
                                copy_dist: 0,
                            };
                        }
                        _ => return Err(gz_invalid("reserved deflate block type")),
                    }
                }
                GzState::Stored { left, bfinal } => {
                    let rem = *left;
                    let is_final = *bfinal;
                    if rem == 0 {
                        if is_final {
                            self.finish_member()?;
                        } else {
                            self.state = GzState::BlockHeader;
                        }
                        continue;
                    }
                    let step = rem.min(out.len() - written);
                    self.read_aligned_exact(&mut out[written..written + step])?;
                    self.push_window_slice(&out[written..written + step]);
                    written += step;
                    let new_left = rem - step;
                    if new_left == 0 {
                        if is_final {
                            self.finish_member()?;
                        } else {
                            self.state = GzState::BlockHeader;
                        }
                    } else {
                        self.state = GzState::Stored {
                            left: new_left,
                            bfinal: is_final,
                        };
                    }
                }
                GzState::Huffman { .. } => {
                    let (copy_len, copy_dist, is_final) = match &self.state {
                        GzState::Huffman {
                            copy_len,
                            copy_dist,
                            bfinal,
                            ..
                        } => (*copy_len, *copy_dist, *bfinal),
                        _ => unreachable!(),
                    };
                    if copy_len > 0 {
                        let step = copy_len.min(out.len() - written);
                        let start = written;
                        for _ in 0..step {
                            let src =
                                (self.win_pos + GZIP_WINDOW_SIZE - copy_dist) & GZIP_WINDOW_MASK;
                            let b = self.window[src];
                            self.window[self.win_pos] = b;
                            self.win_pos = (self.win_pos + 1) & GZIP_WINDOW_MASK;
                            out[written] = b;
                            written += 1;
                        }
                        self.win_filled =
                            self.win_filled.saturating_add(step).min(GZIP_WINDOW_SIZE);
                        self.crc = crc32_update(self.crc, &out[start..written]);
                        self.member_bytes = self.member_bytes.wrapping_add(step as u64);
                        if let GzState::Huffman { copy_len: cl, .. } = &mut self.state {
                            *cl -= step;
                        }
                        continue;
                    }
                    let taken = std::mem::replace(&mut self.state, GzState::Done);
                    let GzState::Huffman {
                        lit_len,
                        dist,
                        bfinal,
                        ..
                    } = taken
                    else {
                        unreachable!();
                    };
                    let sym = self.decode_huff(&lit_len)?;
                    if sym < 256 {
                        let b = sym as u8;
                        out[written] = b;
                        self.push_window_slice(&[b]);
                        written += 1;
                        self.state = GzState::Huffman {
                            lit_len,
                            dist,
                            bfinal,
                            copy_len: 0,
                            copy_dist: 0,
                        };
                    } else if sym == 256 {
                        if is_final {
                            self.finish_member()?;
                        } else {
                            self.state = GzState::BlockHeader;
                        }
                    } else if sym <= 285 {
                        let l_idx = (sym - 257) as usize;
                        let length = LEN_BASE[l_idx] + (self.read_bits(LEN_EXTRA[l_idx])? as usize);
                        let d_sym = self.decode_huff(&dist)? as usize;
                        if d_sym >= 30 {
                            return Err(gz_invalid("reserved deflate distance symbol"));
                        }
                        let distance =
                            DIST_BASE[d_sym] + (self.read_bits(DIST_EXTRA[d_sym])? as usize);
                        if distance == 0 || distance > self.win_filled {
                            return Err(gz_invalid(
                                "deflate backreference distance exceeds window",
                            ));
                        }
                        self.state = GzState::Huffman {
                            lit_len,
                            dist,
                            bfinal,
                            copy_len: length,
                            copy_dist: distance,
                        };
                    } else {
                        return Err(gz_invalid("reserved deflate literal/length symbol"));
                    }
                }
            }
        }
        Ok(written)
    }
}
