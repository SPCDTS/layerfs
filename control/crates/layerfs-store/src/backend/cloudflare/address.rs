//! Cloudflare Store URL parsing and credential hygiene.
//!
//! URLs take the form `cloudflare+https://<worker-host>[:port][/stores/<key>]?r2=<endpoint>&bucket=<bucket>[&prefix=<prefix>][&region=<region>][&store=<key>]`
//! (or `cloudflare+http://...` for local Wrangler/Miniflare). Userinfo (`@`),
//! fragments (`#`), and credential query keys are refused before persistence or
//! logging.
use layerfs_home::reply::outcome::refused;
use layerfs_protocol::sdk::SdkRefusal;

type Result<T> = std::result::Result<T, SdkRefusal>;

/// What is shown when a stored URL may hold a login ([`holds_login`]).
pub const HIDDEN: &str = "cloudflare://<hidden: not an address alone>";

const LOGIN_KEYS: [&str; 11] = [
    "token",
    "auth",
    "secret",
    "password",
    "access_key",
    "secret_key",
    "session_token",
    "worker_token",
    "r2_secret_key",
    "access_key_id",
    "secret_access_key",
];

const LOGIN_REFUSAL: &str = "the URL holds a credential or fragment; give the address alone and pass --user <r2_access_key_id> --password-stdin";

/// Parsed components of a `cloudflare+http(s)://` Store URL.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedAddress {
    /// Base Worker HTTP(S) URL without `/stores/<key>`.
    pub worker_url: String,
    /// Store key routed at `/stores/<key>/v1/...`.
    pub store_key: String,
    /// R2 S3-compatible endpoint URL.
    pub r2_endpoint: String,
    /// R2 bucket name.
    pub r2_bucket: String,
    /// Optional prefix inside the R2 bucket.
    pub r2_prefix: String,
    /// SigV4 region (`"auto"` by default).
    pub r2_region: String,
}

/// Returns `true` when `url` begins with `cloudflare+https://` or `cloudflare+http://`.
pub fn is_cloudflare_url(url: &str) -> bool {
    url.starts_with("cloudflare+https://") || url.starts_with("cloudflare+http://")
}

/// Extracts `(scheme, rest)` (`"https"` or `"http"`) from a Cloudflare Store URL.
pub fn scheme(url: &str) -> Result<(&'static str, &str)> {
    if let Some(rest) = url.strip_prefix("cloudflare+https://") {
        return Ok(("https", rest));
    }
    if let Some(rest) = url.strip_prefix("cloudflare+http://") {
        return Ok(("http", rest));
    }
    Err(refused(
        "InvalidInput",
        "a Cloudflare Store URL starts cloudflare+https:// or cloudflare+http://",
    ))
}

/// Returns `true` when `url` contains userinfo (`@`), a fragment (`#`), or a
/// credential query parameter (`token=`, `auth=`, `secret=`, `password=`,
/// `access_key=`, `secret_key=`, `session_token=`, etc.) in the URL or its `r2=` value.
pub fn holds_login(url: &str) -> bool {
    let after_scheme = url
        .split_once("://")
        .map_or(url, |(_, rest)| rest);
    if after_scheme.contains('#') {
        return true;
    }
    let (base, query) = after_scheme.split_once('?').unwrap_or((after_scheme, ""));
    let authority = base.split('/').next().unwrap_or("");
    if authority.contains('@') {
        return true;
    }
    if query_holds_login(query) {
        return true;
    }
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            if k.eq_ignore_ascii_case("r2") {
                let decoded = percent_decode(v);
                if sub_url_holds_login(&decoded) {
                    return true;
                }
            }
        }
    }
    false
}

fn sub_url_holds_login(url: &str) -> bool {
    let after = url.split_once("://").map_or(url, |(_, rest)| rest);
    if after.contains('#') {
        return true;
    }
    let (base, query) = after.split_once('?').unwrap_or((after, ""));
    let authority = base.split('/').next().unwrap_or("");
    authority.contains('@') || query_holds_login(query)
}

fn query_holds_login(query: &str) -> bool {
    if query.is_empty() {
        return false;
    }
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let key = pair.split_once('=').map_or(pair, |(k, _)| k);
        let decoded = percent_decode(key).to_ascii_lowercase();
        if LOGIN_KEYS.iter().any(|forbidden| decoded == *forbidden) {
            return true;
        }
    }
    false
}

/// Refuses a URL that is not an address alone or is not a `cloudflare+http(s)://` URL.
pub fn refuse_login(url: &str) -> Result<()> {
    scheme(url)?;
    if holds_login(url) {
        return Err(refused("InvalidInput", LOGIN_REFUSAL));
    }
    Ok(())
}

/// Returns `url` as shown in responses, replacing any credential-bearing URL with [`HIDDEN`].
pub fn shown(url: &str) -> String {
    if holds_login(url) {
        HIDDEN.to_owned()
    } else {
        url.to_owned()
    }
}

fn has_control_char(s: &str) -> bool {
    s.chars().any(|c| c.is_ascii_control())
}

/// Parses and validates a `cloudflare+http(s)://` URL for Store `store_name`.
pub fn parse(url: &str, store_name: &str) -> Result<ParsedAddress> {
    if has_control_char(url) {
        return Err(refused(
            "InvalidInput",
            "Cloudflare Store URL must not contain control characters",
        ));
    }
    let (http_scheme, rest) = scheme(url)?;
    if holds_login(url) {
        return Err(refused("InvalidInput", LOGIN_REFUSAL));
    }
    let (base, query) = rest.split_once('?').unwrap_or((rest, ""));
    let (authority, raw_path) = match base.split_once('/') {
        Some((auth, path)) => (auth, format!("/{path}")),
        None => (base, String::new()),
    };
    validate_authority(authority, "Worker")?;

    let trimmed_path = raw_path.trim_end_matches('/');
    let (base_path, path_store_key) = split_stores_path(trimmed_path)?;
    let worker_url = format!("{http_scheme}://{authority}{base_path}");

    let mut r2_endpoint: Option<String> = None;
    let mut r2_bucket: Option<String> = None;
    let mut r2_prefix = String::new();
    let mut r2_region = "auto".to_owned();
    let mut query_store_key: Option<String> = None;

    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let Some((raw_k, raw_v)) = pair.split_once('=') else {
            return Err(refused(
                "InvalidInput",
                format!("malformed query parameter `{pair}` in Cloudflare Store URL"),
            ));
        };
        let key = percent_decode(raw_k);
        let value = percent_decode(raw_v);
        match key.as_str() {
            "r2" => r2_endpoint = Some(validate_r2_endpoint(&value)?),
            "bucket" => {
                if value.is_empty()
                    || value.contains('/')
                    || value.chars().any(char::is_whitespace)
                    || has_control_char(&value)
                {
                    return Err(refused("InvalidInput", "invalid R2 `bucket` in Cloudflare Store URL"));
                }
                r2_bucket = Some(value);
            }
            "prefix" => {
                if has_control_char(&value) {
                    return Err(refused("InvalidInput", "invalid R2 `prefix` in Cloudflare Store URL"));
                }
                r2_prefix = value.trim_matches('/').to_owned();
            }
            "region" => {
                if value.is_empty()
                    || value.chars().any(char::is_whitespace)
                    || has_control_char(&value)
                {
                    return Err(refused("InvalidInput", "invalid R2 `region` in Cloudflare Store URL"));
                }
                r2_region = value;
            }
            "store" => {
                if value.is_empty()
                    || value.contains('/')
                    || value.len() > 256
                    || has_control_char(&value)
                {
                    return Err(refused("InvalidInput", "invalid `store` key in Cloudflare Store URL"));
                }
                query_store_key = Some(value);
            }
            other => {
                return Err(refused(
                    "InvalidInput",
                    format!("unknown query parameter `{other}` in Cloudflare Store URL"),
                ));
            }
        }
    }

    let r2_endpoint = r2_endpoint.ok_or_else(|| {
        refused(
            "InvalidInput",
            "Cloudflare Store URL requires `?r2=<s3-endpoint>&bucket=<bucket>`",
        )
    })?;
    let r2_bucket = r2_bucket.ok_or_else(|| {
        refused(
            "InvalidInput",
            "Cloudflare Store URL requires `?r2=<s3-endpoint>&bucket=<bucket>`",
        )
    })?;
    let store_key = query_store_key
        .or(path_store_key)
        .unwrap_or_else(|| store_name.to_owned());
    if store_key.is_empty()
        || store_key.len() > 256
        || store_key.contains('/')
        || has_control_char(&store_key)
    {
        return Err(refused("InvalidInput", "invalid Cloudflare store key"));
    }

    Ok(ParsedAddress {
        worker_url,
        store_key,
        r2_endpoint,
        r2_bucket,
        r2_prefix,
        r2_region,
    })
}

fn split_stores_path(trimmed_path: &str) -> Result<(String, Option<String>)> {
    if trimmed_path.is_empty() {
        return Ok((String::new(), None));
    }
    if let Some((prefix, seg)) = trimmed_path.rsplit_once("/stores/") {
        let decoded = percent_decode(seg);
        if decoded.is_empty()
            || decoded.contains('/')
            || decoded.len() > 256
            || has_control_char(&decoded)
        {
            return Err(refused(
                "InvalidInput",
                "invalid `/stores/<key>` path in Cloudflare Store URL",
            ));
        }
        if has_control_char(&percent_decode(prefix)) {
            return Err(refused(
                "InvalidInput",
                "invalid path in Cloudflare Store URL",
            ));
        }
        return Ok((prefix.to_owned(), Some(decoded)));
    }
    if has_control_char(&percent_decode(trimmed_path)) {
        return Err(refused(
            "InvalidInput",
            "invalid path in Cloudflare Store URL",
        ));
    }
    Ok((trimmed_path.to_owned(), None))
}

fn validate_authority(authority: &str, label: &str) -> Result<()> {
    if authority.is_empty() || authority.contains(char::is_whitespace) {
        return Err(refused(
            "InvalidInput",
            format!("missing or invalid {label} host in Cloudflare Store URL"),
        ));
    }
    Ok(())
}

fn validate_r2_endpoint(endpoint: &str) -> Result<String> {
    if has_control_char(endpoint) {
        return Err(refused(
            "InvalidInput",
            "Cloudflare `r2=` endpoint must not contain control characters",
        ));
    }
    let trimmed = endpoint.trim_end_matches('/');
    let Some((scheme, rest)) = trimmed.split_once("://") else {
        return Err(refused(
            "InvalidInput",
            "Cloudflare `r2=` endpoint must start with https:// or http://",
        ));
    };
    if !matches!(scheme, "https" | "http") {
        return Err(refused(
            "InvalidInput",
            "Cloudflare `r2=` endpoint must start with https:// or http://",
        ));
    }
    if sub_url_holds_login(trimmed) || rest.contains('?') {
        return Err(refused(
            "InvalidInput",
            "Cloudflare `r2=` endpoint must be an address alone without credentials or query parameters",
        ));
    }
    let authority = rest.split('/').next().unwrap_or("");
    validate_authority(authority, "R2")?;
    Ok(trimmed.to_owned())
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}
