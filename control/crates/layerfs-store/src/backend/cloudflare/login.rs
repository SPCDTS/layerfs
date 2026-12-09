//! Cloudflare Store credentials stored in `secret/login/<store>.json`
//! (`0600` inside `0700` dir) and wiped on drop.
//!
//! `--user` supplies the R2 access key ID (`record.user`).
//! `--password-stdin` accepts either:
//! - JSON `{"worker_token":"...","r2_secret_key":"..."}`
//! - two newline-separated lines `<worker_token>\n<r2_secret_key>` (trimmed).
use crate::admin::record::store::StoreRecord;
use layerfs_home::json;
use layerfs_home::reply::outcome::{refused, shell_word, with_fix};
use layerfs_home::secret::saved::{read_secret, remove_secret, save_secret};
use layerfs_home::secret::wipe;
use layerfs_protocol::sdk::{SdkRefusal, SdkValue};
use std::fmt;
use std::path::Path;

type Result<T> = std::result::Result<T, SdkRefusal>;

/// The secret kind a Store's credentials are kept as.
pub const KIND: &str = "login";

/// A Cloudflare Store's saved bearer token and R2 secret key.
/// Redacted in `Debug` and wiped with `layerfs_home::secret::wipe` on drop.
pub struct Saved {
    worker_token: String,
    r2_secret_key: String,
    /// When the credentials were last saved, ms since 1970.
    pub changed_ms: Option<i64>,
}

impl fmt::Debug for Saved {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Saved")
            .field("worker_token", &"<redacted>")
            .field("r2_secret_key", &"<redacted>")
            .field("changed_ms", &self.changed_ms)
            .finish()
    }
}

impl Drop for Saved {
    fn drop(&mut self) {
        wipe::text(std::mem::take(&mut self.worker_token));
        wipe::text(std::mem::take(&mut self.r2_secret_key));
    }
}

impl Saved {
    /// Bearer token for authenticating to the Cloudflare Store Worker.
    pub fn worker_token(&self) -> &str {
        &self.worker_token
    }

    /// R2 S3-compatible secret access key.
    pub fn r2_secret_key(&self) -> &str {
        &self.r2_secret_key
    }
}

fn has_control_char(s: &str) -> bool {
    s.chars().any(|c| c.is_ascii_control())
}

/// Parses `--password-stdin` input as JSON `{"worker_token":"...","r2_secret_key":"..."}`
/// or two newline-separated lines `<worker_token>\n<r2_secret_key>`.
pub fn parse_password_stdin(raw: &str) -> Result<(String, String)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(refused(
            "InvalidInput",
            "cloudflare --password-stdin is empty; provide JSON {\"worker_token\":\"...\",\"r2_secret_key\":\"...\"} or two lines <worker_token>\\n<r2_secret_key>",
        ));
    }
    if trimmed.starts_with('{') {
        let parsed = json::parse(trimmed).map_err(|_| {
            refused(
                "InvalidInput",
                "cloudflare --password-stdin JSON must be {\"worker_token\":\"...\",\"r2_secret_key\":\"...\"}",
            )
        })?;
        let worker_token = parsed
            .get_text("worker_token")
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        let r2_secret_key = parsed
            .get_text("r2_secret_key")
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        wipe::value(parsed);
        let (Some(worker_token), Some(r2_secret_key)) = (worker_token, r2_secret_key) else {
            return Err(refused(
                "InvalidInput",
                "cloudflare --password-stdin JSON requires non-empty `worker_token` and `r2_secret_key`",
            ));
        };
        if has_control_char(&worker_token) || has_control_char(&r2_secret_key) {
            wipe::text(worker_token);
            wipe::text(r2_secret_key);
            return Err(refused(
                "InvalidInput",
                "cloudflare --password-stdin credentials must not contain control characters",
            ));
        }
        return Ok((worker_token, r2_secret_key));
    }

    let lines: Vec<&str> = raw
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .collect();
    if lines.len() != 2 {
        return Err(refused(
            "InvalidInput",
            "cloudflare --password-stdin expects JSON {\"worker_token\":\"...\",\"r2_secret_key\":\"...\"} or two lines <worker_token>\\n<r2_secret_key>",
        ));
    }
    if has_control_char(lines[0]) || has_control_char(lines[1]) {
        return Err(refused(
            "InvalidInput",
            "cloudflare --password-stdin credentials must not contain control characters",
        ));
    }
    Ok((lines[0].to_owned(), lines[1].to_owned()))
}

/// Reads Store `store`'s saved Cloudflare credentials, or `None` when absent.
pub fn read(home: &Path, store: &str) -> Result<Option<Saved>> {
    let Some(saved) = read_secret(home, KIND, store)? else {
        return Ok(None);
    };
    let worker_token = saved
        .get_text("worker_token")
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let r2_secret_key = saved
        .get_text("r2_secret_key")
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let changed_ms = saved.get_int("changed");
    wipe::value(saved);
    match (worker_token, r2_secret_key) {
        (Some(worker_token), Some(r2_secret_key)) => Ok(Some(Saved {
            worker_token,
            r2_secret_key,
            changed_ms,
        })),
        _ => Ok(None),
    }
}

/// Saves `worker_token` and `r2_secret_key` as Store `store`'s credentials.
pub fn save(home: &Path, store: &str, worker_token: &str, r2_secret_key: &str) -> Result<()> {
    let value = SdkValue::map([
        ("worker_token", SdkValue::text(worker_token)),
        ("r2_secret_key", SdkValue::text(r2_secret_key)),
        ("changed", SdkValue::Int(layerfs_home::disk::now_ms())),
    ]);
    let saved = save_secret(home, KIND, store, &value);
    wipe::value(value);
    saved
}

/// Reads the raw secret value so an aborted update can put it back whole.
pub(crate) fn kept(home: &Path, store: &str) -> Result<Option<SdkValue>> {
    read_secret(home, KIND, store)
}

/// Restores a previously read secret value, or removes it when `None`.
pub(crate) fn put_back(home: &Path, store: &str, kept: Option<&SdkValue>) -> Result<()> {
    match kept {
        Some(value) => save_secret(home, KIND, store, value),
        None => forget(home, store),
    }
}

/// Removes Store `store`'s saved credentials, if any.
pub fn forget(home: &Path, store: &str) -> Result<()> {
    remove_secret(home, KIND, store).map(|_| ())
}

/// Fix line for a Cloudflare Store missing saved credentials.
pub fn password_fix(record: &StoreRecord) -> String {
    format!(
        "layerfs store connect {} <url> --user <r2_access_key_id> --password-stdin",
        shell_word(record.name())
    )
}

/// Reads saved credentials for `record`, refusing cleanly if absent.
pub fn read_for(record: &StoreRecord) -> Result<(String, Saved)> {
    let home = record.home().ok_or_else(|| {
        refused(
            "InvalidInput",
            format!("Cloudflare Store {}'s home is missing", record.name()),
        )
    })?;
    let access_key = record
        .text("user")
        .filter(|s| !s.is_empty() && !has_control_char(s))
        .ok_or_else(|| {
            with_fix(
                refused(
                    "InvalidInput",
                    format!(
                        "Cloudflare Store {} has no saved R2 access key (--user)",
                        record.name()
                    ),
                ),
                password_fix(record),
            )
        })?
        .to_owned();
    let saved = read(home, record.name())?.ok_or_else(|| {
        with_fix(
            refused(
                "InvalidInput",
                format!(
                    "Cloudflare Store {}'s credentials are not saved in this home",
                    record.name()
                ),
            ),
            password_fix(record),
        )
    })?;
    Ok((access_key, saved))
}
