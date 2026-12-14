//! Input parsing, validation, and secret redaction/wiping for `workspace.resume`.
use layerfs_home::names::{StoreName, WorkspaceName};
use layerfs_home::reply::outcome::refused;
use layerfs_home::secret::wipe;
use layerfs_protocol::sdk::{SdkRefusal, SdkValue};
use layerfs_store::backend::cloudflare::address::{self, ParsedAddress};
use std::fmt;
use std::time::Duration;

type Result<T> = std::result::Result<T, SdkRefusal>;

/// Default overall recovery timeout when caller omits `timeout_ms`.
pub const DEFAULT_TIMEOUT_MS: i64 = 30_000;
const MAX_TIMEOUT_MS: i64 = 600_000;

/// Per-resource explicit permission to initialize when confirmed missing.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CreateIfMissing {
    pub store: bool,
    pub project: bool,
    pub branch: bool,
}

/// Validated `workspace.resume` configuration. Credentials are redacted in `Debug`
/// and wiped on `Drop`.
#[derive(Clone)]
pub struct ResumeConfig {
    pub store: StoreName,
    pub url: String,
    pub parsed: ParsedAddress,
    pub user: String,
    pub worker_token: String,
    pub r2_secret_key: String,
    pub project: String,
    pub branch: String,
    pub from: String,
    pub path: String,
    pub name: Option<WorkspaceName>,
    pub host: bool,
    pub sandbox: Option<String>,
    pub writeback: bool,
    pub force: bool,
    pub create_if_missing: CreateIfMissing,
    pub seed_dir: Option<String>,
    pub timeout: Duration,
}

impl ResumeConfig {
    /// Whether this mount targets the built-in host environment (`--host` or `sandbox = "host"`).
    pub fn is_host_mode(&self) -> bool {
        self.host || self.sandbox.as_deref() == Some(layerfs_home::names::HOST_ENVIRONMENT)
    }

    /// The Sandbox name (`"host"` in host mode, else the configured sandbox).
    pub fn sandbox_name(&self) -> &str {
        if self.is_host_mode() {
            layerfs_home::names::HOST_ENVIRONMENT
        } else {
            self.sandbox
                .as_deref()
                .unwrap_or(layerfs_home::names::HOST_ENVIRONMENT)
        }
    }
}

impl fmt::Debug for ResumeConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ResumeConfig")
            .field("store", &self.store.as_str())
            .field("url", &address::shown(&self.url))
            .field("user", &self.user)
            .field("worker_token", &"<redacted>")
            .field("r2_secret_key", &"<redacted>")
            .field("project", &self.project)
            .field("branch", &self.branch)
            .field("from", &self.from)
            .field("path", &self.path)
            .field("name", &self.name.as_ref().map(|n| n.as_str()))
            .field("host", &self.host)
            .field("sandbox", &self.sandbox)
            .field("writeback", &self.writeback)
            .field("force", &self.force)
            .field("create_if_missing", &self.create_if_missing)
            .field("timeout", &self.timeout)
            .finish()
    }
}

impl Drop for ResumeConfig {
    fn drop(&mut self) {
        wipe::text(std::mem::take(&mut self.worker_token));
        wipe::text(std::mem::take(&mut self.r2_secret_key));
    }
}

/// Parses and validates `raw` JSON config together with optional `--path` and `--timeout-ms`.
pub fn parse(
    raw: &str,
    path_override: Option<&str>,
    timeout_override: Option<i64>,
) -> Result<ResumeConfig> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(refused("InvalidInput", "workspace.resume config is empty"));
    }
    let root = layerfs_home::json::parse(trimmed).map_err(|err| {
        refused(
            "InvalidInput",
            format!("workspace.resume config is not valid JSON: {}", err.0),
        )
    })?;
    let res = parse_value(&root, path_override, timeout_override);
    wipe::value(root);
    res
}

fn parse_value(
    root: &SdkValue,
    path_override: Option<&str>,
    timeout_override: Option<i64>,
) -> Result<ResumeConfig> {
    let SdkValue::Map(_) = root else {
        return Err(refused(
            "InvalidInput",
            "workspace.resume config must be a JSON object",
        ));
    };

    let raw_project = req_text(root, "project")?;
    let (project_store, project) = if let Some((s, p)) = raw_project.split_once('/') {
        (Some(s), p.to_owned())
    } else {
        (None, raw_project)
    };
    if layerfs_history::HistoryName::new(&project).is_err() {
        return Err(refused(
            "InvalidInput",
            format!("invalid project name `{project}`"),
        ));
    }

    let store_text = match (root.get_text("store"), project_store) {
        (Some(s), Some(ps)) if s != ps => {
            return Err(refused(
                "InvalidInput",
                format!("config store `{s}` does not match project store `{ps}`"),
            ));
        }
        (Some(s), _) => s.to_owned(),
        (None, Some(ps)) => ps.to_owned(),
        (None, None) => {
            return Err(refused(
                "InvalidInput",
                "workspace.resume config requires `store`",
            ));
        }
    };
    let store = StoreName::parse(&store_text)?;

    let url = root
        .get_text("url")
        .or_else(|| root.get_text("store_url"))
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| refused("InvalidInput", "workspace.resume config requires `url`"))?
        .to_owned();
    address::refuse_login(&url)?;
    let parsed = address::parse(&url, store.as_str())?;

    let user = root
        .get_text("user")
        .or_else(|| root.get_text("r2_access_key"))
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| refused("InvalidInput", "workspace.resume config requires `user`"))?
        .to_owned();
    no_ctrl(&user, "user")?;

    let (worker_token, r2_secret_key) = parse_credentials(root)?;

    let branch = req_text(root, "branch")?;
    if branch == "main" {
        return Err(refused(
            "InvalidInput",
            "main is the project's published line, not a Branch, and cannot be mounted as a Workspace",
        ));
    }
    if layerfs_history::HistoryName::new(&branch).is_err() {
        return Err(refused(
            "InvalidInput",
            format!("invalid branch name `{branch}`"),
        ));
    }
    let from = match root.get("from") {
        None | Some(SdkValue::Null) => "main".to_owned(),
        Some(SdkValue::Text(text)) => {
            let trimmed = text.trim();
            if trimmed.is_empty() || layerfs_history::HistoryName::new(trimmed).is_err() {
                return Err(refused(
                    "InvalidInput",
                    format!("invalid `from` branch name `{trimmed}`"),
                ));
            }
            trimmed.to_owned()
        }
        Some(_) => return Err(refused("InvalidInput", "`from` must be text")),
    };

    let mount_obj = match root.get("mount") {
        None | Some(SdkValue::Null) => None,
        Some(m @ SdkValue::Map(_)) => Some(m),
        Some(_) => return Err(refused("InvalidInput", "`mount` must be an object")),
    };
    let mount_str = |key: &str| -> Result<Option<String>> {
        let val = mount_obj.and_then(|m| m.get(key)).or_else(|| root.get(key));
        match val {
            None | Some(SdkValue::Null) => Ok(None),
            Some(SdkValue::Text(s)) => Ok(Some(s.clone())),
            Some(_) => Err(refused(
                "InvalidInput",
                format!("`mount.{key}` must be text"),
            )),
        }
    };
    let mount_bool = |key: &str| -> Result<Option<bool>> {
        let val = mount_obj.and_then(|m| m.get(key)).or_else(|| root.get(key));
        match val {
            None | Some(SdkValue::Null) => Ok(None),
            Some(SdkValue::Bool(b)) => Ok(Some(*b)),
            Some(_) => Err(refused(
                "InvalidInput",
                format!("`mount.{key}` must be a boolean"),
            )),
        }
    };

    let cfg_path = mount_str("path")?;
    let path = resolve_path(path_override, cfg_path.as_deref())?;

    let sandbox = mount_str("sandbox")?.filter(|s| !s.is_empty());
    let host = match (mount_bool("host")?, sandbox.as_deref()) {
        (Some(false), _) => {
            return Err(refused(
                "InvalidInput",
                "workspace.resume runs in host mode (`--host`) only; `mount.host: false` is unsupported",
            ));
        }
        (_, Some(sb)) if sb != layerfs_home::names::HOST_ENVIRONMENT => {
            return Err(refused(
                "InvalidInput",
                format!(
                    "workspace.resume runs in host mode (`--host`) only; `mount.sandbox` `{sb}` is unsupported"
                ),
            ));
        }
        (Some(true), Some(_)) => {
            return Err(refused(
                "InvalidInput",
                "name either `mount.sandbox` or `mount.host`, not both",
            ));
        }
        _ => true,
    };

    let name = mount_str("name")?
        .filter(|s| !s.is_empty())
        .map(|s| WorkspaceName::parse(&s))
        .transpose()?;
    let writeback = mount_bool("writeback")?.unwrap_or(false);
    let force = mount_bool("force")?.unwrap_or(false);
    let create_if_missing = parse_create_if_missing(root)?;

    let seed_dir = match root.get("seed_dir") {
        None | Some(SdkValue::Null) => None,
        Some(SdkValue::Text(s)) if !s.trim().is_empty() => {
            no_ctrl(s, "seed_dir")?;
            if !std::path::Path::new(s).is_absolute() {
                return Err(refused(
                    "InvalidInput",
                    "`seed_dir` must be an absolute path",
                ));
            }
            Some(s.clone())
        }
        Some(SdkValue::Text(_)) => None,
        Some(_) => return Err(refused("InvalidInput", "`seed_dir` must be text")),
    };

    let timeout_ms = match (timeout_override, root.get("timeout_ms")) {
        (Some(ms), _) => ms,
        (None, Some(SdkValue::Int(ms))) => *ms,
        (None, None | Some(SdkValue::Null)) => DEFAULT_TIMEOUT_MS,
        (None, Some(_)) => return Err(refused("InvalidInput", "`timeout_ms` must be an integer")),
    };
    if timeout_ms <= 0 || timeout_ms > MAX_TIMEOUT_MS {
        return Err(refused(
            "InvalidInput",
            format!("`timeout_ms` must be between 1 and {MAX_TIMEOUT_MS}"),
        ));
    }

    Ok(ResumeConfig {
        store,
        url,
        parsed,
        user,
        worker_token,
        r2_secret_key,
        project,
        branch,
        from,
        path,
        name,
        host,
        sandbox,
        writeback,
        force,
        create_if_missing,
        seed_dir,
        timeout: Duration::from_millis(timeout_ms as u64),
    })
}

fn parse_credentials(root: &SdkValue) -> Result<(String, String)> {
    let creds = match root.get("credentials") {
        None | Some(SdkValue::Null) => None,
        Some(c @ SdkValue::Map(_)) => Some(c),
        Some(_) => {
            return Err(refused(
                "InvalidInput",
                "`credentials` must be a JSON object",
            ))
        }
    };
    let take = |key: &str| -> Result<String> {
        let from_creds = creds.and_then(|c| c.get(key));
        let from_top = root.get(key);
        let picked = match (from_creds, from_top) {
            (Some(a), Some(b)) if a != b => {
                return Err(refused(
                    "InvalidInput",
                    format!("conflicting `{key}` in `credentials` and top level"),
                ));
            }
            (Some(a), _) => a,
            (None, Some(b)) => b,
            (None, None) => {
                return Err(refused(
                    "InvalidInput",
                    format!("workspace.resume credentials require `{key}`"),
                ));
            }
        };
        let SdkValue::Text(s) = picked else {
            return Err(refused("InvalidInput", format!("`{key}` must be text")));
        };
        let trimmed = s.trim();
        if trimmed.is_empty() {
            return Err(refused("InvalidInput", format!("`{key}` is empty")));
        }
        no_ctrl(trimmed, key)?;
        Ok(trimmed.to_owned())
    };
    Ok((take("worker_token")?, take("r2_secret_key")?))
}

fn parse_create_if_missing(root: &SdkValue) -> Result<CreateIfMissing> {
    match root.get("create_if_missing") {
        None | Some(SdkValue::Null) => Ok(CreateIfMissing::default()),
        Some(SdkValue::Bool(all)) => Ok(CreateIfMissing {
            store: *all,
            project: *all,
            branch: *all,
        }),
        Some(SdkValue::Map(fields)) => {
            let mut out = CreateIfMissing::default();
            for (k, v) in fields {
                let SdkValue::Bool(b) = v else {
                    return Err(refused(
                        "InvalidInput",
                        format!("`create_if_missing.{k}` must be a boolean"),
                    ));
                };
                match k.as_str() {
                    "store" => out.store = *b,
                    "project" => out.project = *b,
                    "branch" => out.branch = *b,
                    other => {
                        return Err(refused(
                            "InvalidInput",
                            format!("unknown field `create_if_missing.{other}`"),
                        ));
                    }
                }
            }
            Ok(out)
        }
        Some(_) => Err(refused(
            "InvalidInput",
            "`create_if_missing` must be a boolean or an object {store, project, branch}",
        )),
    }
}

fn resolve_path(path_override: Option<&str>, cfg_path: Option<&str>) -> Result<String> {
    let norm = |raw: &str| -> Result<String> {
        no_ctrl(raw, "path")?;
        if !raw.starts_with('/') {
            return Err(refused("InvalidInput", "`path` must be an absolute path"));
        }
        let trimmed = raw.trim_end_matches('/');
        if trimmed.is_empty() {
            return Err(refused("InvalidInput", "`path` cannot be `/`"));
        }
        Ok(trimmed.to_owned())
    };
    match (path_override, cfg_path) {
        (Some(a), Some(b)) => {
            let na = norm(a)?;
            let nb = norm(b)?;
            if na != nb {
                return Err(refused(
                    "InvalidInput",
                    format!("--path `{na}` does not match config mount.path `{nb}`"),
                ));
            }
            Ok(na)
        }
        (Some(a), None) => norm(a),
        (None, Some(b)) => norm(b),
        (None, None) => Err(refused(
            "InvalidInput",
            "workspace.resume requires `--path` or `mount.path`",
        )),
    }
}

fn req_text(map: &SdkValue, key: &str) -> Result<String> {
    let val = map
        .get_text(key)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            refused(
                "InvalidInput",
                format!("workspace.resume config requires `{key}`"),
            )
        })?;
    no_ctrl(val, key)?;
    Ok(val.to_owned())
}

fn no_ctrl(val: &str, what: &str) -> Result<()> {
    if val.chars().any(|c| c.is_ascii_control()) {
        return Err(refused(
            "InvalidInput",
            format!("the {what} must not contain control characters"),
        ));
    }
    Ok(())
}
