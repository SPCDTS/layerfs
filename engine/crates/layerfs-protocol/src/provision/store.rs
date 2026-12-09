//! The Store a daemon opens, beside its location.
use crate::provision::{
    install::ControlError,
    manifest::{StoreManifest, StoreProfile},
};
use std::fmt;
/// What any opener of a Store needs besides its location.
#[derive(Clone, Eq, PartialEq)]
pub struct StoreAuthority {
    /// The Store's binding key, from the home's Store record.
    pub binding: Vec<u8>,
    /// The Store's cursor key, from the home's Store record.
    pub cursor_key: [u8; 32],
}
impl fmt::Debug for StoreAuthority {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StoreAuthority")
            .field("binding", &self.binding)
            .field("cursor_key", &"[redacted]")
            .finish()
    }
}
/// Cloudflare R2 S3-API connection parameters for one daemon Store.
#[derive(Clone, Eq, PartialEq)]
pub struct R2DaemonConfig {
    /// R2 S3 API endpoint URL (`https://...` or `http://...`).
    pub endpoint: String,
    /// Existing R2 bucket holding immutable packs.
    pub bucket: String,
    /// Optional slash-separated object key prefix inside `bucket`.
    pub prefix: String,
    /// SigV4 region (typically `"auto"`).
    pub region: String,
    /// S3 access key ID.
    pub access_key: String,
    /// S3 secret access key, redacted in `Debug`.
    pub secret_key: String,
}
impl fmt::Debug for R2DaemonConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("R2DaemonConfig")
            .field("endpoint", &self.endpoint)
            .field("bucket", &self.bucket)
            .field("prefix", &self.prefix)
            .field("region", &self.region)
            .field("access_key", &self.access_key)
            .field("secret_key", &"[redacted]")
            .finish()
    }
}
impl R2DaemonConfig {
    fn check(&self) -> Result<(), ControlError> {
        let bucket = self.bucket.as_bytes();
        let valid_url = |s: &str| {
            (s.starts_with("https://") || s.starts_with("http://"))
                && s.len() <= 4096
                && !s.as_bytes().contains(&0)
        };
        let valid_bucket = (3..=63).contains(&bucket.len())
            && bucket
                .iter()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-' || *b == b'.')
            && bucket[0].is_ascii_alphanumeric()
            && bucket[bucket.len() - 1].is_ascii_alphanumeric();
        let valid_prefix = self.prefix.len() <= 1024
            && !self.prefix.as_bytes().contains(&0)
            && (self.prefix.is_empty()
                || (!self.prefix.starts_with('/')
                    && !self.prefix.ends_with('/')
                    && self
                        .prefix
                        .split('/')
                        .all(|seg| !seg.is_empty() && seg != "." && seg != "..")));
        let valid_region = !self.region.is_empty()
            && self.region.len() <= 64
            && self
                .region
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-');
        let valid_key = |s: &str| !s.is_empty() && s.len() <= 512 && !s.as_bytes().contains(&0);
        if valid_url(&self.endpoint)
            && valid_bucket
            && valid_prefix
            && valid_region
            && valid_key(&self.access_key)
            && valid_key(&self.secret_key)
        {
            Ok(())
        } else {
            Err(ControlError("daemon R2 config"))
        }
    }
}
/// The Store a daemon serves; the spec's `SqliteInstall` is the existing
/// `StoreManifest`, so no new type names it.
#[derive(Clone, Eq, PartialEq)]
pub enum DaemonStore {
    /// The Store file at `locator` on this kernel. `install: None` waits for
    /// the one-time install over the control channel; `Some(manifest)` opens
    /// the installed Store at startup with its retained authority (never
    /// selected after an install error).
    Sqlite {
        /// The Store file's absolute path on the named in-VM volume.
        locator: String,
        /// An installed Store's manifest, or `None` for the installer.
        install: Option<StoreManifest>,
    },
    /// A PostgreSQL Store (#506); the URL may hold a password and lives only
    /// in this private setup, never in env, argv, records or `Debug`.
    Postgres {
        /// libpq-style connection string or URL, as the daemon dials it.
        url: String,
        /// Schema holding the Store: `[a-z_][a-z0-9_]*`, at most 63 bytes.
        schema: String,
        /// `off`, `local`, `remote_write`, `on` or `remote_apply`.
        synchronous_commit: String,
        /// The Store's binding and cursor keys, from the home's record.
        authority: StoreAuthority,
    },
    /// A Cloudflare Durable Object + R2 Store; secrets live only in this
    /// private setup, never in env, argv, records or `Debug`.
    Cloudflare {
        /// Worker base URL (`https://...` or `http://...`).
        worker_url: String,
        /// Store routing key (`X-Layerfs-Store` / `/stores/<store_key>/v1/...`).
        store_key: String,
        /// Worker Bearer token, redacted in `Debug`.
        worker_token: String,
        /// R2 S3-API connection parameters.
        r2: R2DaemonConfig,
        /// Absolute directory on a local kernel-guarded filesystem for catalog replica and pack cache.
        cache_dir: String,
        /// The Store's binding and cursor keys, from the home's record.
        authority: StoreAuthority,
    },
}
impl DaemonStore {
    /// Whether the daemon opens an existing Store at startup (a file,
    /// PostgreSQL or Cloudflare), so it starts ready with no install.
    pub fn opens_existing(&self) -> bool {
        match self {
            Self::Sqlite { install, .. } => install.is_some(),
            Self::Postgres { .. } | Self::Cloudflare { .. } => true,
        }
    }
    fn check(&self) -> Result<(), ControlError> {
        match self {
            Self::Sqlite { locator, install } => {
                let p = std::path::Path::new(locator);
                if !p.is_absolute()
                    || locator.len() > 4096
                    || locator.as_bytes().contains(&0)
                    || p.components().any(|c| {
                        matches!(
                            c,
                            std::path::Component::ParentDir | std::path::Component::CurDir
                        )
                    })
                {
                    return Err(ControlError("daemon path"));
                }
                if let Some(m) = install {
                    m.check().map_err(ControlError)?;
                    if &m.locator != locator || m.profile != StoreProfile::Normal {
                        return Err(ControlError("explicit existing Normal Store"));
                    }
                }
                Ok(())
            }
            Self::Postgres {
                url,
                schema,
                synchronous_commit,
                authority,
            } => {
                let schema = schema.as_bytes();
                let valid = !url.is_empty()
                    && url.len() <= 4096
                    && !schema.is_empty()
                    && schema.len() <= 63
                    && !schema[0].is_ascii_digit()
                    && schema
                        .iter()
                        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'_')
                    && matches!(
                        synchronous_commit.as_str(),
                        "off" | "local" | "remote_write" | "on" | "remote_apply"
                    )
                    && !authority.binding.is_empty()
                    && authority.binding.len() <= 128
                    && authority.cursor_key != [0; 32];
                valid
                    .then_some(())
                    .ok_or(ControlError("daemon PostgreSQL Store"))
            }
            Self::Cloudflare {
                worker_url,
                store_key,
                worker_token,
                r2,
                cache_dir,
                authority,
            } => {
                let valid_url = (worker_url.starts_with("https://")
                    || worker_url.starts_with("http://"))
                    && worker_url.len() <= 4096
                    && !worker_url.as_bytes().contains(&0)
                    && !worker_url.bytes().any(|b| b.is_ascii_whitespace());
                let valid_key = !store_key.is_empty()
                    && store_key.len() <= 256
                    && !store_key.bytes().any(|b| b.is_ascii_control() || b == b'/');
                let valid_token = !worker_token.is_empty()
                    && worker_token.len() <= 4096
                    && !worker_token.as_bytes().contains(&0);
                let cache_path = std::path::Path::new(cache_dir);
                let valid_cache = cache_path.is_absolute()
                    && cache_dir.len() <= 4096
                    && !cache_dir.as_bytes().contains(&0)
                    && !cache_path.components().any(|c| {
                        matches!(
                            c,
                            std::path::Component::ParentDir | std::path::Component::CurDir
                        )
                    });
                let valid_auth = !authority.binding.is_empty()
                    && authority.binding.len() <= 128
                    && authority.cursor_key != [0; 32];
                if !valid_url || !valid_key || !valid_token || !valid_cache || !valid_auth {
                    return Err(ControlError("daemon Cloudflare Store"));
                }
                r2.check()
            }
        }
    }
    /// Encodes kind byte + fields after `DaemonSetup`'s fixed fields.
    pub(super) fn encode(&self, out: &mut crate::wire::Writer) -> Result<(), ControlError> {
        match self {
            Self::Sqlite { locator, install } => {
                out.byte(0)?;
                out.blob(locator.as_bytes())?;
                out.byte(u8::from(install.is_some()))?;
                if let Some(m) = install {
                    out.blob(&m.encode()?)?;
                }
            }
            Self::Postgres {
                url,
                schema,
                synchronous_commit,
                authority,
            } => {
                out.byte(1)?;
                for v in [url, schema, synchronous_commit] {
                    out.blob(v.as_bytes())?;
                }
                out.blob(&authority.binding)?;
                out.put(&authority.cursor_key)?;
            }
            Self::Cloudflare {
                worker_url,
                store_key,
                worker_token,
                r2,
                cache_dir,
                authority,
            } => {
                out.byte(2)?;
                for v in [
                    worker_url,
                    store_key,
                    worker_token,
                    &r2.endpoint,
                    &r2.bucket,
                    &r2.prefix,
                    &r2.region,
                    &r2.access_key,
                    &r2.secret_key,
                    cache_dir,
                ] {
                    out.blob(v.as_bytes())?;
                }
                out.blob(&authority.binding)?;
                out.put(&authority.cursor_key)?;
            }
        }
        Ok(())
    }
    /// Decodes one store kind byte and its fields.
    pub(super) fn decode(input: &mut crate::wire::Reader) -> Result<Self, ControlError> {
        match input.byte()? {
            0 => Ok(Self::Sqlite {
                locator: input.text(4096)?,
                install: match input.byte()? {
                    0 => None,
                    1 => Some(StoreManifest::decode(input.blob(crate::wire::LIMIT)?)?),
                    _ => return Err(ControlError("daemon config boolean")),
                },
            }),
            1 => Ok(Self::Postgres {
                url: input.text(4096)?,
                schema: input.text(63)?,
                synchronous_commit: input.text(16)?,
                authority: StoreAuthority {
                    binding: input.blob(128)?.to_vec(),
                    cursor_key: input.array()?,
                },
            }),
            2 => Ok(Self::Cloudflare {
                worker_url: input.text(4096)?,
                store_key: input.text(256)?,
                worker_token: input.text(4096)?,
                r2: R2DaemonConfig {
                    endpoint: input.text(4096)?,
                    bucket: input.text(63)?,
                    prefix: input.text(1024)?,
                    region: input.text(64)?,
                    access_key: input.text(512)?,
                    secret_key: input.text(512)?,
                },
                cache_dir: input.text(4096)?,
                authority: StoreAuthority {
                    binding: input.blob(128)?.to_vec(),
                    cursor_key: input.array()?,
                },
            }),
            _ => Err(ControlError("daemon Store kind")),
        }
    }
    /// The whole `check` for the store, run by `DaemonSetup::check`.
    pub(super) fn valid(&self) -> Result<(), ControlError> {
        self.check()
    }
}
impl fmt::Debug for DaemonStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Sqlite { locator, install } => f
                .debug_struct("Sqlite")
                .field("locator", locator)
                .field("install", install)
                .finish(),
            Self::Postgres {
                schema,
                synchronous_commit,
                authority,
                ..
            } => f
                .debug_struct("Postgres")
                .field("url", &"[redacted]")
                .field("schema", schema)
                .field("synchronous_commit", synchronous_commit)
                .field("authority", authority)
                .finish(),
            Self::Cloudflare {
                worker_url,
                store_key,
                r2,
                cache_dir,
                authority,
                ..
            } => f
                .debug_struct("Cloudflare")
                .field("worker_url", worker_url)
                .field("store_key", store_key)
                .field("worker_token", &"[redacted]")
                .field("r2", r2)
                .field("cache_dir", cache_dir)
                .field("authority", authority)
                .finish(),
        }
    }
}
