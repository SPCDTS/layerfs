//! Regression suite for `workspace.resume` (SPCDTS/layerfs#3):
//! validates controlled config input, secret redaction, strict create-vs-resume
//! separation, error staging, concurrent recovery, repeated calls, stale daemon/mount
//! reclamation, timeout cleanup, lease verification, and write-restart parity.
#![cfg(feature = "machine")]
#[path = "../support/cf_mock.rs"]
mod cf_mock;
#[path = "../support/env.rs"]
mod env;
#[path = "../support/root.rs"]
mod root;

use cf_mock::MockCloudflare;
use layerfs_api::home::{paths, write_record};
use layerfs_protocol::sdk::{SdkRefusal, SdkValue};
use layerfs_sandbox::record::{DaemonRecord, Local, WorkspaceRecord};
use layerfs_workspace::resume::{config::parse as parse_resume_config, ResumeRequest};
use sha2::{Digest, Sha256};
use std::net::TcpListener;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Barrier};
use std::time::Duration;

const WORKER_SECRET: &str = "tok_super_secret_worker_9988";
const R2_SECRET: &str = "sk_super_secret_r2_4455";

fn tempdir(tag: &str) -> PathBuf {
    let base = if cfg!(target_os = "macos") {
        PathBuf::from("/tmp")
    } else {
        std::env::temp_dir()
    };
    let dir = base.join(format!(
        "lfs-resume-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    dir
}

struct CleanupHome(PathBuf);

impl Drop for CleanupHome {
    fn drop(&mut self) {
        let home = &self.0;
        let named = format!("--config {}/", home.display());
        if let Ok(out) = std::process::Command::new("ps")
            .args(["-axww", "-o", "pid=,command="])
            .output()
        {
            for line in String::from_utf8_lossy(&out.stdout).lines() {
                if line.contains("layerfs-daemon") && line.contains(&named) {
                    if let Some(pid) = line.split_whitespace().next() {
                        let _ = std::process::Command::new("kill")
                            .args(["-s", "KILL", pid])
                            .status();
                    }
                }
            }
        }
        let real = home.canonicalize().unwrap_or_else(|_| home.clone());
        let points = if cfg!(target_os = "linux") {
            std::fs::read_to_string("/proc/self/mountinfo")
                .unwrap_or_default()
                .lines()
                .filter_map(|line| line.split(' ').nth(4).map(str::to_owned))
                .collect::<Vec<_>>()
        } else {
            let out = std::process::Command::new("/sbin/mount").output().ok();
            out.map(|o| {
                String::from_utf8_lossy(&o.stdout)
                    .lines()
                    .filter_map(|line| {
                        Some(line.split(" on ").nth(1)?.split(" (").next()?.to_owned())
                    })
                    .collect()
            })
            .unwrap_or_default()
        };
        let prefix = format!("{}/", real.display());
        for point in points {
            if point.starts_with(&prefix) {
                let _ = if cfg!(target_os = "linux") {
                    std::process::Command::new("fusermount3")
                        .args(["-uz", &point])
                        .status()
                } else {
                    std::process::Command::new("/sbin/umount")
                        .args(["-f", &point])
                        .status()
                };
            }
        }
        let _ = std::fs::remove_dir_all(home);
    }
}

#[allow(clippy::too_many_arguments)]
fn resume_json(
    url: &str,
    store: &str,
    project: &str,
    branch: &str,
    path: &Path,
    token: &str,
    create_store: bool,
    create_project: bool,
    create_branch: bool,
) -> String {
    format!(
        r#"{{
  "store": "{store}",
  "url": "{url}",
  "user": "r2-local-ak",
  "credentials": {{
    "worker_token": "{token}",
    "r2_secret_key": "{R2_SECRET}"
  }},
  "project": "{project}",
  "branch": "{branch}",
  "from": "main",
  "mount": {{
    "path": "{}",
    "host": true
  }},
  "create_if_missing": {{
    "store": {create_store},
    "project": {create_project},
    "branch": {create_branch}
  }}
}}"#,
        path.display()
    )
}

fn call_resume(
    home: &Path,
    config: &str,
    path: Option<&Path>,
    timeout_ms: Option<i64>,
    detail: bool,
) -> Result<SdkValue, SdkRefusal> {
    let mut fields = vec![
        (
            "config".to_owned(),
            SdkValue::Bytes(config.as_bytes().to_vec()),
        ),
        ("detail".to_owned(), SdkValue::Bool(detail)),
        ("caller".to_owned(), SdkValue::text("resume-test")),
    ];
    if let Some(p) = path {
        fields.push(("path".to_owned(), SdkValue::text(p.display().to_string())));
    }
    if let Some(ms) = timeout_ms {
        fields.push(("timeout_ms".to_owned(), SdkValue::Int(ms)));
    }
    layerfs_api::call(
        Some(home),
        "workspace.resume",
        SdkValue::Map(fields),
        &mut |_| {},
    )
}

fn next(err: &SdkRefusal) -> &SdkValue {
    err.detail.get("next").expect("refusal detail.next")
}

fn assert_no_secrets_leaked(text: &str) {
    assert!(
        !text.contains(WORKER_SECRET),
        "worker_token leaked in: {text}"
    );
    assert!(!text.contains(R2_SECRET), "r2_secret_key leaked in: {text}");
}

fn build_with_daemon() -> Option<(env::EnvTurn, PathBuf)> {
    let turn = env::env_lock();
    if let Some(existing) = std::env::var_os("LAYERFS_BUILD") {
        let b = PathBuf::from(existing);
        let d = if cfg!(target_os = "linux") {
            b.join("bundle")
                .join(format!("linux-{}", std::env::consts::ARCH))
                .join("layerfs-daemon")
        } else {
            b.join("bin/layerfs-daemon")
        };
        if d.is_file() {
            return Some((turn, b));
        }
    }
    let exe = std::env::current_exe().ok()?;
    let target_debug = exe.parent()?.parent()?;
    let daemon = target_debug.join("layerfs-daemon");
    if !daemon.is_file() {
        return None;
    }
    let build = tempdir("daemon-build");
    let dst = if cfg!(target_os = "linux") {
        build
            .join("bundle")
            .join(format!("linux-{}", std::env::consts::ARCH))
            .join("layerfs-daemon")
    } else {
        build.join("bin/layerfs-daemon")
    };
    std::fs::create_dir_all(dst.parent().unwrap()).unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink(&daemon, &dst).unwrap();
    std::env::set_var("LAYERFS_BUILD", &build);
    Some((turn, build))
}

#[test]
fn config_validation_and_credential_redaction() {
    let mock = MockCloudflare::start(WORKER_SECRET);
    let url = mock.store_url("shop", "layerfs-packs", "p1");
    let home = tempdir("cfg");
    let _cleanup = CleanupHome(home.clone());
    let mnt = home.join("mnt");

    // 1. ResumeConfig & ResumeRequest Debug redact secrets.
    let valid_json = resume_json(
        &url,
        "shop",
        "app",
        "work",
        &mnt,
        WORKER_SECRET,
        false,
        false,
        false,
    );
    let parsed = parse_resume_config(&valid_json, Some(&mnt.display().to_string()), None).unwrap();
    let cfg_dbg = format!("{parsed:?}");
    assert_no_secrets_leaked(&cfg_dbg);
    assert!(cfg_dbg.contains("<redacted>"), "{cfg_dbg}");
    let req = ResumeRequest {
        config_json: valid_json.clone(),
        path: Some(mnt.display().to_string()),
        timeout_ms: Some(5000),
        caller: Some("test".to_owned()),
    };
    assert_no_secrets_leaked(&format!("{req:?}"));

    // 2. main branch is strictly refused before any remote call.
    let main_json = resume_json(
        &url,
        "shop",
        "app",
        "main",
        &mnt,
        WORKER_SECRET,
        false,
        false,
        false,
    );
    let err = call_resume(&home, &main_json, None, None, true).unwrap_err();
    assert_eq!(err.code, "InvalidInput");
    assert_eq!(next(&err).get_text("outcome"), Some("failed"));
    assert_eq!(next(&err).get_text("phase"), Some("config"));
    let json_flat = layerfs_home::json::print(&layerfs_api::refusal::value(&err, false));
    assert!(json_flat.contains(r#""phase":"config""#), "{json_flat}");
    assert_no_secrets_leaked(&format!("{err:?}"));

    // 3. Mismatched --path vs mount.path is refused.
    let other_path = home.join("other");
    let err = call_resume(&home, &valid_json, Some(&other_path), None, true).unwrap_err();
    assert_eq!(err.code, "InvalidInput");
    assert_eq!(next(&err).get_text("phase"), Some("config"));

    // 3b. Non-host mode (`mount.host: false` / `mount.sandbox != "host"`) is refused before any effect.
    let non_host_false =
        valid_json.replace(r#""host": true"#, r#""host": false, "sandbox": "dev""#);
    let err = call_resume(&home, &non_host_false, None, None, true).unwrap_err();
    assert_eq!(err.code, "InvalidInput", "{err:?}");
    assert_eq!(next(&err).get_text("phase"), Some("config"));

    let non_host_sb = valid_json.replace(r#""host": true"#, r#""sandbox": "dev""#);
    let err = call_resume(&home, &non_host_sb, None, None, true).unwrap_err();
    assert_eq!(err.code, "InvalidInput", "{err:?}");
    assert_eq!(next(&err).get_text("phase"), Some("config"));

    // 4. Call log redacts config input to byte length only (never credentials).
    let log_file = paths::calls_file(&home);
    if log_file.is_file() {
        let log_text = std::fs::read_to_string(&log_file).unwrap();
        assert_no_secrets_leaked(&log_text);
    }

    // 5. `.unopened()`: invalid config/non-host calls never create `<home>` on disk.
    let unopened_home = home.join("never-created-home");
    let unopened_mnt = home.join("never-created-mnt");
    let bad_json_err = call_resume(&unopened_home, "{not-json", None, None, true).unwrap_err();
    assert_eq!(bad_json_err.code, "InvalidInput");
    assert!(!unopened_home.exists());
    let bad_unopened = resume_json(
        &url,
        "shop",
        "app",
        "main",
        &unopened_mnt,
        WORKER_SECRET,
        false,
        false,
        false,
    );
    let err = call_resume(&unopened_home, &bad_unopened, None, None, true).unwrap_err();
    assert_eq!(err.code, "InvalidInput");
    let bad_host = valid_json.replace(r#""host": true"#, r#""host": false"#);
    let err = call_resume(&unopened_home, &bad_host, None, None, true).unwrap_err();
    assert_eq!(err.code, "InvalidInput");
    assert!(
        !unopened_home.exists(),
        "invalid workspace.resume call must not create <home>: {}",
        unopened_home.display()
    );
    assert!(
        !unopened_mnt.exists(),
        "invalid workspace.resume call must not create --path: {}",
        unopened_mnt.display()
    );

    // Foreign home (corrupt layerfs.json) refuses `Unsupported` without creating `layerfs.lock`.
    let foreign_home = home.join("foreign-home");
    std::fs::create_dir_all(&foreign_home).unwrap();
    std::fs::write(foreign_home.join("layerfs.json"), "not-json").unwrap();
    let f_err = call_resume(&foreign_home, &valid_json, None, None, true).unwrap_err();
    assert_eq!(f_err.code, "Unsupported", "{f_err:?}");
    assert!(!foreign_home.join("layerfs.lock").exists());

    // 6. LAYERFS_ROOT keeps Layout::Container with zero dotfiles in root (`home.parent()`).
    let container_root = tempdir("container-root");
    let _container_clean = CleanupHome(container_root.clone());
    std::fs::create_dir_all(container_root.join("dsh")).unwrap();
    let container_home = container_root.join("home");
    let container_mnt = tempdir("container-mnt");
    let _cmnt_clean = CleanupHome(container_mnt.clone());
    let container_cfg = resume_json(
        &url,
        "shop",
        "app",
        "work",
        &container_mnt,
        WORKER_SECRET,
        false,
        false,
        false,
    );
    // Pointing directly at the container root as `home` refuses without writing `layerfs.lock`.
    let parsed_container = parse_resume_config(&container_cfg, None, None);
    assert!(parsed_container.is_ok());
    let mut sink = |_v: SdkValue| {};
    let mut noop_events = layerfs_home::reply::events::Events::new(&mut sink);
    let direct_err = layerfs_workspace::resume::resume(
        &container_root,
        &mut noop_events,
        &ResumeRequest {
            config_json: container_cfg.clone(),
            path: None,
            timeout_ms: None,
            caller: Some("resume-test".to_owned()),
        },
    )
    .unwrap_err();
    assert_eq!(direct_err.code, "InvalidInput", "{direct_err:?}");
    assert!(!container_root.join("layerfs.lock").exists());
    assert_eq!(
        layerfs_api::home::layout::detect(&container_root).unwrap(),
        layerfs_api::home::layout::Layout::Container
    );
    {
        let build = build_with_daemon();
        let _turn = if build.is_none() {
            Some(env::env_lock())
        } else {
            None
        };
        std::env::set_var("LAYERFS_ROOT", &container_root);
        let outcome = layerfs_api::call(
            None,
            "workspace.resume",
            SdkValue::map([
                ("config", SdkValue::Bytes(container_cfg.as_bytes().to_vec())),
                ("detail", SdkValue::Bool(true)),
                ("caller", SdkValue::text("resume-test")),
            ]),
            &mut |_| {},
        );
        if build.is_some() {
            let res = outcome.unwrap();
            assert_eq!(res.get_text("outcome"), Some("missing"));
        }
        assert!(container_home.join("layerfs.json").is_file());
    }
    let root_entries = std::fs::read_dir(&container_root)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect::<Vec<_>>();
    assert!(
        !root_entries.iter().any(|name| name.starts_with('.')),
        "LAYERFS_ROOT must not receive dotfiles beside home/: {root_entries:?}"
    );
    assert_eq!(
        layerfs_api::home::layout::detect(&container_root).unwrap(),
        layerfs_api::home::layout::Layout::Container
    );
}

#[test]
fn strict_create_vs_resume_separation() {
    let Some(_build_guard) = build_with_daemon() else {
        return;
    };
    let mock = MockCloudflare::start(WORKER_SECRET);
    let url = mock.store_url("shop", "layerfs-packs", "p1");
    let home = tempdir("sep");
    let _cleanup = CleanupHome(home.clone());
    let mnt = home.join("mnt");

    // A. Store uninitialized + create_if_missing.store=false -> missing, zero /v1/init.
    let no_create = resume_json(
        &url,
        "shop",
        "app",
        "work",
        &mnt,
        WORKER_SECRET,
        false,
        false,
        false,
    );
    let res = call_resume(&home, &no_create, None, None, true).unwrap();
    assert_eq!(res.get_text("outcome"), Some("missing"));
    assert_eq!(res.get_text("missing"), Some("store"));
    assert_eq!(res.get_text("failed_step"), Some("store_probe"));
    assert_eq!(res.get_text("error"), Some("NotFound"));
    assert_eq!(res.get("ok"), Some(&SdkValue::Bool(false)));
    assert_eq!(mock.state.lock().unwrap().init_calls, 0);

    // Also verify short form keeps `outcome` and omits `ok`.
    let res_short = call_resume(&home, &no_create, None, None, false).unwrap();
    assert_eq!(res_short.get_text("outcome"), Some("missing"));
    assert_eq!(res_short.get_text("missing"), Some("store"));
    assert!(res_short.get("ok").is_none(), "{res_short:?}");

    // B. Auth failure (wrong bearer token) EVEN WITH create_if_missing=true -> Unavailable, zero /v1/init.
    let bad_auth = resume_json(
        &url,
        "shop",
        "app",
        "work",
        &mnt,
        "wrong_token_0000",
        true,
        true,
        true,
    );
    let err = call_resume(&home, &bad_auth, None, None, true).unwrap_err();
    assert_eq!(err.code, "Unavailable");
    assert_eq!(next(&err).get_text("phase"), Some("store_probe"));
    assert!(!err.message.contains("wrong_token_0000"));
    assert_eq!(mock.state.lock().unwrap().init_calls, 0);

    // C. Incompatible server_version EVEN WITH create_if_missing=true -> Unsupported, zero /v1/init.
    mock.state.lock().unwrap().server_version = "layerfs-cf/2".to_owned();
    let all_create = resume_json(
        &url,
        "shop",
        "app",
        "work",
        &mnt,
        WORKER_SECRET,
        true,
        true,
        true,
    );
    let err = call_resume(&home, &all_create, None, None, true).unwrap_err();
    assert_eq!(err.code, "Unsupported");
    assert_eq!(next(&err).get_text("phase"), Some("store_probe"));
    assert_eq!(mock.state.lock().unwrap().init_calls, 0);
    mock.state.lock().unwrap().server_version = "layerfs-cf/1".to_owned();

    // D. Network unavailable -> Unavailable, zero local store record created.
    let dead_port = {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    };
    let dead_url = format!(
        "cloudflare+http://127.0.0.1:{dead_port}?r2={}&bucket=layerfs-packs&prefix=p1&store=shop",
        mock.r2_endpoint
    );
    let net_down = resume_json(
        &dead_url,
        "shop",
        "app",
        "work",
        &mnt,
        WORKER_SECRET,
        true,
        true,
        true,
    );
    let err = call_resume(&home, &net_down, None, Some(1500), true).unwrap_err();
    assert!(
        matches!(err.code.as_str(), "Unavailable" | "Timeout"),
        "unexpected code: {err:?}"
    );
    assert_eq!(next(&err).get_text("phase"), Some("store_probe"));
    assert!(!paths::store_record(&home, "shop").exists());

    // E. Initialize Store explicitly (create_store=true, create_project=false) -> missing: project!
    let store_only = resume_json(
        &url,
        "shop",
        "app",
        "work",
        &mnt,
        WORKER_SECRET,
        true,
        false,
        false,
    );
    let res = call_resume(&home, &store_only, None, None, true).unwrap();
    assert_eq!(res.get_text("outcome"), Some("missing"));
    assert_eq!(res.get_text("missing"), Some("project"));
    assert_eq!(mock.state.lock().unwrap().init_calls, 1);

    // F. Mismatched r2_prefix against initialized DO -> Conflict!
    let wrong_prefix_url = mock.store_url("shop", "layerfs-packs", "other-prefix");
    let wrong_prefix = resume_json(
        &wrong_prefix_url,
        "shop",
        "app",
        "work",
        &mnt,
        WORKER_SECRET,
        false,
        false,
        false,
    );
    let err = call_resume(&home, &wrong_prefix, None, None, true).unwrap_err();
    assert_eq!(err.code, "Conflict");
    assert_eq!(next(&err).get_text("phase"), Some("store_probe"));

    // G. Initialize Project explicitly (create_project=true, create_branch=false) -> missing: branch!
    let proj_only = resume_json(
        &url,
        "shop",
        "app",
        "work",
        &mnt,
        WORKER_SECRET,
        false,
        true,
        false,
    );
    let res = call_resume(&home, &proj_only, None, None, true).unwrap();
    assert_eq!(res.get_text("outcome"), Some("missing"));
    assert_eq!(res.get_text("missing"), Some("branch"));
    assert!(!mock
        .state
        .lock()
        .unwrap()
        .branches
        .values()
        .any(|(_, n, _, _)| n == "work"));
}

#[test]
fn non_empty_path_timeout_and_stale_daemon_reclaim() {
    let Some(_build_guard) = build_with_daemon() else {
        return;
    };
    let mock = MockCloudflare::start(WORKER_SECRET);
    let url = mock.store_url("shop", "layerfs-packs", "p1");
    let home = tempdir("edge");
    let _cleanup = CleanupHome(home.clone());

    // 1. Non-empty mount directory is refused Conflict without modifying user files.
    let dirty_mnt = home.join("dirty_mnt");
    std::fs::create_dir_all(&dirty_mnt).unwrap();
    std::fs::write(dirty_mnt.join("keep.txt"), b"important").unwrap();
    let cfg = resume_json(
        &url,
        "shop",
        "app",
        "work",
        &dirty_mnt,
        WORKER_SECRET,
        true,
        true,
        true,
    );
    let err = call_resume(&home, &cfg, None, None, true).unwrap_err();
    assert_eq!(err.code, "Conflict");
    assert_eq!(next(&err).get_text("phase"), Some("mount_check"));
    assert_eq!(
        std::fs::read(dirty_mnt.join("keep.txt")).unwrap(),
        b"important"
    );

    // 2. Timeout during slow remote probe refuses Timeout cleanly, then succeeds on re-invocation.
    let mnt = home.join("clean_mnt");
    mock.state.lock().unwrap().open_delay = Duration::from_millis(250);
    let slow_cfg = resume_json(
        &url,
        "shop",
        "app",
        "work",
        &mnt,
        WORKER_SECRET,
        false,
        false,
        false,
    );
    let err = call_resume(&home, &slow_cfg, None, Some(50), true).unwrap_err();
    assert!(
        matches!(err.code.as_str(), "Timeout" | "Unavailable"),
        "{err:?}"
    );
    assert_eq!(next(&err).get_text("phase"), Some("store_probe"));
    mock.state.lock().unwrap().open_delay = Duration::ZERO;
    let res = call_resume(&home, &slow_cfg, None, Some(10_000), true).unwrap();
    assert_eq!(res.get_text("outcome"), Some("missing"));
    assert_eq!(res.get_text("missing"), Some("store"));

    // 3. Stale dead daemon + orphaned WorkspaceRecord on target path is reclaimed cleanly.
    let real_home = home.join("home");
    let sb_dir = paths::sandbox_dir(&real_home, "host");
    std::fs::create_dir_all(sb_dir.join("workspace")).unwrap();
    let d_dir = sb_dir.join("daemon/other");
    std::fs::create_dir_all(&d_dir).unwrap();
    let dead_port = {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    };
    let dead_rec = DaemonRecord::local(Local {
        platform: std::env::consts::OS.to_owned(),
        name: "stale".to_owned(),
        container: "ab".repeat(32),
        runtime: "process",
        uid: layerfs_home::lock::flock::euid(),
        gid: layerfs_home::lock::flock::egid(),
        directory: d_dir.display().to_string(),
        port: Some(dead_port),
        process: Some((1, 1, "0".repeat(32))),
        image: "local".to_owned(),
        labels: Vec::new(),
        network: None,
    });
    write_record(&d_dir.join("record.json"), &dead_rec.to_record()).unwrap();
    let ws_id = "cc".repeat(32);
    let stale_ws = WorkspaceRecord::mounted(
        ws_id.clone(),
        Some("old"),
        ("proj", "other"),
        ("old-branch", &mnt.display().to_string()),
        1,
    );
    stale_ws
        .write(&sb_dir.join(format!("workspace/{ws_id}.json")))
        .unwrap();

    let res = call_resume(&home, &slow_cfg, None, None, true).unwrap();
    assert_eq!(res.get_text("outcome"), Some("missing"));
    assert_eq!(res.get_text("missing"), Some("store"));
    assert!(!sb_dir.join(format!("workspace/{ws_id}.json")).exists());
    assert!(!d_dir.join("record.json").exists());
}

#[test]
fn live_daemon_resume_concurrent_restart_and_lease_checks() {
    let Some((_turn, _build)) = build_with_daemon() else {
        eprintln!("NOT_RUN: layerfs-daemon not found for live resume test");
        return;
    };
    if layerfs_home::lock::flock::euid() == 0 {
        eprintln!("NOT_RUN: --host refuses root");
        return;
    }

    let mock = MockCloudflare::start(WORKER_SECRET);
    let url = mock.store_url("shop", "layerfs-packs", "p1");

    // Step 1: Bootstrap Store, Project ("app"), Branch ("work") with a seed file.
    let boot_home = tempdir("boot");
    let _boot_clean = CleanupHome(boot_home.clone());
    let seed = boot_home.join("seed");
    std::fs::create_dir_all(&seed).unwrap();
    let init_bytes = b"initial-layerfs-payload-v1\n";
    let init_hash = hex_sha256(init_bytes);
    std::fs::write(seed.join("hello.txt"), init_bytes).unwrap();

    let boot_mnt = boot_home.join("mnt");
    let boot_cfg = format!(
        r#"{{
  "store": "shop",
  "url": "{url}",
  "user": "r2-local-ak",
  "credentials": {{ "worker_token": "{WORKER_SECRET}", "r2_secret_key": "{R2_SECRET}" }},
  "project": "app",
  "branch": "work",
  "from": "main",
  "seed_dir": "{}",
  "mount": {{ "path": "{}", "host": true, "name": "work" }},
  "create_if_missing": true
}}"#,
        seed.display(),
        boot_mnt.display()
    );
    let boot_res = call_resume(&boot_home, &boot_cfg, None, None, true).unwrap();
    assert_eq!(boot_res.get_text("outcome"), Some("resumed"));
    assert_eq!(
        std::fs::read(boot_mnt.join("hello.txt")).unwrap(),
        init_bytes
    );
    assert!(boot_res.get_text("lease_id").is_some(), "{boot_res:?}");

    // Write & commit a file into the workspace so remote head advances cleanly.
    let updated_bytes = b"written-before-stateless-restart-v2\n";
    let updated_hash = hex_sha256(updated_bytes);
    std::fs::write(boot_mnt.join("hello.txt"), updated_bytes).unwrap();
    std::fs::write(boot_mnt.join("extra.bin"), b"extra-file").unwrap();
    let ws_handle = boot_res.get_text("ws").unwrap().to_owned();
    let committed = layerfs_api::call(
        Some(&boot_home),
        "workspace.commit",
        SdkValue::map([
            ("workspace", SdkValue::text(&ws_handle)),
            ("message", SdkValue::text("save before restart")),
            ("caller", SdkValue::text("resume-test")),
        ]),
        &mut |_| {},
    )
    .unwrap();
    let expected_commit = committed.get_text("commit").unwrap().to_owned();
    layerfs_api::call(
        Some(&boot_home),
        "workspace.unmount",
        SdkValue::map([
            ("workspace", SdkValue::text(&ws_handle)),
            ("caller", SdkValue::text("resume-test")),
        ]),
        &mut |_| {},
    )
    .unwrap();
    drop(_boot_clean);

    // Step 2: Stateless restarted container home — concurrent resume race on same path!
    let home = tempdir("stateless");
    let _cleanup = CleanupHome(home.clone());
    let mnt = home.join("workspace");
    let resume_cfg = resume_json(
        &url,
        "shop",
        "app",
        "work",
        &mnt,
        WORKER_SECRET,
        false,
        false,
        false,
    );

    let barrier = Arc::new(Barrier::new(2));
    let h1 = home.clone();
    let c1 = resume_cfg.clone();
    let b1 = Arc::clone(&barrier);
    let t1 = std::thread::spawn(move || {
        b1.wait();
        call_resume(&h1, &c1, None, None, true)
    });
    let h2 = home.clone();
    let c2 = resume_cfg.clone();
    let b2 = Arc::clone(&barrier);
    let t2 = std::thread::spawn(move || {
        b2.wait();
        call_resume(&h2, &c2, None, None, true)
    });
    let r1 = t1.join().unwrap().unwrap();
    let r2 = t2.join().unwrap().unwrap();
    let mut outcomes = vec![
        r1.get_text("outcome").unwrap().to_owned(),
        r2.get_text("outcome").unwrap().to_owned(),
    ];
    outcomes.sort();
    assert_eq!(
        outcomes,
        vec!["already_mounted", "resumed"],
        "{r1:?}\n{r2:?}"
    );
    assert_eq!(
        hex_sha256(&std::fs::read(mnt.join("hello.txt")).unwrap()),
        updated_hash
    );
    assert_ne!(
        hex_sha256(&std::fs::read(mnt.join("hello.txt")).unwrap()),
        init_hash
    );
    assert_eq!(std::fs::read(mnt.join("extra.bin")).unwrap(), b"extra-file");
    assert_eq!(r1.get_text("base"), Some(expected_commit.as_str()));

    // Step 3: Repeated call returns `already_mounted` & refreshes DO lease.
    let hb_before = mock.state.lock().unwrap().lease_heartbeats;
    let rep = call_resume(&home, &resume_cfg, None, None, true).unwrap();
    assert_eq!(rep.get_text("outcome"), Some("already_mounted"));
    assert!(mock.state.lock().unwrap().lease_heartbeats > hb_before);

    // Step 4: Dirty uncommitted writes in a live workspace MUST survive branch mismatch,
    // transient lease unavailability, bad token, and credential rotation without unmount/discard!
    let dirty_file = mnt.join("dirty_uncommitted.txt");
    let dirty_bytes = b"must-not-be-wiped-on-resume-error\n";
    std::fs::write(&dirty_file, dirty_bytes).unwrap();

    let bad_tok = resume_json(
        &url, "shop", "app", "work", &mnt, "bad_tok", false, false, false,
    );
    let err = call_resume(&home, &bad_tok, None, None, true).unwrap_err();
    assert_eq!(err.code, "Unavailable");
    assert_eq!(next(&err).get_text("phase"), Some("store_probe"));
    assert_eq!(std::fs::read(&dirty_file).unwrap(), dirty_bytes);

    let other_br = resume_json(
        &url,
        "shop",
        "app",
        "other-branch",
        &mnt,
        WORKER_SECRET,
        false,
        false,
        true,
    );
    let err = call_resume(&home, &other_br, None, None, true).unwrap_err();
    assert_eq!(err.code, "Conflict");
    assert_eq!(next(&err).get_text("phase"), Some("mount_check"));
    assert_eq!(std::fs::read(&dirty_file).unwrap(), dirty_bytes);

    // Mutate only the recorded Workspace branch to force `inspect_live_workspace` into a live
    // branch `Conflict` (simulating stale record metadata or daemon binding mismatch) AND test
    // transient DO lease unavailability (`lease_active = false`): neither may discard dirty_file!
    mock.state.lock().unwrap().lease_active = false;
    let lease_live_err = call_resume(&home, &resume_cfg, None, None, true).unwrap_err();
    assert_eq!(lease_live_err.code, "Unavailable", "{lease_live_err:?}");
    assert_eq!(std::fs::read(&dirty_file).unwrap(), dirty_bytes);
    mock.state.lock().unwrap().lease_active = true;

    let sb_dir = paths::sandbox_dir(&home.join("home"), "host");
    let ws_files: Vec<_> = std::fs::read_dir(sb_dir.join("workspace"))
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .collect();
    assert_eq!(ws_files.len(), 1);
    let orig_ws_rec = std::fs::read_to_string(&ws_files[0]).unwrap();
    let patched_ws_rec = orig_ws_rec.replace(r#""branch":"work""#, r#""branch":"other-branch""#);
    std::fs::write(&ws_files[0], &patched_ws_rec).unwrap();
    let live_conflict = call_resume(&home, &other_br, None, None, true).unwrap_err();
    assert_eq!(live_conflict.code, "Conflict", "{live_conflict:?}");
    assert_eq!(next(&live_conflict).get_text("phase"), Some("mount_check"));
    assert_eq!(std::fs::read(&dirty_file).unwrap(), dirty_bytes);

    // Corrupt record with empty store (`"store":""`) must refuse `Failed` cleanly without wiping daemons.
    let corrupt_ws_rec = orig_ws_rec.replace(r#""store":"shop""#, r#""store":"""#);
    std::fs::write(&ws_files[0], &corrupt_ws_rec).unwrap();
    let corrupt_err = call_resume(&home, &resume_cfg, None, None, true).unwrap_err();
    assert_eq!(corrupt_err.code, "Failed", "{corrupt_err:?}");
    assert_eq!(next(&corrupt_err).get_text("phase"), Some("mount_check"));
    std::fs::write(&ws_files[0], &orig_ws_rec).unwrap();
    assert_eq!(std::fs::read(&dirty_file).unwrap(), dirty_bytes);

    // Credential rotation while workspace is already mounted must refuse `Conflict` cleanly
    // (including across repeated attempts) without validating lease with stale daemon tokens
    // or discarding dirty writes.
    let rotated_tok = "tok_rotated_secret_7766";
    mock.state.lock().unwrap().expected_token = rotated_tok.to_owned();
    let rotated_cfg = resume_json(
        &url,
        "shop",
        "app",
        "work",
        &mnt,
        rotated_tok,
        false,
        false,
        false,
    );
    for _ in 0..2 {
        let rot_err = call_resume(&home, &rotated_cfg, None, None, true).unwrap_err();
        assert_eq!(rot_err.code, "Conflict", "{rot_err:?}");
        assert_eq!(next(&rot_err).get_text("phase"), Some("store_probe"));
        assert_eq!(std::fs::read(&dirty_file).unwrap(), dirty_bytes);
    }
    mock.state.lock().unwrap().expected_token = WORKER_SECRET.to_owned();

    // PermissionDenied (chmod 000 on live mount root) must NEVER be confused with a dead/broken
    // FUSE/NFS mount or trigger unmount(discard=true)!
    std::fs::set_permissions(&mnt, std::fs::Permissions::from_mode(0o000)).unwrap();
    let perm_ok = call_resume(&home, &resume_cfg, None, None, true);
    let perm_conflict = call_resume(&home, &other_br, None, None, true).unwrap_err();
    std::fs::set_permissions(&mnt, std::fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(
        perm_ok.unwrap().get_text("outcome"),
        Some("already_mounted")
    );
    assert_eq!(perm_conflict.code, "Conflict");
    assert_eq!(std::fs::read(&dirty_file).unwrap(), dirty_bytes);

    std::fs::remove_file(&dirty_file).unwrap();

    // Step 5A: Simulate daemon crash (SIGKILL leaving stale daemon record + kernel mount),
    // then single-call resume reclaims dead daemon/mount and restores exact file hashes!
    let pid = rep.get_int("daemon_pid").unwrap() as i32;
    let _ = std::process::Command::new("kill")
        .args(["-s", "KILL", &pid.to_string()])
        .status();
    let _ = layerfs_sandbox::lifecycle::registry::forget(&paths::sandbox_dir(
        &home.join("home"),
        "host",
    ));
    for _ in 0..40 {
        if let Ok(st) = nix::sys::wait::waitpid(
            nix::unistd::Pid::from_raw(pid),
            Some(nix::sys::wait::WaitPidFlag::WNOHANG),
        ) {
            if st != nix::sys::wait::WaitStatus::StillAlive {
                break;
            }
        } else {
            break;
        }
        std::thread::sleep(Duration::from_millis(25));
    }

    let recovered = call_resume(&home, &resume_cfg, None, None, true).unwrap();
    assert_eq!(recovered.get_text("outcome"), Some("resumed"));
    assert_eq!(
        hex_sha256(&std::fs::read(mnt.join("hello.txt")).unwrap()),
        updated_hash
    );
    assert_eq!(recovered.get_text("base"), Some(expected_commit.as_str()));

    // Step 5B: Clean unmount + full local state wipe (stateless container restart),
    // then single-call CLI `layerfs workspace resume --config-stdin --json` recovers everything!
    let ws2 = recovered.get_text("ws").unwrap().to_owned();
    layerfs_api::call(
        Some(&home),
        "workspace.unmount",
        SdkValue::map([
            ("workspace", SdkValue::text(&ws2)),
            ("caller", SdkValue::text("resume-test")),
        ]),
        &mut |_| {},
    )
    .unwrap();
    let _ = layerfs_sandbox::lifecycle::registry::forget(&paths::sandbox_dir(
        &home.join("home"),
        "host",
    ));
    std::fs::remove_dir_all(home.join("home")).unwrap();

    if let Some(cli_bin) = cli_binary() {
        let mut child = std::process::Command::new(&cli_bin)
            .args([
                "workspace",
                "resume",
                "--config-stdin",
                "--path",
                &mnt.display().to_string(),
                "--json",
                "--detail",
            ])
            .env("LAYERFS_ROOT", &home)
            .env("LAYERFS_CALLER", "cli-resume-test")
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        use std::io::Write;
        child
            .stdin
            .take()
            .unwrap()
            .write_all(resume_cfg.as_bytes())
            .unwrap();
        let out = child.wait_with_output().unwrap();
        assert_eq!(
            out.status.code(),
            Some(0),
            "CLI stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout_text = String::from_utf8(out.stdout).unwrap();
        assert_no_secrets_leaked(&stdout_text);
        let cli_val = layerfs_home::json::parse(stdout_text.trim()).unwrap();
        assert_eq!(cli_val.get_text("outcome"), Some("resumed"));
        assert_eq!(
            hex_sha256(&std::fs::read(mnt.join("hello.txt")).unwrap()),
            updated_hash
        );

        // Missing branch via CLI exits 1 and outputs JSON outcome=missing.
        let missing_cfg = resume_json(
            &url,
            "shop",
            "app",
            "nonexistent-br",
            &home.join("m2"),
            WORKER_SECRET,
            false,
            false,
            false,
        );
        let mut c2 = std::process::Command::new(&cli_bin)
            .args(["workspace", "resume", "--config-stdin", "--json"])
            .env("LAYERFS_ROOT", &home)
            .env("LAYERFS_CALLER", "cli-resume-test")
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        c2.stdin
            .take()
            .unwrap()
            .write_all(missing_cfg.as_bytes())
            .unwrap();
        let out2 = c2.wait_with_output().unwrap();
        assert_eq!(out2.status.code(), Some(1));
        let s2 = String::from_utf8(out2.stdout).unwrap();
        let v2 = layerfs_home::json::parse(s2.trim()).unwrap();
        assert_eq!(v2.get_text("outcome"), Some("missing"));
        assert_eq!(v2.get_text("missing"), Some("branch"));
    }

    // Step 6: Unmount cleanly and verify lease failure causes rollback at `lease` stage.
    let ws3 = recovered.get_text("ws").unwrap().to_owned();
    layerfs_api::call(
        Some(&home),
        "workspace.unmount",
        SdkValue::map([
            ("workspace", SdkValue::text(&ws3)),
            ("caller", SdkValue::text("resume-test")),
        ]),
        &mut |_| {},
    )
    .unwrap();
    mock.state.lock().unwrap().lease_active = false;
    let lease_err = call_resume(&home, &resume_cfg, None, None, true).unwrap_err();
    assert_eq!(lease_err.code, "Unavailable", "{lease_err:?}");
    assert_eq!(next(&lease_err).get_text("phase"), Some("lease"));
    // Rollback left target directory empty and clean for subsequent recovery.
    mock.state.lock().unwrap().lease_active = true;
    let final_ok = call_resume(&home, &resume_cfg, None, None, true).unwrap();
    assert_eq!(final_ok.get_text("outcome"), Some("resumed"));
    let ws4 = final_ok.get_text("ws").unwrap().to_owned();
    layerfs_api::call(
        Some(&home),
        "workspace.unmount",
        SdkValue::map([
            ("workspace", SdkValue::text(&ws4)),
            ("caller", SdkValue::text("resume-test")),
        ]),
        &mut |_| {},
    )
    .unwrap();

    // Step 7: Concurrent multi-path first-resume race sharing a fresh home/Store converges cleanly!
    let fresh_home = tempdir("multipath");
    let _fresh_cleanup = CleanupHome(fresh_home.clone());
    let path_a = fresh_home.join("ws-a");
    let path_b = fresh_home.join("ws-b");
    let cfg_a = resume_json(
        &url,
        "shop",
        "app",
        "work",
        &path_a,
        WORKER_SECRET,
        false,
        false,
        false,
    )
    .replace(r#""host": true"#, r#""host": true, "name": "work-a""#);
    let cfg_b = resume_json(
        &url,
        "shop",
        "app",
        "work",
        &path_b,
        WORKER_SECRET,
        false,
        false,
        false,
    )
    .replace(r#""host": true"#, r#""host": true, "name": "work-b""#);
    let b_mp = Arc::new(Barrier::new(2));
    let (h_a, h_b) = (fresh_home.clone(), fresh_home.clone());
    let (b_a, b_b) = (Arc::clone(&b_mp), Arc::clone(&b_mp));
    let t_a = std::thread::spawn(move || {
        b_a.wait();
        call_resume(&h_a, &cfg_a, None, None, true)
    });
    let t_b = std::thread::spawn(move || {
        b_b.wait();
        call_resume(&h_b, &cfg_b, None, None, true)
    });
    let res_a = t_a.join().unwrap().unwrap();
    let res_b = t_b.join().unwrap().unwrap();
    assert_eq!(res_a.get_text("outcome"), Some("resumed"));
    assert_eq!(res_b.get_text("outcome"), Some("resumed"));
    assert_eq!(
        hex_sha256(&std::fs::read(path_a.join("hello.txt")).unwrap()),
        updated_hash
    );
    assert_eq!(
        hex_sha256(&std::fs::read(path_b.join("hello.txt")).unwrap()),
        updated_hash
    );
    for w in [res_a.get_text("ws").unwrap(), res_b.get_text("ws").unwrap()] {
        layerfs_api::call(
            Some(&fresh_home),
            "workspace.unmount",
            SdkValue::map([
                ("workspace", SdkValue::text(w)),
                ("caller", SdkValue::text("resume-test")),
            ]),
            &mut |_| {},
        )
        .unwrap();
    }

    // Step 8: Concurrent cold multi-path startup (`create_if_missing` true for store, project, and branch).
    let cold_mock = MockCloudflare::start(WORKER_SECRET);
    let cold_url = cold_mock.store_url("shop", "layerfs-packs", "p-cold");
    let cold_home = tempdir("cold-multipath");
    let _cold_cleanup = CleanupHome(cold_home.clone());
    let cold_a = cold_home.join("cold-a");
    let cold_b = cold_home.join("cold-b");
    let cold_cfg_a = resume_json(
        &cold_url,
        "shop",
        "app",
        "work",
        &cold_a,
        WORKER_SECRET,
        true,
        true,
        true,
    )
    .replace(r#""host": true"#, r#""host": true, "name": "cold-a""#);
    let cold_cfg_b = resume_json(
        &cold_url,
        "shop",
        "app",
        "work",
        &cold_b,
        WORKER_SECRET,
        true,
        true,
        true,
    )
    .replace(r#""host": true"#, r#""host": true, "name": "cold-b""#);
    let b_cold = Arc::new(Barrier::new(2));
    let (ch_a, ch_b) = (cold_home.clone(), cold_home.clone());
    let (cb_a, cb_b) = (Arc::clone(&b_cold), Arc::clone(&b_cold));
    let ct_a = std::thread::spawn(move || {
        cb_a.wait();
        call_resume(&ch_a, &cold_cfg_a, None, None, true)
    });
    let ct_b = std::thread::spawn(move || {
        cb_b.wait();
        call_resume(&ch_b, &cold_cfg_b, None, None, true)
    });
    let cres_a = ct_a.join().unwrap().unwrap();
    let cres_b = ct_b.join().unwrap().unwrap();
    assert_eq!(cres_a.get_text("outcome"), Some("resumed"));
    assert_eq!(cres_b.get_text("outcome"), Some("resumed"));
    for w in [
        cres_a.get_text("ws").unwrap(),
        cres_b.get_text("ws").unwrap(),
    ] {
        layerfs_api::call(
            Some(&cold_home),
            "workspace.unmount",
            SdkValue::map([
                ("workspace", SdkValue::text(w)),
                ("caller", SdkValue::text("resume-test")),
            ]),
            &mut |_| {},
        )
        .unwrap();
    }

    // Step 9: Rotated credentials on `ReadyToMount` refuse `Conflict` (never mutating disk
    // secrets) while a live Store daemon serves a sibling workspace, then rotate cleanly once
    // no active workspace remains (stopping any lingering zero-workspace idle daemon).
    let rot_home = tempdir("rot-ready");
    let _rot_clean = CleanupHome(rot_home.clone());
    let rot_w1 = rot_home.join("w1");
    let rot_w2 = rot_home.join("w2");
    let rot_w3 = rot_home.join("w3");
    let rotated_token = "tok_rotated_worker_2222";
    mock.state.lock().unwrap().extra_token = Some(rotated_token.to_owned());

    let rot_cfg_w1 = resume_json(
        &url,
        "shop",
        "app",
        "work",
        &rot_w1,
        WORKER_SECRET,
        false,
        false,
        false,
    )
    .replace(r#""host": true"#, r#""host": true, "name": "rot-w1""#);
    let r_w1 = call_resume(&rot_home, &rot_cfg_w1, None, None, true).unwrap();
    assert_eq!(r_w1.get_text("outcome"), Some("resumed"));
    let rot_ws1 = r_w1.get_text("ws").unwrap().to_owned();

    let rot_cfg_w2 = resume_json(
        &url,
        "shop",
        "app",
        "work",
        &rot_w2,
        rotated_token,
        false,
        false,
        false,
    )
    .replace(r#""host": true"#, r#""host": true, "name": "rot-w2""#);
    let r_err = call_resume(&rot_home, &rot_cfg_w2, None, None, true).unwrap_err();
    assert_eq!(r_err.code, "Conflict", "{r_err:?}");
    assert_eq!(next(&r_err).get_text("phase"), Some("store_probe"));
    assert!(!r_err.message.contains(rotated_token));
    // Saved credentials on disk remain on WORKER_SECRET and W1 stays healthy.
    let rot_resolved_home = layerfs_api::home::root::home(Some(&rot_home)).unwrap();
    let saved_login = layerfs_store::backend::cloudflare::login::read(&rot_resolved_home, "shop")
        .unwrap()
        .unwrap();
    assert_eq!(
        saved_login.worker_token(),
        WORKER_SECRET,
        "disk login must not rotate underneath live sibling daemon"
    );
    assert_eq!(
        hex_sha256(&std::fs::read(rot_w1.join("hello.txt")).unwrap()),
        updated_hash
    );

    // Unmount W1 (idle daemon may still be alive); rotating on W3 stops idle daemon and applies rotated token.
    layerfs_api::call(
        Some(&rot_home),
        "workspace.unmount",
        SdkValue::map([
            ("workspace", SdkValue::text(&rot_ws1)),
            ("caller", SdkValue::text("resume-test")),
        ]),
        &mut |_| {},
    )
    .unwrap();
    let rot_cfg_w3 = resume_json(
        &url,
        "shop",
        "app",
        "work",
        &rot_w3,
        rotated_token,
        false,
        false,
        false,
    )
    .replace(r#""host": true"#, r#""host": true, "name": "rot-w3""#);
    let r_w3 = call_resume(&rot_home, &rot_cfg_w3, None, None, true).unwrap();
    assert_eq!(r_w3.get_text("outcome"), Some("resumed"));
    assert_eq!(
        hex_sha256(&std::fs::read(rot_w3.join("hello.txt")).unwrap()),
        updated_hash
    );
    let saved_login_after =
        layerfs_store::backend::cloudflare::login::read(&rot_resolved_home, "shop")
            .unwrap()
            .unwrap();
    assert_eq!(saved_login_after.worker_token(), rotated_token);
    layerfs_api::call(
        Some(&rot_home),
        "workspace.unmount",
        SdkValue::map([
            ("workspace", SdkValue::text(r_w3.get_text("ws").unwrap())),
            ("caller", SdkValue::text("resume-test")),
        ]),
        &mut |_| {},
    )
    .unwrap();

    // Step 10: Two separate cold homes racing `project.init` + `branch.fork` concurrently
    // against a fresh remote Store (no shared per-home lock -> `NameTaken` convergence).
    let xh_mock = MockCloudflare::start(WORKER_SECRET);
    let xh_url = xh_mock.store_url("shop", "layerfs-packs", "p-xhome");
    let xh_init_home = tempdir("xhome-init");
    let _xh_init_clean = CleanupHome(xh_init_home.clone());
    let xh_init_mnt = xh_init_home.join("mnt");
    let xh_init_cfg = resume_json(
        &xh_url,
        "shop",
        "app",
        "work",
        &xh_init_mnt,
        WORKER_SECRET,
        true,
        false,
        false,
    );
    let xh_init_res = call_resume(&xh_init_home, &xh_init_cfg, None, None, true).unwrap();
    assert_eq!(xh_init_res.get_text("outcome"), Some("missing"));
    assert_eq!(xh_init_res.get_text("missing"), Some("project"));

    let xh_a = tempdir("xhome-a");
    let xh_b = tempdir("xhome-b");
    let _xh_a_clean = CleanupHome(xh_a.clone());
    let _xh_b_clean = CleanupHome(xh_b.clone());
    let xm_a = xh_a.join("mnt");
    let xm_b = xh_b.join("mnt");
    let xcfg_a = resume_json(
        &xh_url,
        "shop",
        "app",
        "work",
        &xm_a,
        WORKER_SECRET,
        false,
        true,
        true,
    );
    let xcfg_b = resume_json(
        &xh_url,
        "shop",
        "app",
        "work",
        &xm_b,
        WORKER_SECRET,
        false,
        true,
        true,
    );
    let xh_barrier = Arc::new(Barrier::new(2));
    let (xha, xhb) = (xh_a.clone(), xh_b.clone());
    let (xba, xbb) = (Arc::clone(&xh_barrier), Arc::clone(&xh_barrier));
    let xt_a = std::thread::spawn(move || {
        xba.wait();
        call_resume(&xha, &xcfg_a, None, None, true)
    });
    let xt_b = std::thread::spawn(move || {
        xbb.wait();
        call_resume(&xhb, &xcfg_b, None, None, true)
    });
    let xres_a = xt_a.join().unwrap().unwrap();
    let xres_b = xt_b.join().unwrap().unwrap();
    assert_eq!(xres_a.get_text("outcome"), Some("resumed"));
    assert_eq!(xres_b.get_text("outcome"), Some("resumed"));
    assert_eq!(xres_a.get_text("base_layer"), xres_b.get_text("base_layer"));
    for (xh, xres) in [(&xh_a, &xres_a), (&xh_b, &xres_b)] {
        layerfs_api::call(
            Some(xh),
            "workspace.unmount",
            SdkValue::map([
                ("workspace", SdkValue::text(xres.get_text("ws").unwrap())),
                ("caller", SdkValue::text("resume-test")),
            ]),
            &mut |_| {},
        )
        .unwrap();
    }
}

fn cli_binary() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    let target_debug = exe.parent()?.parent()?;
    let cli = target_debug.join("layerfs");
    cli.is_file().then_some(cli)
}

fn hex_sha256(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(digest.len() * 2);
    for b in digest {
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}
