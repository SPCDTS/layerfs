//! Single-call Workspace recovery (`workspace.resume`): validates configuration,
//! cleans up stale state under a bounded per-target lock, verifies or
//! initializes Store/project/branch only when explicitly permitted, mounts,
//! and verifies daemon, kernel mount, binding, and lease.
pub mod config;
mod inspect;
mod run;
mod steps;

pub use config::{CreateIfMissing, ResumeConfig};
pub use run::{resume, ResumeRequest};
