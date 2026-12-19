//! Pure-Rust WebAssembly core shared with the Cloudflare Store Worker.
//!
//! Exposes a zero-`unsafe` linear-memory ABI over `layerfs-content` and
//! `layerfs-history` so the Worker's Durable Object runs the exact Rust domain
//! derivations, ancestor codecs, place comparisons, and pack/object GC decoders.
#![deny(unsafe_code)]
#![deny(missing_docs)]

pub mod abi;
pub mod ancestors;
pub mod exports;
pub mod identity;
pub mod pack_gc;
pub mod place;

pub use exports::*;
