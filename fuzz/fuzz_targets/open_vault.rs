//! Coverage-guided fuzzing of the QVLT v2 parser — the format-validation
//! surface an attacker with file-write access reaches (QVLT2_SPEC.md §4).
//! The manifest MAC means fuzz inputs virtually never open successfully;
//! the value here is that every structural-validation path (bounds, tiling,
//! ordering, grammar) must reject garbage without panicking or over-reading.
//!
//! Run (needs nightly + cargo-fuzz):
//!   cargo +nightly fuzz run open_vault
//! Seed the corpus with a valid file first:
//!   mkdir -p fuzz/corpus/open_vault && cp tests/golden/golden_v2.qvlt fuzz/corpus/open_vault/
#![no_main]

use libfuzzer_sys::fuzz_target;
use secrets_vault::{MasterSecret, VaultReader};
use std::sync::OnceLock;

static MASTER: OnceLock<MasterSecret> = OnceLock::new();

fuzz_target!(|data: &[u8]| {
    // PBKDF2 is deliberately expensive — derive once per process, not per input.
    let m = MASTER.get_or_init(|| MasterSecret::derive("fuzz", &[0u8; 16]));
    if let Ok(r) = VaultReader::open(data.to_vec(), m) {
        for name in r.names().map(String::from).collect::<Vec<_>>() {
            let _ = r.decrypt_one(m, &name);
        }
    }
});
