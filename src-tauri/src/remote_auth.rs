//! Remote tool-call authentication: per-device Ed25519 signing.
//! No local click: a paired device signs (tool, args, nonce, expiry);
//! the laptop verifies signature + expiry + single-use nonce, else rejects.
//! The legacy `approved_by_user` boolean alone never authorizes.
use std::collections::HashSet;
use std::sync::{Mutex, OnceLock};

use ed25519_dalek::{Signature, Verifier, VerifyingKey};

static SEEN_NONCES: OnceLock<Mutex<HashSet<String>>> = OnceLock::new();

pub fn remote_signing_payload(tool: &str, args_json: &str, nonce: &str, expiry_ms: u64) -> Vec<u8> {
  format!("maam-remote-v1\0{tool}\0{args_json}\0{nonce}\0{expiry_ms}").into_bytes()
}

/// Verify a signed remote request. Returns true only for a valid signature
/// from `public_key`, unexpired, with a nonce never seen before.
pub fn verify_remote_request(
  public_key: &[u8; 32],
  tool: &str,
  args_json: &str,
  nonce: &str,
  expiry_ms: u64,
  now_ms: u64,
  signature: &[u8; 64],
) -> bool {
  if now_ms > expiry_ms || nonce.is_empty() {
    return false;
  }
  let Ok(key) = VerifyingKey::from_bytes(public_key) else { return false };
  let sig = Signature::from_bytes(signature);
  if key.verify(&remote_signing_payload(tool, args_json, nonce, expiry_ms), &sig).is_err() {
    return false;
  }
  let seen = SEEN_NONCES.get_or_init(|| Mutex::new(HashSet::new()));
  match seen.lock() {
    Ok(mut set) => set.insert(nonce.to_string()),
    Err(_) => false,
  }
}

#[cfg(test)]
mod tests {
  use super::*;
  use ed25519_dalek::{Signer, SigningKey};

  #[test]
  fn fork_remote_signing_accepts_valid_rejects_forged_expired_replay() {
    let signing = SigningKey::from_bytes(&[7u8; 32]);
    let public = signing.verifying_key().to_bytes();
    let payload = remote_signing_payload("desktop_screenshot", "{}", "nonce-1", 1_000);
    let sig = signing.sign(&payload).to_bytes();
    assert!(verify_remote_request(&public, "desktop_screenshot", "{}", "nonce-1", 1_000, 500, &sig));
    // replay same nonce
    assert!(!verify_remote_request(&public, "desktop_screenshot", "{}", "nonce-1", 1_000, 500, &sig));
    // forged: different tool than signed
    assert!(!verify_remote_request(&public, "desktop_shell", "{}", "nonce-2", 1_000, 500, &sig));
    // expired
    let payload2 = remote_signing_payload("desktop_screenshot", "{}", "nonce-3", 1_000);
    let sig2 = signing.sign(&payload2).to_bytes();
    assert!(!verify_remote_request(&public, "desktop_screenshot", "{}", "nonce-3", 1_000, 2_000, &sig2));
  }
}
