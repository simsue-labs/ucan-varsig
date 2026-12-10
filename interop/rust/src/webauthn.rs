//! The WebAuthn half of the interop suite, in Rust.
//!
//! A passkey assertion signs `authenticatorData || SHA-256(clientDataJSON)`, and the only
//! thing tying that signature to a UCAN is the `challenge` field, which must be the
//! base64url of the envelope's EIP-712 digest. This checks the four WebAuthn vectors with
//! p256, so the passkey path is verified by a second implementation exactly like the
//! EIP-712 path is — including the reason each rejection is made, because two
//! implementations agree only when they reject for the same stated reason.

use base64::Engine;
use p256::ecdsa::signature::hazmat::PrehashVerifier;
use p256::ecdsa::{Signature, VerifyingKey};
use p256::EncodedPoint;
use serde_json::Value;
use sha2::{Digest, Sha256};

fn b64url(s: &str) -> Result<Vec<u8>, String> {
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(s.trim_end_matches('='))
        .map_err(|e| format!("not base64url: {}", e))
}

fn public_key(jwk: &Value) -> Result<VerifyingKey, String> {
    let kty = jwk["kty"].as_str().unwrap_or("");
    let crv = jwk["crv"].as_str().unwrap_or("");
    if kty != "EC" || crv != "P-256" {
        return Err(format!("this consumer only knows EC P-256, got {}/{}", kty, crv));
    }
    let x = b64url(jwk["x"].as_str().unwrap_or(""))?;
    let y = b64url(jwk["y"].as_str().unwrap_or(""))?;
    if x.len() != 32 || y.len() != 32 {
        return Err("P-256 coordinates are 32 bytes each".into());
    }
    let point = EncodedPoint::from_affine_coordinates(
        p256::FieldBytes::from_slice(&x),
        p256::FieldBytes::from_slice(&y),
        false,
    );
    VerifyingKey::from_encoded_point(&point).map_err(|e| format!("public key: {}", e))
}

fn check_assertion(key: &VerifyingKey, v: &Value) -> Result<(), String> {
    let client_data = v["clientData"].as_str().ok_or("no clientData")?;
    let parsed: Value = serde_json::from_str(client_data)
        .map_err(|_| "clientDataJSON is not JSON".to_string())?;
    let ceremony = parsed["type"].as_str().unwrap_or("");
    if ceremony != "webauthn.get" {
        return Err(format!("unexpected ceremony {}", ceremony));
    }
    let challenge = b64url(parsed["challenge"].as_str().unwrap_or(""))
        .map_err(|_| "challenge is not a 256-bit digest".to_string())?;
    if challenge.len() != 32 {
        return Err("challenge is not a 256-bit digest".into());
    }

    let auth = b64url(v["authenticatorData"].as_str().unwrap_or(""))
        .map_err(|_| "authenticatorData is not base64url".to_string())?;
    let sig = b64url(v["signature"].as_str().unwrap_or(""))
        .map_err(|_| "signature is not base64url".to_string())?;

    let client_hash = Sha256::digest(client_data.as_bytes());
    let mut signed = auth.clone();
    signed.extend_from_slice(&client_hash);
    let digest = Sha256::digest(&signed);

    let signature = Signature::from_der(&sig).map_err(|_| "signature does not verify".to_string())?;
    key.verify_prehash(&digest, &signature)
        .map_err(|_| "signature does not verify".to_string())?;

    let want = v["digest"].as_str().unwrap_or("").trim_start_matches("0x");
    let want = (0..want.len() / 2)
        .map(|i| u8::from_str_radix(&want[i * 2..i * 2 + 2], 16).unwrap_or(0))
        .collect::<Vec<u8>>();
    if want != challenge {
        return Err("challenge does not match this delegation".into());
    }
    Ok(())
}

pub fn run(path: &str) -> i32 {
    let raw = match std::fs::read_to_string(path) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("{}: {}", path, e);
            return 2;
        }
    };
    let data: Value = serde_json::from_str(&raw).expect("webauthn.json is not JSON");
    let key = match public_key(&data["publicKeyJwk"]) {
        Ok(k) => k,
        Err(e) => {
            eprintln!("{}", e);
            return 2;
        }
    };
    let vectors = data["vectors"].as_array().expect("no vectors array");

    let mut failed = 0;
    for v in vectors {
        let name = v["name"].as_str().unwrap_or("?");
        let expect = v["expect"].as_str().unwrap_or("");
        match check_assertion(&key, v) {
            Ok(()) if expect == "ok" => {
                println!("ok   {:<36} passkey assertion verifies against the envelope's digest", name)
            }
            Ok(()) => {
                failed += 1;
                println!("FAIL {:<36} expected rejection {:?}, accepted", name, expect);
            }
            Err(reason) if expect != "ok" && reason == expect => {
                println!("ok   {:<36} rejected: {}", name, reason)
            }
            Err(reason) => {
                failed += 1;
                println!(
                    "FAIL {:<36} expected {:?}, got {:?}",
                    name, expect, reason
                );
            }
        }
    }
    if failed > 0 {
        println!("{} of {} WebAuthn vectors failed", failed, vectors.len());
        return 1;
    }
    println!(
        "all {} WebAuthn vectors ok (P-256 assertion checked with p256)",
        vectors.len()
    );
    0
}
