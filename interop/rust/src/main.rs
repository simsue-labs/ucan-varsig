//! A Rust consumer of the UCAN varsig interop vectors.
//!
//! It shares no code with the JavaScript reference: it rebuilds the EIP-712 type strings
//! from the vector file, recomputes every digest from the typed data, and recovers the
//! signer with k256. Passing means the 32 bytes a wallet signs and the address that comes
//! back are properties of the format, not of one library.
//!
//! Like the Go consumer in `interop/go`, it stops at the boundary the vectors draw:
//! digest and signer are portable facts; expiry, escalation, audience and replay are the
//! verifier's decisions, and this program prints the outcome each vector requires rather
//! than pretending to re-implement a verifier.
//!
//! ```text
//! cargo run --release -- ../../vectors/vectors.json
//! ```

use k256::ecdsa::{RecoveryId, Signature, VerifyingKey};
use serde_json::Value;
use sha3::{Digest, Keccak256};
use std::collections::BTreeSet;

mod verify;
mod webauthn;

fn keccak(bytes: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    out.copy_from_slice(&Keccak256::digest(bytes));
    out
}

/// The EIP-712 type string: the primary struct, then every referenced struct in
/// alphabetical order, each as `Name(type field, ...)` with no spaces.
fn encode_type(types: &Value, primary: &str) -> String {
    let mut seen: BTreeSet<String> = BTreeSet::new();
    fn gather(types: &Value, name: &str, seen: &mut BTreeSet<String>) {
        if !seen.insert(name.to_string()) {
            return;
        }
        if let Some(fields) = types.get(name).and_then(|v| v.as_array()) {
            for f in fields {
                let ty = f["type"].as_str().unwrap_or("");
                let base = ty.trim_end_matches("[]");
                if types.get(base).is_some() {
                    gather(types, base, seen);
                }
            }
        }
    }
    gather(types, primary, &mut seen);

    let deps: Vec<&String> = seen.iter().filter(|n| n.as_str() != primary).collect();
    let mut parts = vec![primary.to_string()];
    parts.extend(deps.into_iter().cloned());

    let mut out = Vec::new();
    for name in parts {
        let mut fs = Vec::new();
        if let Some(fields) = types.get(&name).and_then(|v| v.as_array()) {
            for f in fields {
                fs.push(format!(
                    "{} {}",
                    f["type"].as_str().unwrap_or(""),
                    f["name"].as_str().unwrap_or("")
                ));
            }
        }
        out.push(format!("{}({})", name, fs.join(",")));
    }
    out.join("")
}

fn encode_value(types: &Value, ty: &str, value: &Value) -> Result<Vec<u8>, String> {
    if let Some(base) = ty.strip_suffix("[]") {
        let items = value
            .as_array()
            .ok_or_else(|| format!("expected an array for {}", ty))?;
        let mut body = Vec::new();
        for item in items {
            let mut enc = encode_value(types, base, item)?;
            if base == "string" {
                let s = item.as_str().ok_or("expected a string")?;
                enc = keccak(s.as_bytes()).to_vec();
            }
            body.extend_from_slice(&enc);
        }
        return Ok(keccak(&body).to_vec());
    }
    match ty {
        "string" => {
            let s = value.as_str().ok_or("expected a string")?;
            Ok(keccak(s.as_bytes()).to_vec())
        }
        "bytes32" => {
            let s = value.as_str().ok_or("expected a hex string")?;
            let raw = s.trim_start_matches("0x");
            if raw.len() != 64 {
                return Err(format!("bad bytes32 {:?}", s));
            }
            Ok((0..32)
                .map(|i| u8::from_str_radix(&raw[i * 2..i * 2 + 2], 16).unwrap_or(0))
                .collect())
        }
        t if t.starts_with("uint") || t.starts_with("int") => {
            // JSON numbers and decimal strings both appear; anything not integral is
            // refused rather than truncated.
            let n: u128 = match value {
                Value::Number(n) => n
                    .as_u64()
                    .ok_or_else(|| format!("non-integral number {:?}", n))?
                    as u128,
                Value::String(s) => s.parse().map_err(|_| format!("bad integer {:?}", s))?,
                other => return Err(format!("expected a number, got {:?}", other)),
            };
            let mut word = [0u8; 32];
            word[16..].copy_from_slice(&n.to_be_bytes());
            Ok(word.to_vec())
        }
        _ => {
            if types.get(ty).is_none() {
                return Err(format!("unknown type {}", ty));
            }
            let obj = value
                .as_object()
                .ok_or_else(|| format!("expected an object for {}", ty))?;
            hash_struct(types, ty, &Value::Object(obj.clone()))
        }
    }
}

pub(crate) fn hash_struct(types: &Value, primary: &str, values: &Value) -> Result<Vec<u8>, String> {
    let mut buf = keccak(encode_type(types, primary).as_bytes()).to_vec();
    let fields = types
        .get(primary)
        .and_then(|v| v.as_array())
        .ok_or_else(|| format!("no fields for {}", primary))?;
    for f in fields {
        let name = f["name"].as_str().unwrap_or("");
        let ty = f["type"].as_str().unwrap_or("");
        let value = values.get(name).cloned().unwrap_or(Value::Null);
        buf.extend_from_slice(&encode_value(types, ty, &value)?);
    }
    Ok(keccak(&buf).to_vec())
}

pub(crate) fn domain_separator(domain: &Value) -> Result<Vec<u8>, String> {
    let mut fields = Vec::new();
    for key in ["name", "version", "chainId", "verifyingContract", "salt"] {
        if domain.get(key).is_none() {
            continue;
        }
        let ty = match key {
            "chainId" => "uint256",
            "verifyingContract" => "address",
            "salt" => "bytes32",
            _ => "string",
        };
        fields.push(serde_json::json!({"name": key, "type": ty}));
    }
    let types = serde_json::json!({ "EIP712Domain": fields });
    hash_struct(&types, "EIP712Domain", domain)
}

fn address_of(did: &str) -> String {
    did.rsplit(':').next().unwrap_or("").to_lowercase()
}

fn hex_bytes(s: &str) -> Result<Vec<u8>, String> {
    let raw = s.trim_start_matches("0x");
    if raw.len() % 2 != 0 {
        return Err("odd-length hex".into());
    }
    (0..raw.len() / 2)
        .map(|i| u8::from_str_radix(&raw[i * 2..i * 2 + 2], 16).map_err(|e| e.to_string()))
        .collect()
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    // A second argument runs the WebAuthn vectors instead: a passkey signs the same digest
    // through a different signature scheme, and both must agree with the reference.
    if args.get(2).map(|s| s.as_str()) == Some("--auth") {
        let raw = std::fs::read_to_string(args.get(1).map(|s| s.as_str()).unwrap_or("vectors/vectors.json"))
            .expect("cannot read the vector file");
        let data: Value = serde_json::from_str(&raw).expect("vectors.json is not JSON");
        std::process::exit(verify::run(&data));
    }
    if let Some(wa) = args.get(2) {
        std::process::exit(webauthn::run(wa));
    }
    let path = args
        .get(1)
        .cloned()
        .unwrap_or_else(|| "vectors/vectors.json".to_string());
    let raw = std::fs::read_to_string(&path).unwrap_or_else(|e| {
        eprintln!("{}: {}", path, e);
        std::process::exit(2);
    });
    let data: Value = serde_json::from_str(&raw).expect("vectors.json is not JSON");
    let vectors = data["vectors"].as_array().expect("no vectors array");

    let mut failed = 0;
    for v in vectors {
        let name = v["name"].as_str().unwrap_or("?");
        let mut problems: Vec<String> = Vec::new();

        let sep = match domain_separator(&v["domain"]) {
            Ok(s) => Some(s),
            Err(e) => {
                problems.push(format!("domain: {}", e));
                None
            }
        };

        if let Some(sep) = sep {
            let primary = v["kind"].as_str().unwrap_or("");
            match hash_struct(&v["types"], primary, &v["message"]) {
                Err(e) => problems.push(format!("message: {}", e)),
                Ok(body) => {
                    let mut preimage = vec![0x19, 0x01];
                    preimage.extend_from_slice(&sep);
                    preimage.extend_from_slice(&body);
                    let digest = keccak(&preimage);

                    let want = v["digest"].as_str().unwrap_or("").to_lowercase();
                    let got = format!("0x{}", digest.iter().map(|b| format!("{:02x}", b)).collect::<String>());
                    if got != want {
                        problems.push(format!("digest {} != {}", got, want));
                    }

                    match hex_bytes(v["signature"].as_str().unwrap_or("")) {
                        Err(e) => problems.push(format!("signature: {}", e)),
                        Ok(sig) if sig.len() != 65 => problems.push("signature is not 65 bytes".into()),
                        Ok(sig) => {
                            // ethers writes v as 27/28; k256 recovers with 0/1.
                            let v_byte = if sig[64] >= 27 { sig[64] - 27 } else { sig[64] };
                            let recid = RecoveryId::from_byte(v_byte);
                            match (Signature::from_slice(&sig[..64]), recid) {
                                (Ok(s), Some(id)) => match VerifyingKey::recover_from_prehash(&digest, &s, id) {
                                    Ok(key) => {
                                        let point = key.to_encoded_point(false);
                                        let addr = keccak(&point.as_bytes()[1..]);
                                        let got_addr =
                                            format!("0x{}", addr[12..].iter().map(|b| format!("{:02x}", b)).collect::<String>());
                                        let want_addr = address_of(v["signer"].as_str().unwrap_or(""));
                                        if got_addr != want_addr {
                                            problems.push(format!("signer {} != {}", got_addr, want_addr));
                                        }
                                    }
                                    Err(e) => problems.push(format!("recover: {}", e)),
                                },
                                _ => problems.push("malformed signature".into()),
                            }
                        }
                    }
                }
            }
        }

        if !problems.is_empty() {
            failed += 1;
            println!("FAIL {:<32} {}", name, problems.join("; "));
            continue;
        }

        let mut expect = "accepted".to_string();
        for key in ["chain", "invocation"] {
            if v["expect"][key].as_str() == Some("rejected") {
                expect = "rejected".to_string();
                if let Some(why) = v["expect"]["reason"].as_str() {
                    expect.push_str(&format!(" ({})", why));
                }
            }
        }
        println!(
            "ok   {:<32} digest+signer portable; verifier must {}",
            name, expect
        );
    }

    if failed > 0 {
        println!("{} of {} vectors failed", failed, vectors.len());
        std::process::exit(1);
    }
    println!(
        "all {} vectors ok (digest and signer recomputed in Rust, no shared code with the JS reference)",
        vectors.len()
    );
}
