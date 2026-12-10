//! The authorisation half in Rust: do the decisions match the reference, and for the same
//! stated reasons?
//!
//! The EIP-712 digest half lives in `main.rs`; this module takes the same vectors and runs
//! the rules a verifier applies — expiry and its boundary, a delegation that starts in the
//! future, escalation, attenuation on a two-link chain, the invocation's own window,
//! audience, proof linkage and caveat narrowing. It reports the reference implementation's
//! reason strings, because a rejection for the wrong reason is still a wrong verifier.

use k256::ecdsa::{RecoveryId, Signature, VerifyingKey};
use serde_json::{json, Map, Value};
use sha3::{Digest, Keccak256};

use crate::{domain_separator, hash_struct};

fn keccak(bytes: &[u8]) -> Vec<u8> {
    Keccak256::digest(bytes).to_vec()
}

fn hex_of(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{:02x}", b)).collect()
}

fn unhex(s: &str) -> Result<Vec<u8>, String> {
    let raw = s.trim_start_matches("0x");
    if raw.len() % 2 != 0 {
        return Err("odd-length hex".into());
    }
    (0..raw.len() / 2)
        .map(|i| u8::from_str_radix(&raw[i * 2..i * 2 + 2], 16).map_err(|e| e.to_string()))
        .collect()
}

/// The preimage the codec hashes: keys sorted, no whitespace, numbers as written.
/// `serde_json`'s Map is ordered, so `to_string` is already canonical for these values.
fn canonical_json(v: &Value) -> Result<Vec<u8>, String> {
    match v {
        Value::Number(n) => {
            let text = n.to_string();
            if text.contains('e') || text.contains('E') {
                return Err(format!("number {} cannot be written without an exponent", text));
            }
            Ok(text.into_bytes())
        }
        _ => serde_json::to_string(v)
            .map(|s| s.into_bytes())
            .map_err(|e| e.to_string()),
    }
}

fn caveat_hash(v: Value) -> Result<String, String> {
    Ok(format!("0x{}", hex_of(&keccak(&canonical_json(&v)?))))
}

/// A UCAN payload as the EIP-712 struct: caveats and arguments become their canonical hashes.
fn struct_from_payload(kind: &str, payload: &Map<String, Value>) -> Result<Value, String> {
    let mut out = payload.clone();
    match kind {
        "Delegation" => {
            let att = payload
                .get("att")
                .and_then(|v| v.as_array())
                .cloned()
                .unwrap_or_default();
            let mut hashed = Vec::new();
            for cap in att {
                let mut c = cap.as_object().cloned().unwrap_or_default();
                let nb = c.get("nb").cloned().unwrap_or(Value::Null);
                c.insert("nb".into(), Value::String(caveat_hash(nb)?));
                hashed.push(Value::Object(c));
            }
            out.insert("att".into(), Value::Array(hashed));
        }
        "Invocation" => {
            let mut cap = payload
                .get("cap")
                .and_then(|v| v.as_object())
                .cloned()
                .ok_or("no cap")?;
            let nb = cap.get("nb").cloned().unwrap_or(Value::Null);
            cap.insert("nb".into(), Value::String(caveat_hash(nb)?));
            out.insert("cap".into(), Value::Object(cap));
            let args = payload.get("args").cloned().unwrap_or(Value::Null);
            out.insert("args".into(), Value::String(caveat_hash(args)?));
        }
        _ => {}
    }
    Ok(Value::Object(out))
}

fn typed_digest(kind: &str, payload: &Map<String, Value>, domain: &Value, types: &Value) -> Result<Vec<u8>, String> {
    let msg = struct_from_payload(kind, payload)?;
    let sep = domain_separator(domain)?;
    let body = hash_struct(types, kind, &msg)?;
    let mut preimage = vec![0x19, 0x01];
    preimage.extend_from_slice(&sep);
    preimage.extend_from_slice(&body);
    Ok(keccak(&preimage))
}

fn signer_of(kind: &str, payload: &Map<String, Value>, sig: &str, domain: &Value, types: &Value) -> Result<String, String> {
    let digest = typed_digest(kind, payload, domain, types)?;
    let sig = unhex(sig)?;
    if sig.len() != 65 {
        return Err("signature is not 65 bytes".into());
    }
    let v = if sig[64] >= 27 { sig[64] - 27 } else { sig[64] };
    let recid = RecoveryId::from_byte(v).ok_or("bad recovery id")?;
    let s = Signature::from_slice(&sig[..64]).map_err(|e| e.to_string())?;
    let key = VerifyingKey::recover_from_prehash(&digest, &s, recid).map_err(|e| e.to_string())?;
    let point = key.to_encoded_point(false);
    let addr = keccak(&point.as_bytes()[1..]);
    Ok(format!("0x{}", hex_of(&addr[12..])))
}

fn address_of(did: &str) -> String {
    did.rsplit(':').next().unwrap_or("").to_lowercase()
}

fn as_num(v: &Value) -> i64 {
    v.as_i64().or_else(|| v.as_f64().map(|f| f as i64)).unwrap_or(0)
}

fn match_action(parent: &str, child: &str) -> bool {
    parent == child
        || (parent.ends_with('*') && child.starts_with(parent.trim_end_matches('*')))
}

fn caveat_subset(parent: &Value, child: &Value) -> bool {
    let (pm, cm) = match (parent.as_object(), child.as_object()) {
        (Some(p), Some(c)) => (p, c),
        (None, None) => return true,
        _ => return false,
    };
    for (key, cv) in cm {
        let pv = match pm.get(key) {
            Some(v) => v,
            None => return false,
        };
        let numeric = key.starts_with("max")
            || key.starts_with("limit")
            || key == "until"
            || key.ends_with("At");
        if numeric {
            if as_num(cv) > as_num(pv) {
                return false;
            }
            continue;
        }
        if key.ends_with("Allow") || key.ends_with("Allowlist") {
            let ca = match cv.as_array() {
                Some(a) => a,
                None => return false,
            };
            let pa = match pv.as_array() {
                Some(a) => a,
                None => return false,
            };
            for item in ca {
                if !pa.iter().any(|p| p == item) {
                    return false;
                }
            }
            continue;
        }
        if cv.is_boolean() {
            if cv != pv {
                return false;
            }
            continue;
        }
        if canonical_json(cv).ok() != canonical_json(pv).ok() {
            return false;
        }
    }
    true
}

fn capability_covers(parent: &Map<String, Value>, child: &Map<String, Value>) -> bool {
    if !match_action(
        parent.get("with").and_then(|v| v.as_str()).unwrap_or(""),
        child.get("with").and_then(|v| v.as_str()).unwrap_or(""),
    ) {
        return false;
    }
    if !match_action(
        parent.get("can").and_then(|v| v.as_str()).unwrap_or(""),
        child.get("can").and_then(|v| v.as_str()).unwrap_or(""),
    ) {
        return false;
    }
    caveat_subset(
        parent.get("nb").unwrap_or(&Value::Null),
        child.get("nb").unwrap_or(&Value::Null),
    )
}

fn proof_has(list: &Value, digest: &[u8]) -> bool {
    let want = format!("0x{}", hex_of(digest));
    list.as_array()
        .map(|a| {
            a.iter().any(|p| {
                p.as_str()
                    .map(|s| s.eq_ignore_ascii_case(&want))
                    .unwrap_or(false)
            })
        })
        .unwrap_or(false)
}

fn payload_of(e: &Value) -> &Map<String, Value> {
    e.get("payload").and_then(|v| v.as_object()).expect("no payload")
}

fn sig_of(e: &Value) -> &str {
    e.get("sig").and_then(|v| v.as_str()).unwrap_or("")
}

fn validate_chain(chain: &[Value], now: i64, domain: &Value, types: &Value) -> Result<Value, String> {
    if chain.is_empty() {
        return Err("empty delegation chain".into());
    }
    for env in chain {
        let p = payload_of(env);
        let signer = signer_of("Delegation", p, sig_of(env), domain, types)
            .map_err(|_| "delegation signature does not match iss".to_string())?;
        if signer != address_of(p.get("iss").and_then(|v| v.as_str()).unwrap_or("")) {
            return Err("delegation signature does not match iss".into());
        }
        if as_num(p.get("exp").unwrap_or(&Value::Null)) <= now {
            return Err(format!(
                "delegation {} expired at {}",
                p.get("nnc").and_then(|v| v.as_str()).unwrap_or(""),
                as_num(p.get("exp").unwrap_or(&Value::Null))
            ));
        }
        if let Some(nbf) = p.get("nbf") {
            if as_num(nbf) > now {
                return Err(format!(
                    "delegation {} not valid before {}",
                    p.get("nnc").and_then(|v| v.as_str()).unwrap_or(""),
                    as_num(nbf)
                ));
            }
        }
    }
    for i in 1..chain.len() {
        let parent = payload_of(&chain[i - 1]);
        let child = payload_of(&chain[i]);
        if address_of(child.get("iss").and_then(|v| v.as_str()).unwrap_or(""))
            != address_of(parent.get("aud").and_then(|v| v.as_str()).unwrap_or(""))
        {
            return Err("delegation chain is not linked: child issuer is not the parent audience".into());
        }
        let parent_digest = typed_digest("Delegation", parent, domain, types)?;
        if !proof_has(child.get("prf").unwrap_or(&Value::Null), &parent_digest) {
            return Err("child delegation does not name its parent proof".into());
        }
        if as_num(child.get("exp").unwrap_or(&Value::Null))
            > as_num(parent.get("exp").unwrap_or(&Value::Null))
        {
            return Err("child delegation outlives its parent".into());
        }
        if as_num(child.get("nbf").unwrap_or(&Value::Null))
            < as_num(parent.get("nbf").unwrap_or(&Value::Null))
        {
            return Err("child delegation starts before its parent".into());
        }
        let parent_caps = parent.get("att").and_then(|v| v.as_array()).cloned().unwrap_or_default();
        for cap in child.get("att").and_then(|v| v.as_array()).cloned().unwrap_or_default() {
            let cm = cap.as_object().cloned().unwrap_or_default();
            let covered = parent_caps.iter().any(|p| {
                capability_covers(&p.as_object().cloned().unwrap_or_default(), &cm)
            });
            if !covered {
                return Err(format!(
                    "delegation escalated capability {} on {}",
                    cm.get("can").and_then(|v| v.as_str()).unwrap_or(""),
                    cm.get("with").and_then(|v| v.as_str()).unwrap_or("")
                ));
            }
        }
    }
    Ok(chain[chain.len() - 1].clone())
}

fn validate_invocation(
    inv: &Value,
    chain: &[Value],
    audience: &str,
    now: i64,
    d_domain: &Value,
    d_types: &Value,
    i_domain: &Value,
    i_types: &Value,
) -> Result<(), String> {
    let leaf_env = validate_chain(chain, now, d_domain, d_types)?;
    let leaf = payload_of(&leaf_env);
    let p = payload_of(inv);
    let signer = signer_of("Invocation", p, sig_of(inv), i_domain, i_types)
        .map_err(|_| "signature does not match".to_string())?;
    if signer != address_of(p.get("iss").and_then(|v| v.as_str()).unwrap_or("")) {
        return Err("signature does not match".into());
    }
    if address_of(p.get("iss").and_then(|v| v.as_str()).unwrap_or(""))
        != address_of(leaf.get("aud").and_then(|v| v.as_str()).unwrap_or(""))
    {
        return Err("invocation issuer is not the audience of its delegation".into());
    }
    if !audience.is_empty()
        && address_of(p.get("aud").and_then(|v| v.as_str()).unwrap_or("")) != address_of(audience)
    {
        return Err("invocation is addressed to a different service".into());
    }
    if as_num(p.get("exp").unwrap_or(&Value::Null)) <= now {
        return Err("invocation expired".into());
    }
    if let Some(nbf) = p.get("nbf") {
        if as_num(nbf) > now {
            return Err(format!("invocation not valid before {}", as_num(nbf)));
        }
    }
    if as_num(p.get("exp").unwrap_or(&Value::Null))
        > as_num(leaf.get("exp").unwrap_or(&Value::Null))
    {
        return Err("invocation outlives the delegation it names".into());
    }
    let leaf_digest = typed_digest("Delegation", leaf, d_domain, d_types)?;
    if !proof_has(p.get("prf").unwrap_or(&Value::Null), &leaf_digest) {
        return Err("invocation does not name the leaf delegation as proof".into());
    }
    let icap = p.get("cap").and_then(|v| v.as_object()).cloned().unwrap_or_default();
    let leaf_caps = leaf.get("att").and_then(|v| v.as_array()).cloned().unwrap_or_default();
    let mut covers = false;
    let mut granted: Vec<Map<String, Value>> = Vec::new();
    for cap in &leaf_caps {
        let cm = cap.as_object().cloned().unwrap_or_default();
        if match_action(
            cm.get("with").and_then(|v| v.as_str()).unwrap_or(""),
            icap.get("with").and_then(|v| v.as_str()).unwrap_or(""),
        ) && match_action(
            cm.get("can").and_then(|v| v.as_str()).unwrap_or(""),
            icap.get("can").and_then(|v| v.as_str()).unwrap_or(""),
        ) {
            granted.push(cm.clone());
        }
        if capability_covers(&cm, &icap) {
            covers = true;
        }
    }
    if !covers {
        return Err(format!(
            "invocation uses a capability the delegation did not grant: {} on {}",
            icap.get("can").and_then(|v| v.as_str()).unwrap_or(""),
            icap.get("with").and_then(|v| v.as_str()).unwrap_or("")
        ));
    }
    for g in &granted {
        if caveat_subset(
            g.get("nb").unwrap_or(&Value::Null),
            icap.get("nb").unwrap_or(&Value::Null),
        ) {
            return Ok(());
        }
    }
    Err("invocation caveats exceed the delegated scope".into())
}

/// `--auth`: compare this implementation's decisions with the ones the vectors state.
pub fn run(data: &Value) -> i32 {
    let now_default = data["now"].as_i64().unwrap_or(0);
    let audience = data["audience"].as_str().unwrap_or("");
    let vectors = data["vectors"].as_array().expect("no vectors");
    let by_name: std::collections::HashMap<&str, &Value> = vectors
        .iter()
        .map(|v| (v["name"].as_str().unwrap_or(""), v))
        .collect();

    let mut failed = 0;
    let mut accepted = 0;
    let mut rejected = 0;
    for v in vectors {
        let name = v["name"].as_str().unwrap_or("?");
        let kind = v["kind"].as_str().unwrap_or("");
        let envelope = json!({"payload": v["messagePlain"], "sig": v["signature"]});

        let now = v["expect"]["now"].as_i64().unwrap_or(now_default);
        let chain_names: Vec<&str> = v["chainNames"]
            .as_array()
            .map(|a| a.iter().filter_map(|x| x.as_str()).collect())
            .unwrap_or_default();

        let decision: Result<(), String> = match kind {
            "Delegation" => {
                let names = if chain_names.is_empty() { vec![name] } else { chain_names };
                match build_chain(&names, &by_name) {
                    Err(e) => Err(e),
                    Ok((chain, first)) => {
                        validate_chain(&chain, now, &first["domain"], &first["types"]).map(|_| ())
                    }
                }
            }
            "Invocation" => {
                let names = if chain_names.is_empty() { vec!["delegation:valid"] } else { chain_names };
                match build_chain(&names, &by_name) {
                    Err(e) => Err(e),
                    Ok((chain, first)) => validate_invocation(
                        &envelope, &chain, audience, now,
                        &first["domain"], &first["types"], &v["domain"], &v["types"],
                    ),
                }
            }
            _ => continue,
        };

        let want_rejected = v["expect"]["chain"] == "rejected" || v["expect"]["invocation"] == "rejected";
        let want_reason = v["expect"]["reason"].as_str().unwrap_or("");
        match (&decision, want_rejected) {
            (Ok(()), false) => {
                accepted += 1;
                println!("ok   {:<32} accepted, as the vector says", name);
            }
            (Err(reason), true)
                if want_reason.is_empty()
                    || reason.to_lowercase().contains(&want_reason.to_lowercase()) =>
            {
                rejected += 1;
                println!("ok   {:<32} rejected: {}", name, reason);
            }
            (Err(reason), true) => {
                failed += 1;
                println!("FAIL {:<32} rejected for {:?}, the vector wants {:?}", name, reason, want_reason);
            }
            (Ok(()), true) => {
                failed += 1;
                println!("FAIL {:<32} accepted; the vector wants a rejection", name);
            }
            (Err(reason), false) => {
                failed += 1;
                println!("FAIL {:<32} rejected ({}); the vector wants acceptance", name, reason);
            }
        }
    }

    if failed > 0 {
        println!("{} decision(s) disagree with the vectors", failed);
        return 1;
    }
    println!(
        "all {} decisions match the vectors ({} accepted, {} rejected, reasons included)",
        accepted + rejected,
        accepted,
        rejected
    );
    0
}

fn build_chain<'a>(
    names: &[&str],
    by_name: &std::collections::HashMap<&str, &'a Value>,
) -> Result<(Vec<Value>, Value), String> {
    let mut chain = Vec::new();
    let mut first = Value::Null;
    for (i, name) in names.iter().enumerate() {
        let v = by_name
            .get(name)
            .ok_or_else(|| format!("vector names an unknown chain member: {}", name))?;
        if i == 0 {
            first = (*v).clone();
        }
        chain.push(json!({"payload": v["messagePlain"], "sig": v["signature"]}));
    }
    Ok((chain, first))
}
