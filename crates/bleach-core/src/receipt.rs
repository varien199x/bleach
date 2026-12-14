use crate::{BleachError, FileFormat, ScrubOptions, fill_csprng, sha256_hex};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::collections::BTreeMap;

pub const RECEIPT_SCHEMA_V2: &str = "bleach.receipt.v2";
pub const BATCH_RECEIPT_SCHEMA_V2: &str = "bleach.batch-receipt.v2";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReceiptSignature {
    pub alg: String,
    pub key_id: String,
    pub public_key_b64: String,
    pub key_mode: String,
    pub sig: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReceiptPayload {
    pub schema: String,
    pub tool: String,
    pub tool_version: String,
    pub build_commit: String,
    pub input_format: FileFormat,
    pub output_format: FileFormat,
    pub input_bytes: usize,
    pub output_bytes: usize,
    pub input_sha256: String,
    pub output_sha256: String,
    pub detected_findings: usize,
    pub removed_findings: usize,
    pub surviving_findings: usize,
    pub total_post_scrub_findings: usize,
    pub verified_clean: bool,
    pub options: ScrubOptions,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub output_filename: Option<String>,
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScrubReceipt {
    #[serde(flatten)]
    pub payload: ReceiptPayload,
    pub signature: ReceiptSignature,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SkippedEntry {
    pub basename: String,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BatchReceiptBundle {
    pub schema: String,
    pub tool: String,
    pub tool_version: String,
    pub build_commit: String,
    pub receipts: Vec<ScrubReceipt>,
    pub skipped_entries: Vec<SkippedEntry>,
    pub receipts_manifest_sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReceiptVerification {
    pub valid: bool,
    pub key_id: String,
    pub key_mode: String,
    pub schema: String,
    pub canonical_sha256: String,
    pub reason: String,
}

pub fn build_commit_str() -> String {
    option_env!("VERGEN_GIT_SHA")
        .unwrap_or(env!("CARGO_PKG_VERSION"))
        .to_string()
}

/// Recursively sort JSON object keys so canonical serialization is 100% deterministic
/// (sorted keys, compact, zero whitespace).
fn canonicalize_value(val: Value) -> Value {
    match val {
        Value::Object(map) => {
            let sorted: BTreeMap<String, Value> = map
                .into_iter()
                .map(|(k, v)| (k, canonicalize_value(v)))
                .collect();
            let mut out = Map::new();
            for (k, v) in sorted {
                out.insert(k, v);
            }
            Value::Object(out)
        }
        Value::Array(arr) => Value::Array(arr.into_iter().map(canonicalize_value).collect()),
        other => other,
    }
}

pub fn canonical_payload_bytes(payload: &ReceiptPayload) -> Result<Vec<u8>, BleachError> {
    let v = serde_json::to_value(payload)
        .map_err(|e| BleachError::EncodeError(format!("receipt canonicalize: {e}")))?;
    let canon = canonicalize_value(v);
    serde_json::to_vec(&canon)
        .map_err(|e| BleachError::EncodeError(format!("receipt serialize: {e}")))
}

/// Parse a 32-byte Ed25519 secret key seed from raw 32 bytes, 64-char hex, or base64 text.
pub fn parse_ed25519_secret_key(raw: &[u8]) -> Result<[u8; 32], BleachError> {
    if raw.len() == 32 {
        let mut out = [0u8; 32];
        out.copy_from_slice(raw);
        return Ok(out);
    }
    let text = std::str::from_utf8(raw)
        .map_err(|_| BleachError::MalformedContainer("receipt key must be 32 raw bytes, 64-char hex, or base64".to_string()))?
        .trim();
    if text.len() == 64
        && let Ok(bytes) = hex::decode(text)
        && bytes.len() == 32
    {
        let mut out = [0u8; 32];
        out.copy_from_slice(&bytes);
        return Ok(out);
    }
    if let Ok(bytes) = BASE64.decode(text)
        && bytes.len() == 32
    {
        let mut out = [0u8; 32];
        out.copy_from_slice(&bytes);
        return Ok(out);
    }
    Err(BleachError::MalformedContainer(
        "receipt key must decode to exactly 32 Ed25519 seed bytes".to_string(),
    ))
}

/// Sign a `ReceiptPayload` using Ed25519. If `secret_key` is `None`, generates an ephemeral keypair
/// via fail-closed `fill_csprng` and marks `key_mode = "ephemeral"` (proves integrity since signing, not identity).
pub fn sign_receipt(
    payload: ReceiptPayload,
    secret_key: Option<[u8; 32]>,
) -> Result<ScrubReceipt, BleachError> {
    let (seed, key_mode) = match secret_key {
        Some(s) => (s, "configured".to_string()),
        None => {
            let mut s = [0u8; 32];
            fill_csprng(&mut s)?;
            (s, "ephemeral".to_string())
        }
    };

    let signing_key = SigningKey::from_bytes(&seed);
    let verifying_key = signing_key.verifying_key();
    let pk_bytes = verifying_key.to_bytes();
    let key_id = hex::encode(&pk_bytes[..8]);
    let public_key_b64 = BASE64.encode(pk_bytes);

    let canonical = canonical_payload_bytes(&payload)?;
    let signature: Signature = signing_key.sign(&canonical);

    Ok(ScrubReceipt {
        payload,
        signature: ReceiptSignature {
            alg: "Ed25519".to_string(),
            key_id,
            public_key_b64,
            key_mode,
            sig: BASE64.encode(signature.to_bytes()),
        },
    })
}

/// Verify a `bleach.receipt.v2` JSON string against its embedded (or caller-pinned) Ed25519 public key.
pub fn verify_receipt_json(
    receipt_json: &str,
    expected_pubkey_b64: Option<&str>,
) -> ReceiptVerification {
    let fail = |reason: String| ReceiptVerification {
        valid: false,
        key_id: String::new(),
        key_mode: String::new(),
        schema: String::new(),
        canonical_sha256: String::new(),
        reason,
    };

    let parsed: Value = match serde_json::from_str(receipt_json) {
        Ok(v) => v,
        Err(e) => return fail(format!("invalid receipt JSON: {e}")),
    };
    let Some(mut obj) = parsed.as_object().cloned() else {
        return fail("receipt root must be a JSON object".to_string());
    };
    let schema = obj
        .get("schema")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    if schema != RECEIPT_SCHEMA_V2 {
        return fail(format!(
            "unsupported receipt schema '{schema}' (expected '{RECEIPT_SCHEMA_V2}')"
        ));
    }
    let Some(sig_val) = obj.remove("signature") else {
        return fail("receipt missing 'signature' block".to_string());
    };
    let sig_obj: ReceiptSignature = match serde_json::from_value(sig_val) {
        Ok(s) => s,
        Err(e) => return fail(format!("malformed signature block: {e}")),
    };
    if sig_obj.alg != "Ed25519" {
        return fail(format!("unsupported signature algorithm '{}'", sig_obj.alg));
    }

    if let Some(expected_pk) = expected_pubkey_b64
        && expected_pk.trim() != sig_obj.public_key_b64
    {
        return fail("embedded public_key_b64 does not match expected pinned public key".to_string());
    }

    let pk_vec = match BASE64.decode(&sig_obj.public_key_b64) {
        Ok(b) if b.len() == 32 => b,
        _ => return fail("invalid base64 Ed25519 public_key_b64 (must be 32 bytes)".to_string()),
    };
    let mut pk_arr = [0u8; 32];
    pk_arr.copy_from_slice(&pk_vec);

    let derived_key_id = hex::encode(&pk_arr[..8]);
    if sig_obj.key_id != derived_key_id {
        return fail(format!(
            "key_id mismatch: receipt claims '{}', public key prefix is '{derived_key_id}'",
            sig_obj.key_id
        ));
    }

    let verifying_key = match VerifyingKey::from_bytes(&pk_arr) {
        Ok(k) => k,
        Err(e) => return fail(format!("invalid Ed25519 public key: {e}")),
    };

    let sig_vec = match BASE64.decode(&sig_obj.sig) {
        Ok(b) if b.len() == 64 => b,
        _ => return fail("invalid base64 Ed25519 signature (must be 64 bytes)".to_string()),
    };
    let mut sig_arr = [0u8; 64];
    sig_arr.copy_from_slice(&sig_vec);
    let signature = Signature::from_bytes(&sig_arr);

    let canonical_val = canonicalize_value(Value::Object(obj));
    let canonical_bytes = match serde_json::to_vec(&canonical_val) {
        Ok(b) => b,
        Err(e) => return fail(format!("canonicalization error: {e}")),
    };
    let canonical_sha256 = sha256_hex(&canonical_bytes);

    match verifying_key.verify(&canonical_bytes, &signature) {
        Ok(()) => ReceiptVerification {
            valid: true,
            key_id: sig_obj.key_id,
            key_mode: sig_obj.key_mode,
            schema,
            canonical_sha256,
            reason: "Ed25519 signature verified over canonical receipt bytes".to_string(),
        },
        Err(_) => ReceiptVerification {
            valid: false,
            key_id: sig_obj.key_id,
            key_mode: sig_obj.key_mode,
            schema,
            canonical_sha256,
            reason: "Ed25519 signature mismatch (canonical receipt bytes were modified or forged)"
                .to_string(),
        },
    }
}

/// Compute `receipts_manifest_sha256` covering every receipt in a batch in deterministic order.
pub fn compute_batch_manifest_sha256(receipts: &[ScrubReceipt]) -> Result<String, BleachError> {
    let mut lines = String::new();
    for r in receipts {
        let v = serde_json::to_value(r)
            .map_err(|e| BleachError::EncodeError(format!("batch manifest serialize: {e}")))?;
        let canon = serde_json::to_vec(&canonicalize_value(v))
            .map_err(|e| BleachError::EncodeError(format!("batch manifest bytes: {e}")))?;
        lines.push_str(&sha256_hex(&canon));
        lines.push('\n');
    }
    Ok(sha256_hex(lines.as_bytes()))
}
