//! Ignored live probe: the observable structure of a Chutes E2EE *streaming*
//! response, for the upstream streaming discussion. Prints key names and byte
//! counts only — never decrypted content, never credentials.
//!
//! ```text
//! cargo test -p confidential-inference-providers --test chutes_stream_probe -- --ignored --nocapture
//! ```
//! `CHUTES_PROBE_MODEL` overrides the model; `CHUTES_PROBE_INCLUDE_USAGE=0` drops
//! `stream_options.include_usage`.

use base64::Engine;
use chacha20poly1305::{
    aead::{Aead, KeyInit},
    ChaCha20Poly1305, Nonce,
};
use flate2::write::GzEncoder;
use flate2::Compression;
use futures_util::StreamExt;
use hkdf::Hkdf;
use ml_kem::{
    kem::{Decapsulate, Encapsulate, Kem, KeyExport, TryKeyInit},
    MlKem768,
};
use serde_json::{json, Value};
use sha2::Sha256;
use std::collections::BTreeMap;
use std::io::Write;
use std::time::{Duration, Instant};

const KEY_FILE: &str = "/tmp/chutes-api.txt";
const MODELS_URL: &str = "https://llm.chutes.ai/v1/models";
const CONTROL_BASE: &str = "https://api.chutes.ai";
const ML_KEM_768_CIPHERTEXT_BYTES: usize = 1_088;

fn derive_key(shared_secret: &[u8], ciphertext: &[u8], info: &[u8]) -> [u8; 32] {
    let mut key = [0_u8; 32];
    Hkdf::<Sha256>::new(Some(&ciphertext[..16]), shared_secret)
        .expand(info, &mut key)
        .expect("hkdf expansion");
    key
}

fn key_set(value: &Value) -> String {
    let mut keys: Vec<String> = value
        .as_object()
        .map(|object| object.keys().cloned().collect())
        .unwrap_or_default();
    keys.sort();
    keys.join(",")
}

#[tokio::test]
#[ignore]
async fn chutes_stream_structure_probe() {
    let include_usage = std::env::var("CHUTES_PROBE_INCLUDE_USAGE")
        .map(|value| value != "0")
        .unwrap_or(true);
    let model = std::env::var("CHUTES_PROBE_MODEL")
        .unwrap_or_else(|_| "google/gemma-4-31B-turbo-TEE".to_owned());
    let api_key = std::fs::read_to_string(KEY_FILE)
        .expect("key file")
        .trim()
        .to_owned();
    let client = confidential_inference_providers::reqwest_client_builder()
        .build()
        .expect("client");

    let listing: Value = client
        .get(MODELS_URL)
        .bearer_auth(&api_key)
        .send()
        .await
        .expect("models")
        .error_for_status()
        .expect("models status")
        .json()
        .await
        .expect("models json");
    let entry = listing["data"]
        .as_array()
        .expect("data array")
        .iter()
        .find(|candidate| candidate["id"] == json!(model))
        .expect("model listed");
    let chute_id = entry["chute_id"]
        .as_str()
        .filter(|value| !value.trim().is_empty())
        .expect("chute_id");

    let discovery: Value = client
        .get(format!("{CONTROL_BASE}/e2e/instances/{chute_id}"))
        .bearer_auth(&api_key)
        .send()
        .await
        .expect("discover")
        .error_for_status()
        .expect("discover status")
        .json()
        .await
        .expect("discover json");
    let instances = discovery["instances"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    println!(
        "instances={} nonce_expires_in={:?}s",
        instances.len(),
        discovery["nonce_expires_in"]
    );
    let instance = instances
        .iter()
        .find(|candidate| {
            !candidate["instance_id"]
                .as_str()
                .unwrap_or("")
                .trim()
                .is_empty()
                && candidate["nonces"]
                    .as_array()
                    .is_some_and(|nonces| !nonces.is_empty())
                && base64::engine::general_purpose::STANDARD
                    .decode(candidate["e2e_pubkey"].as_str().unwrap_or(""))
                    .is_ok_and(|key| key.len() == 1_184)
        })
        .expect("usable instance");

    // Same request envelope as the SDK adapter (`chutes_live.rs::encrypt_request`).
    let public_key_bytes = base64::engine::general_purpose::STANDARD
        .decode(instance["e2e_pubkey"].as_str().unwrap())
        .expect("pubkey b64");
    let public_key =
        <MlKem768 as Kem>::EncapsulationKey::new_from_slice(&public_key_bytes).expect("pubkey");
    let (request_ciphertext, shared_secret) = public_key.encapsulate();
    let request_key = derive_key(
        shared_secret.as_ref(),
        request_ciphertext.as_ref(),
        b"e2e-req-v1",
    );
    let (response_decapsulation_key, response_public_key) = MlKem768::generate_keypair();
    let mut payload = json!({
        "model": model,
        "messages": [{"role": "user", "content": "Count from 1 to 5, one number per line."}],
        "stream": true,
        "max_tokens": 64,
    });
    if include_usage {
        payload["stream_options"] = json!({"include_usage": true});
    }
    payload["e2e_response_pk"] =
        json!(base64::engine::general_purpose::STANDARD.encode(response_public_key.to_bytes()));
    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder
        .write_all(&serde_json::to_vec(&payload).expect("payload"))
        .expect("gzip");
    let compressed = encoder.finish().expect("gzip finish");
    let mut nonce = [0_u8; 12];
    getrandom::fill(&mut nonce).expect("os randomness");
    let encrypted = ChaCha20Poly1305::new_from_slice(&request_key)
        .expect("request key")
        .encrypt((&nonce).into(), compressed.as_ref())
        .expect("request encryption");
    let mut blob = Vec::new();
    blob.extend_from_slice(request_ciphertext.as_ref());
    blob.extend_from_slice(&nonce);
    blob.extend_from_slice(&encrypted);

    let started = Instant::now();
    let response = client
        .post(format!("{CONTROL_BASE}/e2e/invoke"))
        .bearer_auth(&api_key)
        .header("X-Chute-Id", chute_id)
        .header("X-Instance-Id", instance["instance_id"].as_str().unwrap())
        .header("X-E2E-Nonce", instance["nonces"][0].as_str().unwrap())
        .header("X-E2E-Stream", "true")
        .header("X-E2E-Path", "/v1/chat/completions")
        .header("Content-Type", "application/octet-stream")
        .body(blob)
        .timeout(Duration::from_secs(180))
        .send()
        .await
        .expect("invoke");
    let status = response.status();
    let content_type = response
        .headers()
        .get("content-type")
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);
    println!(
        "status={status} content-type={content_type:?} headers_after={:?}",
        started.elapsed()
    );
    let mut body = Vec::new();
    let mut first_line_at = None;
    let mut stream = response.bytes_stream();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.expect("stream chunk");
        if first_line_at.is_none() && chunk.contains(&b'\n') {
            first_line_at = Some(started.elapsed());
        }
        body.extend_from_slice(&chunk);
    }
    println!(
        "stream finished after {:?}, {} bytes, first line at {:?}",
        started.elapsed(),
        body.len(),
        first_line_at
    );
    if !status.is_success() {
        // Server error text is useful; it must never echo the credential.
        let text = String::from_utf8_lossy(&body);
        let leaks_key = api_key
            .as_bytes()
            .windows(12)
            .any(|window| body.windows(window.len()).any(|piece| piece == window));
        println!(
            "non-success body ({} bytes): {}",
            body.len(),
            if leaks_key {
                "<redacted: contains key material>"
            } else {
                text.trim()
            }
        );
        return;
    }

    let mut stream_key: Option<[u8; 32]> = None;
    let mut outer_done = 0;
    let mut inner_done = 0;
    let mut frames = 0;
    let mut decrypt_failures = 0;
    let mut frames_before_init = 0;
    let mut first_frame_len = None;
    let mut last_frame_len = None;
    let mut total_plain = 0_usize;
    let mut plaintext_events: BTreeMap<String, usize> = BTreeMap::new();
    let mut sealed_shapes: BTreeMap<String, usize> = BTreeMap::new();
    let mut sealed_empty = 0_usize;
    let mut sealed_non_json: BTreeMap<String, usize> = BTreeMap::new();
    let mut sealed_usage_field_sets: BTreeMap<String, usize> = BTreeMap::new();
    let mut non_data_lines = 0;

    for raw_line in String::from_utf8_lossy(&body).lines() {
        let line = raw_line.trim_end_matches('\r');
        let Some(raw) = line.strip_prefix("data: ") else {
            if !line.trim().is_empty() {
                non_data_lines += 1;
            }
            continue;
        };
        let raw = raw.trim();
        if raw == "[DONE]" {
            outer_done += 1;
            continue;
        }
        let Ok(event) = serde_json::from_str::<Value>(raw) else {
            *plaintext_events.entry("<non-json>".to_owned()).or_default() += 1;
            continue;
        };
        if let Some(init) = event["e2e_init"].as_str() {
            let decoded = base64::engine::general_purpose::STANDARD
                .decode(init)
                .expect("init b64");
            let ciphertext = decoded.as_slice().try_into().expect("init mlkem ct size");
            let secret = response_decapsulation_key.decapsulate(&ciphertext);
            stream_key = Some(derive_key(
                secret.as_ref(),
                &ciphertext[..ML_KEM_768_CIPHERTEXT_BYTES],
                b"e2e-stream-v1",
            ));
            println!("e2e_init: mlkem ciphertext {ML_KEM_768_CIPHERTEXT_BYTES} bytes");
            continue;
        }
        if let Some(frame) = event["e2e"].as_str() {
            frames += 1;
            let Some(key) = stream_key else {
                frames_before_init += 1;
                continue;
            };
            let raw = base64::engine::general_purpose::STANDARD
                .decode(frame)
                .expect("frame b64");
            if raw.len() < 12 + 16 {
                decrypt_failures += 1;
                continue;
            }
            let (nonce, rest) = raw.split_at(12);
            let Ok(plain) = ChaCha20Poly1305::new_from_slice(&key)
                .expect("stream key")
                .decrypt(<&Nonce>::try_from(nonce).expect("nonce length"), rest)
            else {
                decrypt_failures += 1;
                continue;
            };
            if first_frame_len.is_none() {
                first_frame_len = Some(plain.len());
            }
            last_frame_len = Some(plain.len());
            total_plain += plain.len();
            let text = String::from_utf8_lossy(&plain);
            let inner = text.trim().trim_start_matches("data: ").trim();
            if inner == "[DONE]" {
                inner_done += 1;
                continue;
            }
            match serde_json::from_str::<Value>(inner) {
                Ok(value) => {
                    *sealed_shapes.entry(key_set(&value)).or_default() += 1;
                    if let Some(usage) = value.get("usage").and_then(Value::as_object) {
                        let fields = usage
                            .keys()
                            .cloned()
                            .collect::<std::collections::BTreeSet<_>>()
                            .into_iter()
                            .collect::<Vec<_>>()
                            .join(",");
                        *sealed_usage_field_sets.entry(fields).or_default() += 1;
                    }
                }
                Err(_) => {
                    if inner.is_empty() {
                        sealed_empty += 1;
                    } else {
                        let kind = if inner.starts_with(':') {
                            "sse-comment"
                        } else if inner.starts_with("data:") {
                            "data-prefixed"
                        } else {
                            "other"
                        };
                        *sealed_non_json
                            .entry(format!("{kind}:{}B", inner.len()))
                            .or_default() += 1;
                    }
                }
            }
            continue;
        }
        *plaintext_events.entry(key_set(&event)).or_default() += 1;
    }

    println!("model={model} include_usage={include_usage}");
    println!(
        "frames={frames} decrypt_failures={decrypt_failures} frames_before_init={frames_before_init} init_seen={}",
        stream_key.is_some()
    );
    println!(
        "first_frame_plain_len={first_frame_len:?} last_frame_plain_len={last_frame_len:?} total_plain_bytes={total_plain}"
    );
    println!("outer_plaintext_DONE={outer_done} inner_sealed_DONE={inner_done}");
    println!("plaintext events by key-set: {plaintext_events:?}");
    println!(
        "sealed frames by key-set: {sealed_shapes:?} sealed_empty={sealed_empty} sealed_non_json={sealed_non_json:?} non_data_lines={non_data_lines}"
    );
    println!("sealed usage frames by field-set (count): {sealed_usage_field_sets:?}");
}
