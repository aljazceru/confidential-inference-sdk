//! Morse request sealing: HPKE to attested X25519 or X-Wing keys, then
//! AES-256-GCM frames on the reply.

use ml_kem::{
    kem::{Encapsulate, Kem, TryKeyInit},
    MlKem768,
};
use ring::{aead, hmac};
use sha2::Sha256;
use sha3::{Digest, Sha3_256};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

use crate::{ProviderError, Result};

pub const SEALED_CONTENT_TYPE: &str = "application/morse-sealed";
pub const MAX_KEYS: usize = 4;
const MAX_HEAD: usize = 8 << 10;
const VERSION_X25519: u8 = 1;
const VERSION_XWING: u8 = 2;
const PAD: usize = 1024;
const TAG: usize = 16;
const SALT: usize = 32;
const FRAME_HEAD: usize = 5;
const CEK_INFO: &[u8] = b"morse-seal-v1 cek";
const REPLY_KEY_INFO: &[u8] = b"morse-seal-v1 reply key";
const REPLY_NONCE_INFO: &[u8] = b"morse-seal-v1 reply nonce";
const XWING_PUBLIC_KEY_BYTES: usize = 1_216;
const XWING_ENC_BYTES: usize = 1_120;
const ML_KEM_768_PUBLIC_KEY_BYTES: usize = 1_184;
const XWING_LABEL: &[u8] = b"\\.//^\\";

#[derive(Clone)]
pub struct SealKey {
    pub public_key: Vec<u8>,
    pub key_id: [u8; 8],
}

pub struct SealedRequest {
    pub body: Vec<u8>,
    pub cek: Zeroizing<[u8; 32]>,
}

pub struct OpenedReply {
    pub status: u16,
    pub body: Vec<u8>,
}

pub fn key_id_of(public_key: &[u8]) -> [u8; 8] {
    let digest = Sha256::digest(public_key);
    let mut id = [0_u8; 8];
    id.copy_from_slice(&digest[..8]);
    id
}

pub fn seal_request(
    keys: &[SealKey],
    method: &str,
    path: &str,
    body: &[u8],
    now_epoch_ms: u64,
) -> Result<SealedRequest> {
    if keys.is_empty() || keys.len() > MAX_KEYS {
        return Err(error(format!(
            "sealing to {} keys, not 1 to {MAX_KEYS}",
            keys.len()
        )));
    }
    let version = version_of(keys)?;
    let head = head_json(method, path, now_epoch_ms / 1000, body.len())?;
    if head.len() > MAX_HEAD {
        return Err(error("sealed head is too large"));
    }
    let mut cek = Zeroizing::new([0_u8; 32]);
    getrandom::fill(&mut *cek).map_err(|_| error("randomness unavailable"))?;

    let mut entries = Vec::new();
    for key in keys {
        let (enc, ct) = hpke_seal(&key.public_key, &key.key_id, cek.as_slice())?;
        entries.extend_from_slice(&key.key_id);
        entries.extend_from_slice(&enc);
        entries.extend_from_slice(&ct);
    }
    let mut aad = Vec::with_capacity(2 + entries.len());
    aad.push(version);
    aad.push(keys.len() as u8);
    aad.extend_from_slice(&entries);
    let inner = inner_plaintext(&head, body);
    let sealed_body = aes_gcm_seal(&cek, &[0_u8; 12], &aad, &inner)?;
    let mut sealed = aad;
    sealed.extend_from_slice(&sealed_body);
    Ok(SealedRequest { body: sealed, cek })
}

pub fn open_reply(cek: &[u8; 32], sealed: &[u8]) -> Result<OpenedReply> {
    if sealed.len() < SALT + 4 {
        return Err(error("sealed reply ends before its salt"));
    }
    let (salt, mut rest) = sealed.split_at(SALT);
    let keys = frame_keys(cek, salt)?;
    let mut index = 0_u32;
    let mut body = Vec::new();
    let mut status = None;
    loop {
        if rest.len() < 4 {
            return Err(error("sealed reply ends before its final frame"));
        }
        let size = u32::from_be_bytes(rest[..4].try_into().expect("frame size")) as usize;
        rest = &rest[4..];
        if rest.len() < size {
            return Err(error("sealed reply ends before its final frame"));
        }
        let (frame, next) = rest.split_at(size);
        rest = next;
        let (final_frame, data) = open_frame(&keys, index, frame)?;
        if index == 0 {
            let head: serde_json::Value = serde_json::from_slice(&data)
                .map_err(|_| error("sealed reply head is not JSON"))?;
            status = head
                .get("status")
                .and_then(serde_json::Value::as_u64)
                .and_then(|value| u16::try_from(value).ok());
        } else {
            body.extend_from_slice(&data);
        }
        index = index.saturating_add(1);
        if final_frame {
            break;
        }
    }
    if !rest.is_empty() {
        return Err(error(
            "sealed reply has trailing bytes after the final frame",
        ));
    }
    Ok(OpenedReply {
        status: status.ok_or_else(|| error("sealed reply is missing a status"))?,
        body,
    })
}

fn version_of(keys: &[SealKey]) -> Result<u8> {
    let xwing = keys
        .iter()
        .filter(|key| key.public_key.len() == XWING_PUBLIC_KEY_BYTES)
        .count();
    let x25519 = keys.iter().filter(|key| key.public_key.len() == 32).count();
    if xwing + x25519 != keys.len() {
        return Err(error("a seal key is neither 32 bytes nor an X-Wing key"));
    }
    if xwing != 0 && xwing != keys.len() {
        return Err(error("seal keys are not all X25519 or all X-Wing"));
    }
    Ok(if xwing == 0 {
        VERSION_X25519
    } else {
        VERSION_XWING
    })
}

fn hpke_seal(recipient: &[u8], aad: &[u8], plaintext: &[u8]) -> Result<(Vec<u8>, Vec<u8>)> {
    if recipient.len() == XWING_PUBLIC_KEY_BYTES {
        let (enc, shared) = xwing_encapsulate(recipient)?;
        let derived = hpke_schedule_xwing(&shared, CEK_INFO)?;
        let ct = aes_gcm_seal(&derived.key, &derived.nonce, aad, plaintext)?;
        Ok((enc, ct))
    } else if recipient.len() == 32 {
        let mut seed = Zeroizing::new([0_u8; 32]);
        getrandom::fill(&mut *seed).map_err(|_| error("randomness unavailable"))?;
        let secret = StaticSecret::from(*seed);
        let enc = PublicKey::from(&secret).to_bytes();
        let mut recipient_key = [0_u8; 32];
        recipient_key.copy_from_slice(recipient);
        let dh = secret.diffie_hellman(&PublicKey::from(recipient_key));
        if !dh.was_contributory() {
            return Err(error("invalid recipient public key"));
        }
        let derived = hpke_keys_x25519(dh.as_bytes(), &enc, &recipient_key, CEK_INFO)?;
        let ct = aes_gcm_seal(&derived.key, &derived.nonce, aad, plaintext)?;
        Ok((enc.to_vec(), ct))
    } else {
        Err(error("unsupported seal key length"))
    }
}

fn xwing_encapsulate(recipient: &[u8]) -> Result<(Vec<u8>, [u8; 32])> {
    let (pk_m, pk_x) = recipient.split_at(ML_KEM_768_PUBLIC_KEY_BYTES);
    let encapsulation = <MlKem768 as Kem>::EncapsulationKey::new_from_slice(pk_m)
        .map_err(|_| error("X-Wing ML-KEM public key is invalid"))?;
    let (ct_m, ss_m) = encapsulation.encapsulate();
    let mut seed = Zeroizing::new([0_u8; 32]);
    getrandom::fill(&mut *seed).map_err(|_| error("randomness unavailable"))?;
    let secret = StaticSecret::from(*seed);
    let ct_x = PublicKey::from(&secret).to_bytes();
    let mut pk_x_arr = [0_u8; 32];
    pk_x_arr.copy_from_slice(pk_x);
    let dh = secret.diffie_hellman(&PublicKey::from(pk_x_arr));
    if !dh.was_contributory() {
        return Err(error("invalid X-Wing X25519 public key"));
    }
    let shared = xwing_combine(ss_m.as_ref(), dh.as_bytes(), &ct_x, &pk_x_arr);
    let mut enc = Vec::with_capacity(XWING_ENC_BYTES);
    enc.extend_from_slice(ct_m.as_ref());
    enc.extend_from_slice(&ct_x);
    Ok((enc, shared))
}

fn xwing_combine(ss_m: &[u8], ss_x: &[u8], ct_x: &[u8], pk_x: &[u8]) -> [u8; 32] {
    let mut hasher = Sha3_256::new();
    hasher.update(ss_m);
    hasher.update(ss_x);
    hasher.update(ct_x);
    hasher.update(pk_x);
    hasher.update(XWING_LABEL);
    hasher.finalize().into()
}

struct DerivedKeys {
    key: Zeroizing<[u8; 32]>,
    nonce: [u8; 12],
}

fn hpke_keys_x25519(
    dh: &[u8],
    encapsulated: &[u8; 32],
    recipient: &[u8; 32],
    info: &[u8],
) -> Result<DerivedKeys> {
    let kem_suite = kem_suite(0x0020);
    let eae_prk = labeled_extract(&kem_suite, &[], b"eae_prk", dh);
    let mut kem_context = [0_u8; 64];
    kem_context[..32].copy_from_slice(encapsulated);
    kem_context[32..].copy_from_slice(recipient);
    let shared = labeled_expand(&kem_suite, &eae_prk, b"shared_secret", &kem_context, 32);
    hpke_schedule(&hpke_suite(0x0020), &shared, info)
}

fn hpke_schedule_xwing(shared: &[u8; 32], info: &[u8]) -> Result<DerivedKeys> {
    hpke_schedule(&hpke_suite(0x647a), shared, info)
}

fn hpke_schedule(suite: &[u8], shared: &[u8], info: &[u8]) -> Result<DerivedKeys> {
    let psk_id_hash = labeled_extract(suite, &[], b"psk_id_hash", &[]);
    let info_hash = labeled_extract(suite, &[], b"info_hash", info);
    let mut context = Vec::with_capacity(1 + 32 + 32);
    context.push(0);
    context.extend_from_slice(&psk_id_hash);
    context.extend_from_slice(&info_hash);
    let secret = labeled_extract(suite, shared, b"secret", &[]);
    let key = labeled_expand(suite, &secret, b"key", &context, 32);
    let nonce = labeled_expand(suite, &secret, b"base_nonce", &context, 12);
    let mut key_arr = Zeroizing::new([0_u8; 32]);
    key_arr.copy_from_slice(&key);
    let mut nonce_arr = [0_u8; 12];
    nonce_arr.copy_from_slice(&nonce);
    Ok(DerivedKeys {
        key: key_arr,
        nonce: nonce_arr,
    })
}

fn kem_suite(kem_id: u16) -> Vec<u8> {
    let mut suite = b"KEM".to_vec();
    suite.extend_from_slice(&kem_id.to_be_bytes());
    suite
}

fn hpke_suite(kem_id: u16) -> Vec<u8> {
    let mut suite = b"HPKE".to_vec();
    suite.extend_from_slice(&kem_id.to_be_bytes());
    suite.extend_from_slice(&0x0001_u16.to_be_bytes());
    suite.extend_from_slice(&0x0002_u16.to_be_bytes());
    suite
}

fn labeled_extract(suite: &[u8], salt: &[u8], label: &[u8], ikm: &[u8]) -> [u8; 32] {
    mac(salt, &[b"HPKE-v1", suite, label, ikm])
}

fn labeled_expand(suite: &[u8], prk: &[u8], label: &[u8], info: &[u8], len: u16) -> Vec<u8> {
    let out = mac(
        prk,
        &[&len.to_be_bytes(), b"HPKE-v1", suite, label, info, &[1]],
    );
    out[..len as usize].to_vec()
}

fn mac(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let key = hmac::Key::new(
        hmac::HMAC_SHA256,
        if key.is_empty() { &[0_u8; 32] } else { key },
    );
    let mut context = hmac::Context::with_key(&key);
    for part in parts {
        context.update(part);
    }
    let mut result = [0_u8; 32];
    result.copy_from_slice(context.sign().as_ref());
    result
}

fn aes_gcm_seal(key: &[u8; 32], nonce: &[u8; 12], aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>> {
    let unbound = aead::UnboundKey::new(&aead::AES_256_GCM, key)
        .map_err(|_| error("invalid AES-256-GCM key"))?;
    let sealing = aead::LessSafeKey::new(unbound);
    let mut body = plaintext.to_vec();
    let tag = sealing
        .seal_in_place_separate_tag(
            aead::Nonce::assume_unique_for_key(*nonce),
            aead::Aad::from(aad),
            &mut body,
        )
        .map_err(|_| error("AES-256-GCM seal failed"))?;
    body.extend_from_slice(tag.as_ref());
    Ok(body)
}

fn aes_gcm_open(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    ciphertext: &[u8],
) -> Result<Vec<u8>> {
    let unbound = aead::UnboundKey::new(&aead::AES_256_GCM, key)
        .map_err(|_| error("invalid AES-256-GCM key"))?;
    let opening = aead::LessSafeKey::new(unbound);
    let mut body = ciphertext.to_vec();
    let plaintext = opening
        .open_in_place(
            aead::Nonce::assume_unique_for_key(*nonce),
            aead::Aad::from(aad),
            &mut body,
        )
        .map_err(|_| error("AES-256-GCM open failed"))?;
    Ok(plaintext.to_vec())
}

fn head_json(method: &str, path: &str, ts: u64, body_len: usize) -> Result<Vec<u8>> {
    let value = serde_json::json!({
        "method": method,
        "path": path,
        "headers": { "Content-Type": "application/json" },
        "ts": ts,
        "body_len": body_len,
    });
    let mut encoded = serde_json::to_vec(&value)?;
    // Match Go encoding/json escaping used by the Morse backend.
    let text = String::from_utf8(encoded).map_err(|_| error("sealed head is not UTF-8"))?;
    encoded = text
        .replace('<', "\\u003c")
        .replace('>', "\\u003e")
        .replace('&', "\\u0026")
        .into_bytes();
    Ok(encoded)
}

fn inner_plaintext(head: &[u8], body: &[u8]) -> Vec<u8> {
    let unpadded = 4 + head.len() + body.len();
    let pad = (PAD - ((unpadded + TAG) % PAD)) % PAD;
    let mut inner = vec![0_u8; unpadded + pad];
    inner[..4].copy_from_slice(&(head.len() as u32).to_be_bytes());
    inner[4..4 + head.len()].copy_from_slice(head);
    inner[4 + head.len()..4 + head.len() + body.len()].copy_from_slice(body);
    inner
}

struct FrameKeys {
    key: [u8; 32],
    base: [u8; 12],
}

fn frame_keys(cek: &[u8; 32], salt: &[u8]) -> Result<FrameKeys> {
    let hk = hkdf::Hkdf::<Sha256>::new(Some(salt), cek);
    let mut key = [0_u8; 32];
    let mut base = [0_u8; 12];
    hk.expand(REPLY_KEY_INFO, &mut key)
        .map_err(|_| error("reply key HKDF failed"))?;
    hk.expand(REPLY_NONCE_INFO, &mut base)
        .map_err(|_| error("reply nonce HKDF failed"))?;
    Ok(FrameKeys { key, base })
}

fn frame_nonce(base: &[u8; 12], index: u32) -> [u8; 12] {
    let mut nonce = *base;
    let last = u32::from_be_bytes(nonce[8..].try_into().expect("nonce tail"));
    nonce[8..].copy_from_slice(&(last ^ index).to_be_bytes());
    nonce
}

fn open_frame(keys: &FrameKeys, index: u32, ciphertext: &[u8]) -> Result<(bool, Vec<u8>)> {
    let plaintext = aes_gcm_open(&keys.key, &frame_nonce(&keys.base, index), &[], ciphertext)?;
    if plaintext.len() < FRAME_HEAD || plaintext.len() % PAD != 0 || plaintext[0] > 1 {
        return Err(error(format!("sealed reply frame {index} is malformed")));
    }
    let length = u32::from_be_bytes(plaintext[1..5].try_into().expect("frame length")) as usize;
    if length > plaintext.len() - FRAME_HEAD {
        return Err(error(format!(
            "sealed reply frame {index} overstates its length"
        )));
    }
    Ok((
        plaintext[0] == 1,
        plaintext[FRAME_HEAD..FRAME_HEAD + length].to_vec(),
    ))
}

fn error(message: impl Into<String>) -> ProviderError {
    ProviderError::Adapter(format!("Morse seal {}", message.into()))
}

#[cfg(test)]
pub fn seal_reply_for_test(cek: &[u8; 32], status: u16, body: &[u8]) -> Vec<u8> {
    let mut salt = [0_u8; 32];
    getrandom::fill(&mut salt).expect("OS randomness unavailable");
    let keys = frame_keys(cek, &salt).unwrap();
    let head = serde_json::to_vec(&serde_json::json!({"status": status, "headers": {}})).unwrap();
    let frames = [head, body.to_vec()];
    let mut out = salt.to_vec();
    for (index, data) in frames.iter().enumerate() {
        let mut plain = vec![0_u8; PAD];
        plain[0] = u8::from(index + 1 == frames.len());
        plain[1..5].copy_from_slice(&(data.len() as u32).to_be_bytes());
        plain[5..5 + data.len()].copy_from_slice(data);
        let sealed = aes_gcm_seal(
            &keys.key,
            &frame_nonce(&keys.base, index as u32),
            &[],
            &plain,
        )
        .unwrap();
        out.extend_from_slice(&(sealed.len() as u32).to_be_bytes());
        out.extend_from_slice(&sealed);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use ml_kem::kem::{Decapsulate, KeyExport};

    #[test]
    fn x25519_request_and_reply_round_trip() {
        let mut secret_bytes = [7_u8; 32];
        let secret = StaticSecret::from(secret_bytes);
        let public = PublicKey::from(&secret).to_bytes();
        secret_bytes.fill(0);
        let keys = [SealKey {
            public_key: public.to_vec(),
            key_id: key_id_of(&public),
        }];
        let sealed = seal_request(
            &keys,
            "POST",
            "/v1/chat/completions",
            br#"{"model":"test"}"#,
            1_700_000_000_000,
        )
        .unwrap();
        assert_eq!(sealed.body[0], VERSION_X25519);
        let reply = seal_reply_for_test(&sealed.cek, 200, br#"{"id":"ok"}"#);
        let opened = open_reply(&sealed.cek, &reply).unwrap();
        assert_eq!(opened.status, 200);
        assert_eq!(opened.body, br#"{"id":"ok"}"#);
        assert!(open_reply(&[0_u8; 32], &reply).is_err());
    }

    #[test]
    fn xwing_encapsulation_matches_decapsulation() {
        let (dk, ek) = MlKem768::generate_keypair();
        let mut x_secret_bytes = [9_u8; 32];
        let x_secret = StaticSecret::from(x_secret_bytes);
        let x_public = PublicKey::from(&x_secret);
        x_secret_bytes.fill(0);
        let mut recipient = ek.to_bytes().to_vec();
        recipient.extend_from_slice(x_public.as_bytes());
        let (enc, shared) = xwing_encapsulate(&recipient).unwrap();
        let ct_m: ml_kem::Ciphertext<MlKem768> = enc[..1_088].try_into().unwrap();
        let ss_m = dk.decapsulate(&ct_m);
        let mut ct_x = [0_u8; 32];
        ct_x.copy_from_slice(&enc[1_088..]);
        let ss_x = x_secret.diffie_hellman(&PublicKey::from(ct_x));
        let opened = xwing_combine(ss_m.as_ref(), ss_x.as_bytes(), &ct_x, x_public.as_bytes());
        assert_eq!(shared, opened);
    }
}
