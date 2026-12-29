use base64::Engine;
use confidential_inference_attestation::{
    verify_morse_attestation_bundle, verify_nitro_document, MORSE_MAX_AGE_MS,
};
use serde::Deserialize;
use serde_json::Value;
use std::fs;
use std::path::PathBuf;

#[derive(Debug, Deserialize)]
struct Corpus {
    schema: String,
    capture_path: String,
    cases: Vec<Case>,
}

#[derive(Debug, Deserialize)]
struct Case {
    id: String,
    now: String,
    accepted_measurements: Value,
    mutate: Option<String>,
    expected: Option<String>,
    expected_error_contains: Option<String>,
}

#[test]
fn morse_nitro_corpus_matches_fail_closed_expectations() {
    let workspace = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let corpus: Corpus = serde_json::from_str(
        &fs::read_to_string(workspace.join("fixtures/providers/morse-nitro-corpus.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(
        corpus.schema,
        "confidential-inference.morse-nitro-corpus.v1"
    );
    let capture: Value = serde_json::from_str(
        &fs::read_to_string(workspace.join("fixtures").join(&corpus.capture_path)).unwrap(),
    )
    .unwrap();
    let first = base64::engine::general_purpose::STANDARD
        .decode(capture["instances"][0].as_str().unwrap())
        .unwrap();
    let document = verify_nitro_document(&first).unwrap();
    let captured = document.pcrs.measurement();

    for case in corpus.cases {
        let mut bundle = capture.clone();
        if case.mutate.as_deref() == Some("flip_last_document_byte") {
            let instances = bundle["instances"].as_array().unwrap().clone();
            let mut mutated = Vec::new();
            for instance in instances {
                let mut bytes = base64::engine::general_purpose::STANDARD
                    .decode(instance.as_str().unwrap())
                    .unwrap();
                let last = bytes.len() - 1;
                bytes[last] ^= 0x01;
                mutated.push(Value::String(
                    base64::engine::general_purpose::STANDARD.encode(bytes),
                ));
            }
            bundle["instances"] = Value::Array(mutated);
        }
        let now = match case.now.as_str() {
            "issued_at" => document.issued_at_epoch_ms,
            "issued_at_plus_31_minutes" => document.issued_at_epoch_ms + MORSE_MAX_AGE_MS + 60_000,
            other => panic!("{}: unknown now {other}", case.id),
        };
        let measurements = match &case.accepted_measurements {
            Value::String(value) if value == "captured" => vec![captured.clone()],
            Value::Array(values) => values
                .iter()
                .map(|value| value.as_str().unwrap().to_owned())
                .collect(),
            other => panic!("{}: bad accepted_measurements {other}", case.id),
        };
        let raw = serde_json::to_vec(&bundle).unwrap();
        let result = verify_morse_attestation_bundle(&raw, &measurements, now);
        match (
            case.expected.as_deref(),
            case.expected_error_contains.as_deref(),
            result,
        ) {
            (Some("ok"), None, Ok(verified)) => {
                assert_eq!(verified.measurement, captured, "{}", case.id);
                assert_eq!(verified.instances.len(), 2, "{}", case.id);
            }
            (None, Some(expected), Err(error)) => {
                let text = error.to_string();
                assert!(
                    text.contains(expected),
                    "{}: expected error containing {expected:?}, got {text:?}",
                    case.id
                );
            }
            (Some("ok"), None, Err(error)) => {
                panic!("{}: expected success, got {error}", case.id);
            }
            (_, _, Ok(_)) => panic!("{}: expected failure", case.id),
            _ => panic!("{}: case must define exactly one outcome", case.id),
        }
    }
}
