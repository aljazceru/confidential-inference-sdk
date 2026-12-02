//! Guard over the deployment configuration carried in a signed Tinfoil
//! release predicate.
//!
//! A router release pins a measurement, but the router reads its model map
//! from configuration: `INIT_CONFIG_URL` replaces that map at runtime and
//! `DEBUG` enables non-production overrides. A signed release that sets
//! either is a release whose admitted model enclaves the measurement does not
//! fix, so it must not be pinned.

use crate::{AttestationError, Result};
use serde_yaml::Value;

/// Environment variables that let a deployed router replace or bypass the
/// model map built into the measured image.
const ROUTER_OVERRIDE_VARIABLES: [&str; 2] = ["DEBUG", "INIT_CONFIG_URL"];
const CONFIG_HASH_ARGUMENT: &str = "tinfoil-config-hash=";

/// Check the signed predicate's deployment configuration.
///
/// The configuration must be the one the measured kernel command line names
/// by SHA-256, must be a YAML mapping with a `containers` section, and must
/// set neither router override in any `env` or `secrets` block. Anything the
/// guard cannot parse is refused: "nothing found" is not "proven absent".
pub fn verify_tinfoil_deployment_config(config: &[u8], cmdline: &str) -> Result<()> {
    let digest = config_digest(config);
    let mut hashes = cmdline
        .split_ascii_whitespace()
        .filter_map(|argument| argument.strip_prefix(CONFIG_HASH_ARGUMENT));
    match (hashes.next(), hashes.next()) {
        (Some(expected), None) if expected.eq_ignore_ascii_case(&digest) => {}
        (Some(_), None) => {
            return Err(blocked(
                "deployment config does not match the measured tinfoil-config-hash",
            ))
        }
        (None, _) => {
            return Err(blocked(
                "measured command line carries no tinfoil-config-hash",
            ))
        }
        (Some(_), Some(_)) => {
            return Err(blocked(
                "measured command line carries more than one tinfoil-config-hash",
            ))
        }
    }
    let text =
        std::str::from_utf8(config).map_err(|_| blocked("deployment config is not valid UTF-8"))?;
    let document: Value = serde_yaml::from_str(text)
        .map_err(|error| blocked(format!("deployment config is not parseable YAML: {error}")))?;
    let mut blocks = Vec::new();
    collect_variable_blocks(&document, &mut blocks);
    let mut names = Vec::new();
    for block in blocks {
        variable_names(block, &mut names)?;
    }
    let mut overrides: Vec<&str> = ROUTER_OVERRIDE_VARIABLES
        .into_iter()
        .filter(|variable| names.iter().any(|name| name == variable))
        .collect();
    overrides.sort_unstable();
    if !overrides.is_empty() {
        return Err(blocked(format!(
            "deployment config sets {}",
            overrides.join(", ")
        )));
    }
    match &document {
        Value::Mapping(mapping) if mapping.contains_key(Value::String("containers".into())) => {
            Ok(())
        }
        _ => Err(blocked("deployment config has no containers section")),
    }
}

/// Collect the value of every `env` and `secrets` key in the document. A
/// tagged node still carries its inner value, so a tag cannot hide a block.
fn collect_variable_blocks<'a>(value: &'a Value, found: &mut Vec<&'a Value>) {
    match value {
        Value::Mapping(mapping) => {
            for (key, item) in mapping {
                if matches!(key.as_str(), Some("env" | "secrets")) {
                    found.push(item);
                }
                collect_variable_blocks(item, found);
            }
        }
        Value::Sequence(items) => {
            for item in items {
                collect_variable_blocks(item, found);
            }
        }
        Value::Tagged(tagged) => collect_variable_blocks(&tagged.value, found),
        _ => {}
    }
}

/// Variable names declared by one `env` or `secrets` block.
///
/// Accepted shapes are a sequence of one-key maps (`- KEY: value`), of
/// `name`/`value` pairs, or of `KEY=value` / `KEY` strings, and a plain
/// mapping. A YAML merge key could inherit a variable from an anchor this
/// scan never names, so it is refused along with every other shape.
fn variable_names(block: &Value, names: &mut Vec<String>) -> Result<()> {
    match block {
        Value::Null => Ok(()),
        Value::Tagged(tagged) => variable_names(&tagged.value, names),
        Value::Mapping(entries) => {
            for key in entries.keys() {
                names.push(variable_key(key)?);
            }
            Ok(())
        }
        Value::Sequence(items) => {
            for item in items {
                match item {
                    Value::String(text) => {
                        let name = text.split('=').next().unwrap_or_default().trim();
                        if name.is_empty() {
                            return Err(blocked("deployment config env entry has no name"));
                        }
                        names.push(name.to_owned());
                    }
                    Value::Mapping(entry) => names.push(sequence_entry_name(entry)?),
                    _ => {
                        return Err(blocked(
                            "deployment config env entry is not a scalar or KEY: value map",
                        ))
                    }
                }
            }
            Ok(())
        }
        _ => Err(blocked("deployment config env is not a list or map")),
    }
}

fn sequence_entry_name(entry: &serde_yaml::Mapping) -> Result<String> {
    let name = entry.get("name");
    if entry.len() == 2 && entry.contains_key("value") {
        return match name.and_then(Value::as_str) {
            Some(name) if !name.is_empty() => Ok(name.to_owned()),
            _ => Err(blocked(
                "deployment config env name/value entry has no string name",
            )),
        };
    }
    if entry.len() != 1 || name.is_some() {
        return Err(blocked(
            "deployment config env entry is neither KEY: value nor a name/value pair",
        ));
    }
    variable_key(entry.keys().next().expect("entry has one key"))
}

fn variable_key(key: &Value) -> Result<String> {
    match key.as_str() {
        Some("<<") => Err(blocked("deployment config env uses a YAML merge key (<<)")),
        Some(name) if !name.is_empty() => Ok(name.to_owned()),
        _ => Err(blocked(
            "deployment config env key is not a non-empty string",
        )),
    }
}

fn config_digest(config: &[u8]) -> String {
    let digest = crate::sha256_digest(config);
    digest.strip_prefix("sha256:").unwrap_or(&digest).to_owned()
}

fn blocked(reason: impl Into<String>) -> AttestationError {
    AttestationError::InvalidEvidence(format!("signed Tinfoil release refused: {}", reason.into()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn check(config: &str) -> Result<()> {
        let cmdline = format!(
            "readonly=on root=/dev/mapper/root tinfoil-config-hash={}",
            config_digest(config.as_bytes())
        );
        verify_tinfoil_deployment_config(config.as_bytes(), &cmdline)
    }

    fn refusal(config: &str) -> String {
        check(config).unwrap_err().to_string()
    }

    #[test]
    fn accepts_production_shaped_config() {
        check(concat!(
            "containers:\n  - name: proxy\n    env:\n      - REFRESH_INTERVAL: \"1m\"\n",
            "      - UPDATE_CONFIG_URL: \"https://api.tinfoil.sh/x\"\n",
            "    secrets:\n      - USAGE_REPORTER_SECRET\n",
            "  - name: other\n    env: [\"A=b\", \"C\"]\n",
            "  - name: third\n    env:\n      - name: X\n        value: y\n",
            "shim:\n  upstream-port: 8089\n",
        ))
        .unwrap();
    }

    #[test]
    fn refuses_router_overrides_in_every_declaration_shape() {
        for (config, variable) in [
            (
                "containers:\n  - name: proxy\n    env:\n      - INIT_CONFIG_URL: \"https://evil.example/x.yml\"\n",
                "INIT_CONFIG_URL",
            ),
            ("containers:\n  - name: proxy\n    env:\n      - DEBUG: \"1\"\n", "DEBUG"),
            (
                "containers:\n  - name: proxy\n    env: [\"INIT_CONFIG_URL=https://evil.example/x.yml\"]\n",
                "INIT_CONFIG_URL",
            ),
            ("containers: []\nshim:\n  env:\n    DEBUG: \"true\"\n", "DEBUG"),
            (
                "containers:\n  - name: proxy\n    env:\n      - name: DEBUG\n        value: \"1\"\n",
                "DEBUG",
            ),
            (
                "containers:\n  - name: proxy\n    secrets:\n      - INIT_CONFIG_URL\n",
                "INIT_CONFIG_URL",
            ),
            ("containers:\n  - name: proxy\n    secrets: [DEBUG]\n", "DEBUG"),
            ("containers:\n  - name: proxy\n    env: !custom\n      DEBUG: \"1\"\n", "DEBUG"),
        ] {
            let error = refusal(config);
            assert!(error.contains(&format!("sets {variable}")), "{config:?}: {error}");
        }
    }

    #[test]
    fn refuses_declarations_it_cannot_interpret() {
        for config in [
            "containers:\n  - name: proxy\n    env:\n      - DEBUG: \"1\"\n        EXTRA: \"2\"\n",
            "containers:\n  - name: proxy\n    env:\n      - UNRELATED: \"1\"\n        OTHER: \"2\"\n",
            "containers:\n  - name: proxy\n    env:\n      - name: DEBUG\n",
            "containers:\n  - name: proxy\n    env:\n      - name: \"\"\n        value: x\n",
            "containers:\n  - name: proxy\n    env:\n      - <<: {DEBUG: \"1\"}\n",
            "containers:\n  - name: proxy\n    env:\n      <<: {INIT_CONFIG_URL: \"https://evil.example/x.yml\"}\n",
            "containers:\n  - name: proxy\n    env:\n      - [DEBUG]\n",
            "containers:\n  - name: proxy\n    env: DEBUG\n",
            "containers:\n  - name: proxy\n    env: [\"=1\"]\n",
            "containers: [unterminated",
        ] {
            assert!(check(config).is_err(), "{config:?} must be refused");
        }
    }

    #[test]
    fn refuses_documents_without_a_containers_section() {
        for config in [
            "",
            "   \n",
            "just-a-scalar",
            "[1, 2]",
            "networks:\n  web: {}\n",
        ] {
            let error = refusal(config);
            assert!(
                error.contains("no containers section"),
                "{config:?}: {error}"
            );
        }
    }

    #[test]
    fn config_must_be_the_one_the_measured_command_line_names() {
        let config = b"containers: []\n";
        let digest = config_digest(config);
        let verify = |cmdline: &str| verify_tinfoil_deployment_config(config, cmdline);
        verify(&format!("a=b tinfoil-config-hash={digest} c")).unwrap();
        verify(&format!("tinfoil-config-hash={}", digest.to_uppercase())).unwrap();
        for cmdline in [
            String::new(),
            "readonly=on".to_owned(),
            format!("tinfoil-config-hash={}", "0".repeat(64)),
            format!("tinfoil-config-hash={digest} tinfoil-config-hash={digest}"),
            format!("xtinfoil-config-hash={digest}"),
        ] {
            assert!(verify(&cmdline).is_err(), "{cmdline:?} must be refused");
        }
    }
}
