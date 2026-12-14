use confidential_inference_attestation::{CheckResult, FreshnessPolicy, VerificationStatus};
use confidential_inference_openai::ChatMessage;
use confidential_inference_sdk::{ClientError, ConfidentialInference};
use confidential_inference_trust::{
    keygen, load_signing_key, parse_freshness, pin_chutes, pin_tinfoil, ppq, redpill,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    env,
    error::Error,
    path::{Path, PathBuf},
};

const USAGE: &str = "usage:
  confidential-inference-trust keygen --out <dir>
  confidential-inference-trust pin chutes --model <provider-model[,provider-model...]> --canonical-model <name[,name...]>
      --key-dir <dir> --out <dir> [--captures <n>] [--valid-days <d>] [--freshness <mode>] [--smoke-chat <prompt>]
  confidential-inference-trust pin tinfoil --model <provider-model[,provider-model...]> --canonical-model <name[,name...]>
      --key-dir <dir> --out <dir> [--valid-days <d>] [--smoke-chat <prompt>]
  confidential-inference-trust pin ppq --model <provider-model[,provider-model...]> --canonical-model <name[,name...]>
      --key-dir <dir> --out <dir> [--valid-days <d>] [--smoke-chat <prompt>]
  confidential-inference-trust pin redpill --model <provider-model[,provider-model...]> --canonical-model <name[,name...]>
      --key-dir <dir> --out <dir> [--valid-days <d>] [--smoke-chat <prompt>]

pin chutes reads CHUTES_API_KEY; pin tinfoil reads TINFOIL_API_KEY; pin ppq reads PPQ_API_KEY;
pin redpill reads REDPILL_API_KEY. Tinfoil and PPQ pins require Sigstore-verified release measurements;
Chutes pins observed verified evidence. Artifacts are valid for --valid-days (default 7).
--freshness (pin chutes) is the mode the node serves under: per_session (default) or per_instance, which
lets it attest an instance once for as long as the instance keeps its key.";

fn main() {
    // The library reports progress as `tracing` events; print them for the CLI.
    tracing_subscriber::fmt().with_target(false).init();
    if let Err(error) = run() {
        eprintln!("confidential-inference-trust: {error}");
        std::process::exit(1);
    }
}

fn run() -> Result<(), Box<dyn Error>> {
    let mut args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() {
        return Err(USAGE.into());
    }
    match args.remove(0).as_str() {
        "keygen" => {
            let flags = parse_flags(&args, &["--out"])?;
            keygen(Path::new(required(&flags, "--out")?))
        }
        "pin" => {
            let provider = args.first().map(String::as_str).unwrap_or_default();
            let allowed: &[&str] = match provider {
                "chutes" => &[
                    "--model",
                    "--canonical-model",
                    "--key-dir",
                    "--out",
                    "--captures",
                    "--valid-days",
                    "--freshness",
                    "--smoke-chat",
                ],
                "tinfoil" | "ppq" | "redpill" => &[
                    "--model",
                    "--canonical-model",
                    "--key-dir",
                    "--out",
                    "--valid-days",
                    "--smoke-chat",
                ],
                _ => return Err(format!("unsupported pin provider {provider:?}\n{USAGE}").into()),
            };
            let flags = parse_flags(&args[1..], allowed)?;
            let options = PinOptions {
                models: parse_models(
                    required(&flags, "--model")?,
                    required(&flags, "--canonical-model")?,
                )?,
                key_dir: PathBuf::from(required(&flags, "--key-dir")?),
                out: PathBuf::from(required(&flags, "--out")?),
                captures: optional_number(&flags, "--captures", 3)?,
                valid_days: optional_number(&flags, "--valid-days", 7)?,
                freshness: parse_freshness(
                    flags
                        .get("--freshness")
                        .map(String::as_str)
                        .unwrap_or("per_session"),
                )?,
                smoke_chat: flags.get("--smoke-chat").cloned(),
            };
            let runtime = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()?;
            runtime.block_on(pin(provider, options))
        }
        _ => Err(USAGE.into()),
    }
}

struct PinOptions {
    models: Vec<(String, String)>,
    key_dir: PathBuf,
    out: PathBuf,
    captures: u64,
    valid_days: u64,
    /// Chutes only: the freshness the pin records for the node to serve under.
    freshness: FreshnessPolicy,
    smoke_chat: Option<String>,
}

async fn pin(provider: &str, options: PinOptions) -> Result<(), Box<dyn Error>> {
    let api_key = required_api_key(provider)?;
    let signer = load_signing_key(&options.key_dir)?;
    let mut smoke_models = options.models.clone();
    let (pinned, skipped) = match provider {
        // The CLI keeps no observation history between runs.
        "chutes" => {
            let (pinned, _, left_out) = pin_chutes(
                &options.models,
                api_key,
                options.captures,
                options.valid_days,
                &[],
                &signer,
                options.freshness.clone(),
            )
            .await?;
            (pinned, left_out)
        }
        "tinfoil" => (
            pin_tinfoil(&options.models, api_key, options.valid_days, &signer).await?,
            Vec::new(),
        ),
        "ppq" => (
            ppq::pin(&options.models, api_key, options.valid_days, &signer).await?,
            Vec::new(),
        ),
        "redpill" => redpill::pin(&options.models, api_key, options.valid_days, &signer).await?,
        _ => return Err(format!("unsupported pin provider {provider:?}").into()),
    };
    for model in &skipped {
        eprintln!(
            "left out of the pin: {} — {}",
            model.provider_model, model.reason
        );
    }
    // A model left out of the pin has no route to chat over.
    smoke_models.retain(|(model, _)| !skipped.iter().any(|s| s.provider_model == *model));
    pinned.bundle.write_to(&options.out)?;
    match provider {
        "chutes" => eprintln!(
            "WARNING: these artifacts pin observed, verified measurements (trust-on-first-use). \
             They are operator development trust material, not provider-published production \
             reference values."
        ),
        "redpill" => eprintln!(
            "WARNING: these artifacts pin observed, verified RedPill measurements (trust-on-first-use), not provider-published production reference values."
        ),
        _ => {}
    }
    if let Some(prompt) = options.smoke_chat {
        smoke_chat(&pinned.client, provider, &smoke_models, &prompt).await?;
    }
    Ok(())
}

fn required_api_key(provider: &str) -> Result<String, Box<dyn Error>> {
    let name = match provider {
        "chutes" => "CHUTES_API_KEY",
        "tinfoil" => "TINFOIL_API_KEY",
        "ppq" => "PPQ_API_KEY",
        "redpill" => "REDPILL_API_KEY",
        _ => return Err(format!("unsupported pin provider {provider:?}").into()),
    };
    Ok(env::var(name)
        .ok()
        .filter(|value| !value.is_empty())
        .ok_or_else(|| format!("{name} must be set in the environment"))?)
}

async fn smoke_chat(
    client: &ConfidentialInference,
    provider: &str,
    models: &[(String, String)],
    prompt: &str,
) -> Result<(), Box<dyn Error>> {
    for (_, canonical) in models {
        let result = match client
            .chat_completions()
            .model(canonical)
            .message(ChatMessage::user(prompt))
            .max_tokens(if provider == "ppq" { 256 } else { 32 })
            .send()
            .await
        {
            Ok(result) => result,
            Err(ClientError::PolicyDenied { route_id, verdict }) => {
                eprintln!("smoke chat denied for {route_id}; unmet checks:");
                for (check, outcome) in &verdict.checks {
                    if *outcome != CheckResult::Verified && *outcome != CheckResult::NotApplicable {
                        eprintln!("  {check}: {outcome:?}");
                    }
                }
                for error in &verdict.errors {
                    eprintln!("  error {}: {}", error.code, error.message);
                }
                return Err("smoke chat denied by verification policy".into());
            }
            Err(other) => return Err(other.into()),
        };
        println!(
            "{canonical} smoke chat verdict: {:?}",
            result.verdict.status
        );
        if matches!(provider, "tinfoil" | "ppq")
            && result.verdict.status != VerificationStatus::Verified
        {
            return Err(format!("{provider} smoke chat was not verified").into());
        }
        let choice = result
            .response
            .choices
            .first()
            .ok_or("smoke chat returned no choices")?;
        // Only the PPQ pin ever refused empty smoke content.
        let content = match choice.message.content.text() {
            Some(content) if provider == "ppq" && content.trim().is_empty() => {
                return Err("smoke chat returned empty content".into());
            }
            content => content.unwrap_or_default(),
        };
        println!("smoke chat response: {content}");
    }
    Ok(())
}

fn parse_flags(args: &[String], allowed: &[&str]) -> Result<BTreeMap<String, String>, String> {
    let mut flags = BTreeMap::new();
    let mut iter = args.iter();
    while let Some(flag) = iter.next() {
        if !allowed.contains(&flag.as_str()) {
            return Err(format!("unexpected argument {flag}\n{USAGE}"));
        }
        let value = iter
            .next()
            .ok_or_else(|| format!("{flag} requires a value"))?;
        if flags.insert(flag.clone(), value.clone()).is_some() {
            return Err(format!("{flag} given more than once"));
        }
    }
    Ok(flags)
}

fn required<'a>(flags: &'a BTreeMap<String, String>, name: &str) -> Result<&'a str, String> {
    flags
        .get(name)
        .map(String::as_str)
        .filter(|value| !value.trim().is_empty())
        .ok_or_else(|| format!("{name} is required\n{USAGE}"))
}

fn parse_models(
    provider_models: &str,
    canonical_models: &str,
) -> Result<Vec<(String, String)>, String> {
    let provider_models: Vec<_> = provider_models.split(',').map(str::trim).collect();
    let canonical_models: Vec<_> = canonical_models.split(',').map(str::trim).collect();
    if provider_models.len() != canonical_models.len() {
        return Err("--model and --canonical-model must contain the same number of entries".into());
    }
    let mut providers = BTreeSet::new();
    let mut canonicals = BTreeSet::new();
    provider_models
        .into_iter()
        .zip(canonical_models)
        .map(|(provider, canonical)| {
            if provider.is_empty() || canonical.is_empty() {
                return Err("model entries must not be empty".into());
            }
            if !providers.insert(provider) || !canonicals.insert(canonical) {
                return Err("model entries must not contain duplicates".into());
            }
            Ok((provider.to_owned(), canonical.to_owned()))
        })
        .collect()
}

fn optional_number(
    flags: &BTreeMap<String, String>,
    name: &str,
    default: u64,
) -> Result<u64, String> {
    match flags.get(name) {
        None => Ok(default),
        Some(value) => match value.parse::<u64>() {
            Ok(number) if number > 0 => Ok(number),
            _ => Err(format!("{name} must be a positive integer")),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn model_lists_require_unique_nonempty_pairs() {
        assert_eq!(
            parse_models("a,b", "x,y").unwrap(),
            vec![("a".into(), "x".into()), ("b".into(), "y".into())]
        );
        for (models, canonical) in [
            ("a,b", "x"),
            ("a,", "x,y"),
            ("a,a", "x,y"),
            ("a,b", "x,x"),
            ("", ""),
        ] {
            assert!(parse_models(models, canonical).is_err());
        }
    }
}
