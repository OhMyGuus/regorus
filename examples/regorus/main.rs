// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use anyhow::{anyhow, bail, Result};
use std::io::Read;
use std::path::{Path, PathBuf};

#[cfg(feature = "azure_policy")]
mod azure_policy;

#[allow(dead_code)]
fn read_file(path: &String) -> Result<String> {
    std::fs::read_to_string(path).map_err(|_| anyhow!("could not read {path}"))
}

#[allow(unused_variables)]
fn read_value_from_yaml_file(path: &String) -> Result<regorus::Value> {
    #[cfg(feature = "yaml")]
    return regorus::Value::from_yaml_file(path);

    #[cfg(not(feature = "yaml"))]
    bail!("regorus has not been built with yaml support");
}

fn read_value_from_json_file(path: &String) -> Result<regorus::Value> {
    #[cfg(feature = "std")]
    return regorus::Value::from_json_file(path);

    #[cfg(not(feature = "std"))]
    regorus::Value::from_json_str(&read_file(path)?)
}

fn add_policy_from_file(engine: &mut regorus::Engine, path: String) -> Result<String> {
    #[cfg(feature = "std")]
    return engine.add_policy_from_file(path);

    #[cfg(not(feature = "std"))]
    engine.add_policy(path.clone(), read_file(&path)?)
}

fn add_bundle_data(engine: &mut regorus::Engine, path: &Path, contents: &[u8]) -> Result<()> {
    let extension = path.extension().and_then(|extension| extension.to_str());
    let mut data: serde_json::Value = match extension {
        Some("json") => serde_json::from_slice(contents)?,
        Some("yaml" | "yml") => {
            serde_json::to_value(serde_yaml::from_slice::<serde_yaml::Value>(contents)?)?
        }
        _ => bail!("unsupported bundle data file `{}`", path.display()),
    };

    let parent = path.parent().unwrap_or_else(|| Path::new(""));
    for component in parent.components().rev() {
        let name = match component {
            std::path::Component::Normal(name) => name,
            std::path::Component::RootDir | std::path::Component::CurDir => continue,
            _ => bail!("invalid bundle data path `{}`", path.display()),
        };
        let mut object = serde_json::Map::new();
        object.insert(name.to_string_lossy().into_owned(), data);
        data = serde_json::Value::Object(object);
    }

    engine.add_data(regorus::Value::from_json_str(&serde_json::to_string(
        &data,
    )?)?)
}

fn add_bundle_entry(
    engine: &mut regorus::Engine,
    path: &Path,
    contents: Vec<u8>,
    display_path: String,
) -> Result<()> {
    if path
        .extension()
        .is_some_and(|extension| extension == "rego")
    {
        let rego = String::from_utf8(contents)
            .map_err(|error| anyhow!("could not decode {display_path} as UTF-8: {error}"))?;
        engine.add_policy(display_path, rego)?;
    } else if matches!(
        path.file_name().and_then(|name| name.to_str()),
        Some("data.json" | "data.yaml" | "data.yml")
    ) {
        add_bundle_data(engine, path, &contents)?;
    }
    Ok(())
}

fn load_bundle_directory(engine: &mut regorus::Engine, directory: &Path) -> Result<()> {
    for entry in walkdir::WalkDir::new(directory) {
        let entry = entry?;
        if !entry.file_type().is_file() {
            continue;
        }
        let relative_path = entry.path().strip_prefix(directory)?;
        add_bundle_entry(
            engine,
            relative_path,
            std::fs::read(entry.path())?,
            entry.path().display().to_string(),
        )?;
    }
    Ok(())
}

fn tar_text_field(bytes: &[u8]) -> Result<&str> {
    let end = bytes
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(bytes.len());
    std::str::from_utf8(&bytes[..end]).map_err(Into::into)
}

fn load_bundle_archive(engine: &mut regorus::Engine, bundle: &Path) -> Result<()> {
    let file = std::fs::File::open(bundle)?;
    let mut archive = flate2::read::MultiGzDecoder::new(file);
    loop {
        let mut header = [0_u8; 512];
        archive.read_exact(&mut header)?;
        if header.iter().all(|byte| *byte == 0) {
            break;
        }

        let name = tar_text_field(&header[..100])?;
        let prefix = tar_text_field(&header[345..500])?;
        let path = if prefix.is_empty() {
            PathBuf::from(name)
        } else {
            PathBuf::from(prefix).join(name)
        };
        let size_text = tar_text_field(&header[124..136])?.trim();
        let size = usize::from_str_radix(size_text, 8).map_err(|error| {
            anyhow!(
                "invalid size for bundle entry `{}`: {error}",
                path.display()
            )
        })?;
        let mut contents = vec![0_u8; size];
        archive.read_exact(&mut contents)?;
        let padding = (512 - (size % 512)) % 512;
        if padding != 0 {
            let mut padding_bytes = vec![0_u8; padding];
            archive.read_exact(&mut padding_bytes)?;
        }

        // A zero or ASCII `0` type flag denotes a regular tar file.
        if !matches!(header[156], 0 | b'0') {
            continue;
        }
        let display_path = format!("{}:{}", bundle.display(), path.display());
        add_bundle_entry(engine, &path, contents, display_path)?;
    }
    Ok(())
}

fn load_bundle(engine: &mut regorus::Engine, bundle: &str) -> Result<()> {
    let path = PathBuf::from(bundle);
    if path.is_dir() {
        load_bundle_directory(engine, &path)
    } else if path.is_file() {
        load_bundle_archive(engine, &path)
    } else {
        bail!("bundle `{bundle}` does not exist")
    }
    .map_err(|error| anyhow!("failed to load bundle `{bundle}`: {error}"))
}

#[allow(clippy::too_many_arguments)]
fn rego_eval(
    bundles: &[String],
    files: &[String],
    input: Option<String>,
    query: String,
    enable_tracing: bool,
    non_strict: bool,
    #[cfg(feature = "coverage")] coverage: bool,
    v0: bool,
) -> Result<()> {
    // Create engine.
    let mut engine = regorus::Engine::new();

    engine.set_strict_builtin_errors(!non_strict);

    #[cfg(feature = "coverage")]
    engine.set_enable_coverage(coverage);

    engine.set_rego_v0(v0);

    // Load OPA bundles from directories or gzip-compressed tar archives.
    for bundle in bundles {
        load_bundle(&mut engine, bundle)?;
    }

    // Load given files.
    for file in files.iter() {
        if file.ends_with(".rego") {
            // Read policy file.
            let _package = add_policy_from_file(&mut engine, file.clone())?;
        } else {
            // Read data file.
            let data = if file.ends_with(".json") {
                read_value_from_json_file(file)?
            } else if file.ends_with(".yaml") {
                read_value_from_yaml_file(file)?
            } else {
                bail!("Unsupported data file `{file}`. Must be rego, json or yaml.");
            };

            // Merge given data.
            engine.add_data(data)?;
        }
    }

    if let Some(file) = input {
        let input = if file.ends_with(".json") {
            read_value_from_json_file(&file)?
        } else if file.ends_with(".yaml") {
            read_value_from_yaml_file(&file)?
        } else {
            bail!("Unsupported input file `{file}`. Must be json or yaml.")
        };
        engine.set_input(input);
    }

    // Note: The `eval_query` function is used below since it produces output
    // in the same format as OPA. It also allows evaluating arbitrary statements
    // as queries.
    //
    // Most applications will want to use `eval_rule` instead.
    // It is faster since it does not have to parse the query string.
    // It also returns the value of the rule directly and thus is easier
    // to use.
    let results = engine.eval_query(query, enable_tracing)?;

    println!("{}", serde_json::to_string_pretty(&results)?);

    #[cfg(feature = "coverage")]
    if coverage {
        let report = engine.get_coverage_report()?;
        println!("{}", report.to_string_pretty()?);
    }

    Ok(())
}

fn rego_lex(file: String, verbose: bool) -> Result<()> {
    use regorus::unstable::*;

    // Create source.
    #[cfg(feature = "std")]
    let source = Source::from_file(file)?;

    #[cfg(not(feature = "std"))]
    let source = Source::from_contents(file.clone(), read_file(&file)?)?;

    // Create lexer.
    let mut lexer = Lexer::new(&source);

    // Read tokens until EOF.
    loop {
        let token = lexer.next_token()?;
        if token.0 == TokenKind::Eof {
            break;
        }

        if verbose {
            // Print each token's line and mark with with ^.
            println!("{}", token.1.message("", ""));
        }

        // Print the token.
        println!("{token:?}");
    }
    Ok(())
}

fn rego_parse(file: String, v0: bool) -> Result<()> {
    use regorus::unstable::*;

    // Create source.
    #[cfg(feature = "std")]
    let source = Source::from_file(file)?;

    #[cfg(not(feature = "std"))]
    let source = Source::from_contents(file.clone(), read_file(&file)?)?;

    // Create a parser and parse the source.
    let mut parser = Parser::new(&source)?;

    if !v0 {
        parser.enable_rego_v1()?;
    }

    let ast = parser.parse()?;
    println!("{ast:#?}");

    Ok(())
}

#[allow(unused_variables)]
fn rego_ast(file: String) -> Result<()> {
    #[cfg(feature = "ast")]
    {
        // Create engine.
        let mut engine = regorus::Engine::new();

        // Create source.
        #[cfg(feature = "std")]
        engine.add_policy_from_file(file)?;

        #[cfg(not(feature = "std"))]
        engine.add_policy(file.clone(), read_file(&file)?)?;

        let ast = engine.get_ast_as_json()?;

        println!("{ast}");
        Ok(())
    }

    #[cfg(not(feature = "ast"))]
    {
        bail!("`ast` feature must be enabled");
    }
}

#[derive(clap::Subcommand)]
enum RegorusCommand {
    /// Parse a Rego policy and dump AST.
    Ast {
        /// Rego policy file.
        file: String,
    },

    /// Evaluate a Rego Query.
    Eval {
        /// OPA bundle directories or gzip-compressed tar archives.
        #[arg(long, short, value_name = "bundle")]
        bundles: Vec<String>,

        /// Policy or data files. Rego, json or yaml.
        #[arg(long, short, value_name = "policy.rego|data.json|data.yaml")]
        data: Vec<String>,

        /// Input file. json or yaml.
        #[arg(long, short, value_name = "input.rego")]
        input: Option<String>,

        /// Query. Rego query block.
        query: String,

        /// Enable tracing.
        #[arg(long, short)]
        trace: bool,

        /// Perform non-strict evaluation. (default behavior of OPA).
        #[arg(long, short)]
        non_strict: bool,

        /// Display coverage information
        #[cfg(feature = "coverage")]
        #[arg(long, short)]
        coverage: bool,

        /// Turn on Rego language v0.
        #[arg(long)]
        v0: bool,
    },

    /// Tokenize a Rego policy.
    Lex {
        /// Rego policy file.
        file: String,

        /// Verbose output.
        #[arg(long, short)]
        verbose: bool,
    },

    /// Parse a Rego policy.
    Parse {
        /// Rego policy file.
        file: String,

        /// Turn on Rego language v0.
        #[arg(long)]
        v0: bool,
    },

    /// Evaluate an Azure Policy definition against a resource.
    #[cfg(feature = "azure_policy")]
    AzurePolicyEval {
        /// Azure Policy definition JSON file.
        #[arg(long)]
        policy_definition: String,

        /// ARM resource JSON file to evaluate.
        #[arg(long)]
        resource: String,

        /// Aliases JSON file (provider aliases).
        #[arg(long)]
        aliases: String,

        /// Policy parameters as a JSON string.
        #[arg(long)]
        parameters: Option<String>,

        /// API version for alias path selection.
        #[arg(long)]
        api_version: Option<String>,
    },

    /// List aliases from an alias registry file.
    #[cfg(feature = "azure_policy")]
    AzurePolicyAliases {
        /// Aliases JSON file (provider aliases).
        #[arg(long)]
        aliases: String,

        /// Filter aliases by resource type prefix.
        #[arg(long)]
        resource_type: Option<String>,
    },
}

#[derive(clap::Parser)]
#[command(author, version, about, long_about = None)]
struct Cli {
    #[command(subcommand)]
    command: RegorusCommand,
}

fn main() -> Result<()> {
    use clap::Parser;

    // Parse and dispatch command.
    let cli = Cli::parse();
    match cli.command {
        RegorusCommand::Eval {
            bundles,
            data,
            input,
            query,
            trace,
            non_strict,
            #[cfg(feature = "coverage")]
            coverage,
            v0,
        } => rego_eval(
            &bundles,
            &data,
            input,
            query,
            trace,
            non_strict,
            #[cfg(feature = "coverage")]
            coverage,
            v0,
        ),
        RegorusCommand::Lex { file, verbose } => rego_lex(file, verbose),
        RegorusCommand::Parse { file, v0 } => rego_parse(file, v0),
        RegorusCommand::Ast { file } => rego_ast(file),
        #[cfg(feature = "azure_policy")]
        RegorusCommand::AzurePolicyEval {
            policy_definition,
            resource,
            aliases,
            parameters,
            api_version,
        } => azure_policy::azure_policy_eval(
            policy_definition,
            resource,
            aliases,
            parameters,
            api_version,
        ),
        #[cfg(feature = "azure_policy")]
        RegorusCommand::AzurePolicyAliases {
            aliases,
            resource_type,
        } => azure_policy::azure_policy_aliases(aliases, resource_type),
    }
}
