//! `cargo xtask schemas`: validates the golden export documents of
//! `corro-export` against the official CycloneDX, SPDX and SARIF JSON schemas.
//!
//! Every schema file is pinned by URL and SHA-256, recorded when it was added
//! here. Files are downloaded once with `curl` into `<target>/schemas/` and
//! checked against their pin on every run; a mismatch is an error. Schemas are
//! never fetched while validating: `$ref`s to sibling schema files resolve to
//! pinned files registered under their `$id`.

use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::Value;
use sha2::{Digest, Sha256};

/// One pinned schema file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Pin {
    /// File name in the cache directory; unique across all pins.
    pub file: &'static str,
    /// Download URL (HTTPS).
    pub url: &'static str,
    /// SHA-256 of the file, lowercase hex.
    pub sha256: &'static str,
}

/// A schema file referenced from a root schema by its `$id`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Resource {
    /// The `$id` the root schema's `$ref`s resolve to.
    pub uri: &'static str,
    /// The pinned file.
    pub pin: Pin,
}

/// A root schema, the files it references, and the golden documents it applies to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SchemaSet {
    /// Display name.
    pub name: &'static str,
    /// File-name suffix of the golden documents validated with this set.
    pub suffix: &'static str,
    /// The root schema.
    pub root: Pin,
    /// Referenced schema files.
    pub resources: &'static [Resource],
}

/// Golden documents, relative to the workspace root.
pub const GOLDEN_DIR: &str = "crates/corro-export/tests/golden";

/// A schema of a product document (`corro.*`), kept in the repository.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProductSchema {
    /// The document's `schema` member.
    pub schema: &'static str,
    /// The schema file, relative to the workspace root.
    pub file: &'static str,
}

/// Product documents with a schema in the repository; validated offline.
pub const PRODUCT_SCHEMAS: &[ProductSchema] = &[ProductSchema {
    schema: "corro.scan/v1",
    file: "crates/corro-export/schemas/corro.scan-v1.schema.json",
}];

/// A file of the CycloneDX specification repository at tag `$tag`.
macro_rules! cyclonedx {
    ($tag:literal, $file:literal) => {
        concat!(
            "https://raw.githubusercontent.com/CycloneDX/specification/",
            $tag,
            "/schema/",
            $file
        )
    };
}

/// Every schema set, pinned on 2026-12-30: CycloneDX 1.7.2 and 1.6.2, SPDX 2.3, SARIF 2.1.0
/// (OASIS errata 01).
pub const SETS: &[SchemaSet] = &[
    SchemaSet {
        name: "CycloneDX 1.7",
        suffix: ".cdx-1.7.json",
        root: Pin {
            file: "cyclonedx-1.7.2-bom-1.7.schema.json",
            url: cyclonedx!("1.7.2", "bom-1.7.schema.json"),
            sha256: "73308edec3ab2d38bfffd993e96a042b594314143b6971a6e9ed98bbb6bd76ce",
        },
        resources: &[
            Resource {
                uri: "http://cyclonedx.org/schema/spdx.schema.json",
                pin: Pin {
                    file: "cyclonedx-1.7.2-spdx.schema.json",
                    url: cyclonedx!("1.7.2", "spdx.schema.json"),
                    sha256: "4b345e2329f209f34e960ae2a8e7cb46a166907e6a45e94978565925dc47b359",
                },
            },
            Resource {
                uri: "http://cyclonedx.org/schema/jsf-0.82.schema.json",
                pin: Pin {
                    file: "cyclonedx-1.7.2-jsf-0.82.schema.json",
                    url: cyclonedx!("1.7.2", "jsf-0.82.schema.json"),
                    sha256: "8bae002c25e723db7ee1f26afde680ae1a2b1a8f6b4b4b0fd65dc3becb090aae",
                },
            },
            Resource {
                uri: "http://cyclonedx.org/schema/cryptography-defs.schema.json",
                pin: Pin {
                    file: "cyclonedx-1.7.2-cryptography-defs.schema.json",
                    url: cyclonedx!("1.7.2", "cryptography-defs.schema.json"),
                    sha256: "027b059a729a06d591bac79a584ef04f83fc32d91a826fdba6ad3c98a10e5b44",
                },
            },
        ],
    },
    SchemaSet {
        name: "CycloneDX 1.6",
        suffix: ".cdx-1.6.json",
        root: Pin {
            file: "cyclonedx-1.6.2-bom-1.6.schema.json",
            url: cyclonedx!("1.6.2", "bom-1.6.schema.json"),
            sha256: "18f57f7482593bad9f21b4feed09084640cbeff419d62ad5090c5ceccca5b37d",
        },
        resources: &[
            Resource {
                uri: "http://cyclonedx.org/schema/spdx.schema.json",
                pin: Pin {
                    file: "cyclonedx-1.6.2-spdx.schema.json",
                    url: cyclonedx!("1.6.2", "spdx.schema.json"),
                    sha256: "c41917196639055e9f9670811bac23ef777732144f3ff5a2f39686f61580dbe6",
                },
            },
            Resource {
                uri: "http://cyclonedx.org/schema/jsf-0.82.schema.json",
                pin: Pin {
                    file: "cyclonedx-1.6.2-jsf-0.82.schema.json",
                    url: cyclonedx!("1.6.2", "jsf-0.82.schema.json"),
                    sha256: "8bae002c25e723db7ee1f26afde680ae1a2b1a8f6b4b4b0fd65dc3becb090aae",
                },
            },
        ],
    },
    SchemaSet {
        name: "SPDX 2.3",
        suffix: ".spdx.json",
        root: Pin {
            file: "spdx-2.3-spdx-schema.json",
            url: "https://raw.githubusercontent.com/spdx/spdx-spec/v2.3/schemas/spdx-schema.json",
            sha256: "239208b7ac287b3cf5d9a9af23f9d69863971102a5e1587a27a398b43490b89b",
        },
        resources: &[],
    },
    SchemaSet {
        name: "SARIF 2.1.0",
        suffix: ".sarif",
        root: Pin {
            file: "sarif-2.1.0-errata01-sarif-schema-2.1.0.json",
            url: "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json",
            sha256: "c3b4bb2d6093897483348925aaa73af03b3e3f4bd4ca38cef26dcb4212a2682e",
        },
        resources: &[],
    },
];

/// The schema set for a golden document, by file-name suffix.
pub fn set_for(file_name: &str) -> Option<&'static SchemaSet> {
    SETS.iter().find(|set| file_name.ends_with(set.suffix))
}

/// True for a product document (`schema` member `corro.*`), which has no official schema.
pub fn is_product_document(document: &Value) -> bool {
    document
        .get("schema")
        .and_then(Value::as_str)
        .is_some_and(|schema| schema.starts_with("corro."))
}

/// A failure of `cargo xtask schemas`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Failure {
    /// A file could not be read, downloaded or parsed.
    Io(String),
    /// A downloaded or cached schema file does not match its pin.
    PinMismatch {
        /// The pinned file.
        file: String,
        /// SHA-256 found.
        found: String,
    },
    /// A golden document matches no schema set and is not a product document.
    Unclassified(String),
    /// A schema set has no golden document.
    Unused(String),
    /// A document is not valid against its schema.
    Invalid {
        /// The document.
        document: String,
        /// Validation errors.
        errors: Vec<String>,
    },
    /// A known-invalid negative-control document unexpectedly validated (m15).
    NegativeControlPassed(String),
}

impl fmt::Display for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(detail) => f.write_str(detail),
            Self::PinMismatch { file, found } => {
                write!(f, "{file} has SHA-256 {found}, which differs from its pin")
            }
            Self::Unclassified(name) => write!(
                f,
                "{name} matches no schema set and has no corro.* schema member"
            ),
            Self::Unused(name) => write!(f, "schema set {name} validates no golden document"),
            Self::Invalid { document, errors } => {
                write!(f, "{document} is not valid:")?;
                for error in errors {
                    write!(f, "\n  {error}")?;
                }
                Ok(())
            }
            Self::NegativeControlPassed(name) => {
                write!(
                    f,
                    "negative control for schema {name} unexpectedly validated"
                )
            }
        }
    }
}

/// What a successful run checked.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Report {
    /// Validated documents with their schema set.
    pub validated: Vec<(String, &'static str)>,
    /// Product documents validated against their schema in the repository.
    pub product_validated: Vec<(String, &'static str)>,
    /// Product documents without a schema in the repository.
    pub product: Vec<String>,
}

fn hex_sha256(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// The schema cache: `$CARGO_TARGET_DIR/schemas`, or `<root>/target/schemas`.
pub fn cache_dir(root: &Path) -> PathBuf {
    std::env::var_os("CARGO_TARGET_DIR")
        .map_or_else(|| root.join("target"), PathBuf::from)
        .join("schemas")
}

/// Returns the pinned file's bytes, downloading it into `cache` when missing.
pub fn fetch(pin: &Pin, cache: &Path) -> Result<Vec<u8>, Failure> {
    let path = cache.join(pin.file);
    if let Ok(bytes) = fs::read(&path) {
        return check_pin(pin, bytes);
    }
    fs::create_dir_all(cache).map_err(|e| Failure::Io(format!("{}: {e}", cache.display())))?;
    let partial = cache.join(format!("{}.part", pin.file));
    let status = Command::new("curl")
        .args([
            "--fail",
            "--silent",
            "--show-error",
            "--location",
            "--proto",
            "=https",
            "--tlsv1.2",
            "--max-time",
            "120",
            "--output",
        ])
        .arg(&partial)
        .arg(pin.url)
        .status()
        .map_err(|e| Failure::Io(format!("cannot run curl for {}: {e}", pin.url)))?;
    if !status.success() {
        return Err(Failure::Io(format!(
            "curl failed ({status}) for {}",
            pin.url
        )));
    }
    let bytes =
        fs::read(&partial).map_err(|e| Failure::Io(format!("{}: {e}", partial.display())))?;
    let bytes = check_pin(pin, bytes)?;
    fs::rename(&partial, &path).map_err(|e| Failure::Io(format!("{}: {e}", path.display())))?;
    Ok(bytes)
}

fn check_pin(pin: &Pin, bytes: Vec<u8>) -> Result<Vec<u8>, Failure> {
    let found = hex_sha256(&bytes);
    if found == pin.sha256 {
        Ok(bytes)
    } else {
        Err(Failure::PinMismatch {
            file: pin.file.to_owned(),
            found,
        })
    }
}

fn parse(name: &str, bytes: &[u8]) -> Result<Value, Failure> {
    serde_json::from_slice(bytes).map_err(|e| Failure::Io(format!("{name}: not JSON: {e}")))
}

/// The golden documents, sorted by file name.
pub fn golden_documents(root: &Path) -> Result<Vec<(String, Value)>, Failure> {
    let dir = root.join(GOLDEN_DIR);
    let entries = fs::read_dir(&dir).map_err(|e| Failure::Io(format!("{}: {e}", dir.display())))?;
    let mut documents = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|e| Failure::Io(format!("{}: {e}", dir.display())))?;
        let name = entry.file_name().to_string_lossy().into_owned();
        let bytes = fs::read(entry.path()).map_err(|e| Failure::Io(format!("{name}: {e}")))?;
        documents.push((name.clone(), parse(&name, &bytes)?));
    }
    documents.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(documents)
}

/// Golden documents by kind, as indexes into the document list.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Classes {
    /// Documents with an official schema, and that schema's set.
    pub validated: Vec<(&'static SchemaSet, usize)>,
    /// Product documents.
    pub product: Vec<usize>,
}

/// Assigns every golden document to a schema set or to the product documents.
pub fn classify(documents: &[(String, Value)]) -> Result<Classes, Vec<Failure>> {
    let mut validated = Vec::new();
    let mut product = Vec::new();
    let mut failures = Vec::new();
    for (index, (name, document)) in documents.iter().enumerate() {
        match set_for(name) {
            Some(set) => validated.push((set, index)),
            None if is_product_document(document) => product.push(index),
            None => failures.push(Failure::Unclassified(name.clone())),
        }
    }
    for set in SETS {
        if !validated.iter().any(|(used, _)| used.name == set.name) {
            failures.push(Failure::Unused(set.name.to_owned()));
        }
    }
    if failures.is_empty() {
        Ok(Classes { validated, product })
    } else {
        Err(failures)
    }
}

fn validator(set: &SchemaSet, cache: &Path) -> Result<jsonschema::Validator, Failure> {
    let root = parse(set.root.file, &fetch(&set.root, cache)?)?;
    let build_error = |e: &dyn fmt::Display| Failure::Io(format!("{}: {e}", set.name));
    let mut resources = Vec::new();
    for resource in set.resources {
        resources.push((
            resource.uri,
            parse(resource.pin.file, &fetch(&resource.pin, cache)?)?,
        ));
    }
    let mut builder = jsonschema::Registry::new();
    for (uri, contents) in resources {
        builder = builder.add(uri, contents).map_err(|e| build_error(&e))?;
    }
    let registry = builder.prepare().map_err(|e| build_error(&e))?;
    jsonschema::options()
        .with_registry(&registry)
        .should_validate_formats(true)
        .build(&root)
        .map_err(|e| build_error(&e))
}

/// The repository schema of a product document, by its `schema` member.
pub fn product_schema_for(document: &Value) -> Option<&'static ProductSchema> {
    let name = document.get("schema").and_then(Value::as_str)?;
    PRODUCT_SCHEMAS.iter().find(|schema| schema.schema == name)
}

fn errors_of(validator: &jsonschema::Validator, document: &Value) -> Vec<String> {
    validator
        .iter_errors(document)
        .map(|error| format!("{error} (at {})", error.instance_path()))
        .collect()
}

/// Ensures a deliberately invalid document is rejected by `validator` (m15).
pub fn check_negative_control(
    name: &str,
    validator: &jsonschema::Validator,
    invalid: &Value,
) -> Result<(), Failure> {
    if errors_of(validator, invalid).is_empty() {
        Err(Failure::NegativeControlPassed(name.to_owned()))
    } else {
        Ok(())
    }
}

/// A deliberately invalid document for an official schema set (m15).
pub fn negative_control_for(set_name: &str) -> Value {
    match set_name {
        "CycloneDX 1.7" | "CycloneDX 1.6" => {
            serde_json::json!({"bomFormat": "NOT-CycloneDX", "specVersion": 123, "components": "wrong"})
        }
        "SPDX 2.3" => {
            serde_json::json!({"spdxVersion": "SPDX-9.9", "SPDXID": "SPDXRef-DOCUMENT"})
        }
        "SARIF 2.1.0" => serde_json::json!({"version": "9.9.9"}),
        _ => serde_json::json!({"invalid": true}),
    }
}

/// Product documents checked by [`validate_products`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProductCheck {
    /// Documents valid against their repository schema, with the schema name.
    pub validated: Vec<(String, &'static str)>,
    /// Product documents without a repository schema.
    pub without_schema: Vec<String>,
}

/// Validates the product documents among `documents` (by index) that have a schema in the
/// repository. Needs no network. Every product schema must validate at least one document.
pub fn validate_products(
    root: &Path,
    documents: &[(String, Value)],
    product: &[usize],
) -> Result<ProductCheck, Vec<Failure>> {
    let mut check = ProductCheck::default();
    let mut failures = Vec::new();
    for schema in PRODUCT_SCHEMAS {
        let path = root.join(schema.file);
        let validator = fs::read(&path)
            .map_err(|e| Failure::Io(format!("{}: {e}", path.display())))
            .and_then(|bytes| parse(schema.file, &bytes))
            .and_then(|value| {
                jsonschema::options()
                    .should_validate_formats(true)
                    .build(&value)
                    .map_err(|e| Failure::Io(format!("{}: {e}", schema.file)))
            });
        let validator = match validator {
            Ok(validator) => validator,
            Err(failure) => {
                failures.push(failure);
                continue;
            }
        };
        let mut used = false;
        for index in product {
            let (name, document) = &documents[*index];
            if product_schema_for(document).map(|s| s.schema) != Some(schema.schema) {
                continue;
            }
            used = true;
            let errors = errors_of(&validator, document);
            if errors.is_empty() {
                check.validated.push((name.clone(), schema.schema));
            } else {
                failures.push(Failure::Invalid {
                    document: name.clone(),
                    errors,
                });
            }
        }
        if !used {
            failures.push(Failure::Unused(schema.schema.to_owned()));
        }
        if let Err(failure) = check_negative_control(
            schema.schema,
            &validator,
            &serde_json::json!({"schema": schema.schema}),
        ) {
            failures.push(failure);
        }
    }
    for index in product {
        let (name, document) = &documents[*index];
        if product_schema_for(document).is_none() {
            check.without_schema.push(name.clone());
        }
    }
    if failures.is_empty() {
        Ok(check)
    } else {
        Err(failures)
    }
}

/// Downloads (when needed) and checks every pinned schema, then validates every golden document.
pub fn run(root: &Path) -> Result<Report, Vec<Failure>> {
    let documents = golden_documents(root).map_err(|f| vec![f])?;
    let Classes { validated, product } = classify(&documents)?;
    let cache = cache_dir(root);
    let mut report = Report::default();
    let mut failures = Vec::new();
    match validate_products(root, &documents, &product) {
        Ok(check) => {
            report.product_validated = check.validated;
            report.product = check.without_schema;
        }
        Err(product_failures) => failures.extend(product_failures),
    }
    for set in SETS {
        let validator = match validator(set, &cache) {
            Ok(validator) => validator,
            Err(failure) => {
                failures.push(failure);
                continue;
            }
        };
        if let Err(failure) =
            check_negative_control(set.name, &validator, &negative_control_for(set.name))
        {
            failures.push(failure);
            continue;
        }
        for (_, index) in validated.iter().filter(|(used, _)| used.name == set.name) {
            let (name, document) = &documents[*index];
            let errors = errors_of(&validator, document);
            if errors.is_empty() {
                report.validated.push((name.clone(), set.name));
            } else {
                failures.push(Failure::Invalid {
                    document: name.clone(),
                    errors,
                });
            }
        }
    }
    if failures.is_empty() {
        Ok(report)
    } else {
        Err(failures)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pins_are_https_urls_with_lowercase_sha256_and_unique_files() {
        let mut files = std::collections::BTreeSet::new();
        for set in SETS {
            let pins = std::iter::once(&set.root).chain(set.resources.iter().map(|r| &r.pin));
            for pin in pins {
                assert!(pin.url.starts_with("https://"), "{}", pin.url);
                assert!(pin.url.ends_with(".json"), "{}", pin.url);
                assert_eq!(pin.sha256.len(), 64, "{}", pin.file);
                assert!(
                    pin.sha256
                        .bytes()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
                    "{}",
                    pin.file
                );
                assert!(files.insert(pin.file), "duplicate cache file {}", pin.file);
            }
        }
    }

    #[test]
    fn a_wrong_pin_is_refused() {
        let pin = Pin {
            file: "x.json",
            url: "https://example.invalid/x.json",
            sha256: "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
        };
        assert!(check_pin(&pin, b"abc".to_vec()).is_ok());
        assert!(matches!(
            check_pin(&pin, b"abd".to_vec()),
            Err(Failure::PinMismatch { .. })
        ));
    }
}
