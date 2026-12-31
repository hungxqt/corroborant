use std::path::{Path, PathBuf};

use serde_json::json;
use xtask::schemas::{
    Classes, Failure, SETS, check_negative_control, classify, golden_documents,
    negative_control_for, product_schema_for, validate_products,
};

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("..")
}

#[test]
fn product_documents_with_a_repository_schema_are_valid_offline() {
    let root = workspace_root();
    let documents = golden_documents(&root).unwrap();
    let Classes { product, .. } = classify(&documents).unwrap();
    let check = validate_products(&root, &documents, &product).unwrap();
    let names: Vec<&str> = check.validated.iter().map(|(n, _)| n.as_str()).collect();
    assert!(names.contains(&"demo-app.scan.json"), "{names:?}");
    assert!(names.contains(&"demo-app.gate.json"), "{names:?}");

    // A gate result whose exit code contradicts its result is refused.
    let index = documents
        .iter()
        .position(|(name, _)| name == "demo-app.gate.json")
        .unwrap();
    let mut broken = documents.clone();
    broken[index].1["gate"]["exit_code"] = json!(0);
    assert!(product_schema_for(&broken[index].1).is_some());
    let failures = validate_products(&root, &broken, &product).unwrap_err();
    assert!(
        failures.iter().any(
            |f| matches!(f, Failure::Invalid { document, .. } if document == "demo-app.gate.json")
        ),
        "{failures:?}"
    );
}

#[test]
fn every_golden_export_document_has_a_schema_set_or_a_product_schema() {
    let documents = golden_documents(&workspace_root()).unwrap();
    let Classes { validated, product } = match classify(&documents) {
        Ok(classes) => classes,
        Err(failures) => {
            let report: Vec<String> = failures.iter().map(ToString::to_string).collect();
            panic!("{}", report.join("\n"));
        }
    };
    assert!(validated.len() >= SETS.len());
    assert!(!product.is_empty());
}

#[test]
fn negative_control_detects_a_permissive_validator() {
    let accept_all = jsonschema::options().build(&json!({})).unwrap();
    for set in SETS {
        let invalid = negative_control_for(set.name);
        assert_eq!(
            check_negative_control(set.name, &accept_all, &invalid),
            Err(Failure::NegativeControlPassed(set.name.to_owned()))
        );
    }
}
