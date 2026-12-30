use std::path::{Path, PathBuf};

use xtask::schemas::{Classes, SETS, classify, golden_documents};

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("..")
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
