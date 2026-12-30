//! INV-17: when lockfiles disagree on a component's checksum, the checksum is withheld, in
//! every ecosystem. Agreeing lockfiles keep it.

use corro_engine_sca::analyze;
use corro_plugin_sdk::{Component, Ecosystem, InputFile};

fn file(path: &str, text: &str) -> InputFile {
    InputFile {
        path: path.to_owned(),
        bytes: text.as_bytes().to_vec(),
    }
}

fn component<'a>(components: &'a [Component], ecosystem: Ecosystem, name: &str) -> &'a Component {
    components
        .iter()
        .find(|c| c.ecosystem == ecosystem && c.name == name)
        .unwrap_or_else(|| panic!("{name} is in the inventory"))
}

fn assert_withheld(files: &[InputFile], ecosystem: Ecosystem, name: &str) {
    let output = analyze(files);
    let found = component(&output.components, ecosystem, name);
    assert!(found.checksum_withheld, "{name}: {found:?}");
    assert!(found.checksums.is_empty(), "{name}: {found:?}");
    assert!(!found.lockfiles.is_empty());
}

fn assert_kept(files: &[InputFile], ecosystem: Ecosystem, name: &str) {
    let output = analyze(files);
    let found = component(&output.components, ecosystem, name);
    assert!(!found.checksum_withheld, "{name}: {found:?}");
    assert!(!found.checksums.is_empty(), "{name}: {found:?}");
}

fn cargo_lock(checksum: &str) -> String {
    format!(
        "version = 4\n\n[[package]]\nname = \"libc\"\nversion = \"0.2.155\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"{checksum}\"\n"
    )
}

#[test]
fn cargo() {
    let a = "37fc29779165b637afe74b2938e6fd681e5234e3d88db51b3e85f745aaf89325";
    let b = "785a95d3b49f98fda775d9a231451edec8677bed7c05fb2def6bbd03035cb431";
    let agree = [
        file("x/Cargo.lock", &cargo_lock(a)),
        file("y/Cargo.lock", &cargo_lock(a)),
    ];
    assert_kept(&agree, Ecosystem::Cargo, "libc");
    let disagree = [
        file("x/Cargo.lock", &cargo_lock(a)),
        file("y/Cargo.lock", &cargo_lock(b)),
    ];
    assert_withheld(&disagree, Ecosystem::Cargo, "libc");
}

fn npm_lock(integrity: &str) -> String {
    format!(
        r#"{{"lockfileVersion": 3, "packages": {{"node_modules/ms": {{"version": "2.1.3", "resolved": "https://registry.npmjs.org/ms/-/ms-2.1.3.tgz", "integrity": "{integrity}"}}}}}}"#
    )
}

#[test]
fn npm() {
    let a = "sha512-AhhqqiiVvmtZONU7SaiGfIWZPlX/xP8sMSvP9tZBFN57KrF9enaFkrdkGEm4A8Sd9DCuoj+AXH/gqQOXT4Pcxg==";
    let b = "sha512-hb+xdro+MNNSQ28klZnt8k+t3BNgjMEp2ZYgQHhdvt38M8AWPRRhBItOpj+hgPVbcBJHb2u84m4Y6wkyyS6xow==";
    let agree = [
        file("x/package-lock.json", &npm_lock(a)),
        file("y/npm-shrinkwrap.json", &npm_lock(a)),
    ];
    assert_kept(&agree, Ecosystem::Npm, "ms");
    let disagree = [
        file("x/package-lock.json", &npm_lock(a)),
        file("y/package-lock.json", &npm_lock(b)),
    ];
    assert_withheld(&disagree, Ecosystem::Npm, "ms");

    // Two copies of one package inside a single lockfile disagree as well.
    let nested = format!(
        r#"{{"lockfileVersion": 3, "packages": {{
            "node_modules/ms": {{"version": "2.1.3", "integrity": "{a}"}},
            "node_modules/debug/node_modules/ms": {{"version": "2.1.3", "integrity": "{b}"}}}}}}"#
    );
    assert_withheld(&[file("package-lock.json", &nested)], Ecosystem::Npm, "ms");
}

#[test]
fn go() {
    let go_mod = "module example.com/m\n\ngo 1.22\n\nrequire golang.org/x/sys v0.21.0\n";
    let a = "golang.org/x/sys v0.21.0 h1:1r3fed7Di2e1dGeinWjo7dFtkEhgXeXLmuuWDzRQ0o8=\n";
    let b = "golang.org/x/sys v0.21.0 h1:lMbrDOkIJubs3fCmOm7oTLhB8u1a5xAZ2qEKeSNBnGA=\n";
    let agree = [
        file("x/go.mod", go_mod),
        file("x/go.sum", a),
        file("y/go.mod", go_mod),
        file("y/go.sum", a),
    ];
    assert_kept(&agree, Ecosystem::Go, "golang.org/x/sys");
    let disagree = [
        file("x/go.mod", go_mod),
        file("x/go.sum", a),
        file("y/go.mod", go_mod),
        file("y/go.sum", b),
    ];
    assert_withheld(&disagree, Ecosystem::Go, "golang.org/x/sys");
    let one_file = [file("go.mod", go_mod), file("go.sum", &format!("{a}{b}"))];
    assert_withheld(&one_file, Ecosystem::Go, "golang.org/x/sys");

    // A replacement moves the checksum to the replacement module.
    let replaced = "module example.com/m\n\nrequire golang.org/x/sys v0.21.0\n\nreplace golang.org/x/sys => example.com/sys-fork v0.21.1\n";
    let forked = "example.com/sys-fork v0.21.1 h1:lMbrDOkIJubs3fCmOm7oTLhB8u1a5xAZ2qEKeSNBnGA=\n";
    let both = [
        file("x/go.mod", go_mod),
        file("x/go.sum", a),
        file("z/go.mod", replaced),
        file("z/go.sum", &format!("{a}{forked}")),
    ];
    assert_kept(&both, Ecosystem::Go, "golang.org/x/sys");
    assert_kept(&both, Ecosystem::Go, "example.com/sys-fork");
}

#[test]
fn pypi() {
    let a = "sha256:475beb2327ffa4d028bf1e79d9a17e9a66f560b6827e6c314bfa31ac4b5a8f63";
    let b = "sha256:6a26a925466bec5c7fbacf1f0934b9d3ac1afef859fd33540251f9d1dfed6756";
    let poetry = format!(
        "[[package]]\nname = \"attrs\"\nversion = \"23.2.0\"\nfiles = [{{file = \"attrs-23.2.0.tar.gz\", hash = \"{a}\"}}]\n\n[metadata]\nlock-version = \"2.0\"\n"
    );
    let uv = format!(
        "version = 1\n\n[[package]]\nname = \"attrs\"\nversion = \"23.2.0\"\nsource = {{ registry = \"https://pypi.org/simple\" }}\nsdist = {{ url = \"https://files.example/attrs-23.2.0.tar.gz\", hash = \"{a}\" }}\n"
    );
    let agree = [
        file("x/poetry.lock", &poetry),
        file("y/uv.lock", &uv),
        file("z/requirements.txt", &format!("attrs==23.2.0 --hash={a}\n")),
    ];
    assert_kept(&agree, Ecosystem::PyPi, "attrs");
    let disagree = [
        file("x/poetry.lock", &poetry),
        file("z/requirements.txt", &format!("Attrs==23.2.0 --hash={b}\n")),
    ];
    assert_withheld(&disagree, Ecosystem::PyPi, "attrs");
}
