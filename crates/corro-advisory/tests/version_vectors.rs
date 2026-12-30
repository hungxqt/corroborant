//! Vector tables for version ordering, one per ecosystem (M6 6.3).
//!
//! Each table lists versions in strictly ascending order; every pair is checked, not only
//! neighbours. Equal pairs and rejected strings follow.

use std::cmp::Ordering;

use corro_advisory::version::{Version, VersionScheme};
use corro_model::Ecosystem;

fn parse(ecosystem: Ecosystem, text: &str) -> Version {
    Version::for_ecosystem(ecosystem, text)
        .unwrap_or_else(|error| panic!("{ecosystem:?} `{text}`: {error}"))
}

fn assert_ascending(ecosystem: Ecosystem, table: &[&str]) {
    let versions: Vec<Version> = table.iter().map(|text| parse(ecosystem, text)).collect();
    for (i, left) in versions.iter().enumerate() {
        for (j, right) in versions.iter().enumerate() {
            assert_eq!(
                left.compare(right),
                Some(i.cmp(&j)),
                "{ecosystem:?}: `{}` vs `{}`",
                table[i],
                table[j]
            );
        }
    }
}

fn assert_equal(ecosystem: Ecosystem, pairs: &[(&str, &str)]) {
    for (left, right) in pairs {
        let (a, b) = (parse(ecosystem, left), parse(ecosystem, right));
        assert_eq!(
            a.compare(&b),
            Some(Ordering::Equal),
            "{ecosystem:?}: `{left}` vs `{right}`"
        );
        assert_eq!(a, b, "{ecosystem:?}: `{left}` == `{right}`");
    }
}

fn assert_rejected(ecosystem: Ecosystem, table: &[&str]) {
    for text in table {
        let error = match Version::for_ecosystem(ecosystem, text) {
            Ok(version) => panic!("{ecosystem:?} accepted `{text}` as `{version}`"),
            Err(error) => error,
        };
        assert_eq!(error.scheme(), VersionScheme::of(ecosystem));
    }
}

/// SemVer 2.0.0, section 11 examples, shared by every SemVer ecosystem.
const SEMVER_SPEC: &[&str] = &[
    "1.0.0-alpha",
    "1.0.0-alpha.1",
    "1.0.0-alpha.beta",
    "1.0.0-beta",
    "1.0.0-beta.2",
    "1.0.0-beta.11",
    "1.0.0-rc.1",
    "1.0.0",
    "2.0.0",
    "2.1.0",
    "2.1.1",
];

#[test]
fn semver_specification_order_holds_for_every_semver_ecosystem() {
    for ecosystem in [Ecosystem::Cargo, Ecosystem::Npm, Ecosystem::Go] {
        assert_ascending(ecosystem, SEMVER_SPEC);
    }
}

#[test]
fn crates_io_vectors() {
    assert_ascending(
        Ecosystem::Cargo,
        &[
            "0.0.0",
            "0.0.1",
            "0.1.0-alpha.0",
            "0.1.0-alpha.2",
            "0.1.0-alpha.10",
            "0.1.0-alpha.x",
            "0.1.0",
            "0.1.9",
            "0.1.10",
            "0.2.0",
            "1.0.0-0",
            "1.0.0-0.3.7",
            "1.0.0-x.7.z.92",
            "1.0.0-x-y-z.--",
            "1.0.0",
            "1.9.0",
            "1.10.0",
            "10.0.0",
            "18446744073709551615.0.0",
        ],
    );
    assert_equal(
        Ecosystem::Cargo,
        &[
            ("1.0.0", "1.0.0+20130313144700"),
            ("1.0.0-beta+exp.sha.5114f85", "1.0.0-beta"),
            ("1.0.0+a", "1.0.0+b"),
            ("v1.2.3", "1.2.3"),
        ],
    );
    assert_rejected(
        Ecosystem::Cargo,
        &[
            "",
            "1",
            "1.0",
            "1.0.0.0",
            "01.0.0",
            "1.00.0",
            "1.0.0-01",
            "1.0.0-",
            "1.0.0+",
            "1.0.0-alpha_1",
            "18446744073709551616.0.0",
            "vv1.0.0",
            "V1.0.0",
            "^1.0.0",
        ],
    );
}

#[test]
fn npm_vectors() {
    assert_ascending(
        Ecosystem::Npm,
        &[
            "0.0.1-security",
            "0.0.1",
            "1.2.3-alpha",
            "1.2.3-alpha.1",
            "1.2.3-beta",
            "1.2.3-beta.9",
            "1.2.3-beta.10",
            "1.2.3-next.20240101",
            "1.2.3-rc.0",
            "1.2.3",
            "1.2.4-0",
            "1.2.4",
            "4.17.21",
            "4.17.100",
        ],
    );
    assert_equal(
        Ecosystem::Npm,
        &[
            ("v4.17.21", "4.17.21"),
            ("1.2.3+sha.abcdef", "1.2.3"),
            ("1.2.3-rc.1+build.7", "1.2.3-rc.1"),
        ],
    );
    assert_rejected(
        Ecosystem::Npm,
        &[
            "latest",
            "^1.2.3",
            "~1.2.3",
            "=1.2.3",
            " 1.2.3",
            "1.2.x",
            "github:owner/repo#abc123",
            "file:../local-package",
            "1.2.3 - 1.2.4",
        ],
    );
}

#[test]
fn go_vectors() {
    assert_ascending(
        Ecosystem::Go,
        &[
            "v0.0.0-20170915032832-14c0d48ead0c",
            "v0.0.0-20191109021931-daa7c04131f5",
            "v0.0.0-20191109021931-daa7c04131f6",
            "v0.0.1",
            "v0.3.0",
            "v1.0.0-rc1",
            "v1.0.0",
            "v1.2.3-pre",
            "v1.2.3",
            "v1.2.4-0.20191109021931-daa7c04131f5",
            "v1.2.4-pre",
            "v1.2.4",
            "v1.10.0",
            "v2.0.0",
            "v2.0.1",
        ],
    );
    assert_equal(
        Ecosystem::Go,
        &[
            ("v2.0.0+incompatible", "v2.0.0"),
            ("v2.0.0+incompatible", "2.0.0"),
            ("v1.2.3", "1.2.3"),
            (
                "v0.0.0-20191109021931-daa7c04131f5",
                "0.0.0-20191109021931-daa7c04131f5",
            ),
        ],
    );
    assert_rejected(
        Ecosystem::Go,
        &[
            "v1", "v1.2", "v1.2.3.4", "v01.2.3", "master", "go1.21.0", "",
        ],
    );
}

#[test]
fn pypi_vectors() {
    // PEP 440, "Summary of permitted suffixes and relative ordering", followed by epochs.
    assert_ascending(
        Ecosystem::PyPi,
        &[
            "1.dev0",
            "1.0.dev456",
            "1.0a1",
            "1.0a2.dev456",
            "1.0a12.dev456",
            "1.0a12",
            "1.0b1.dev456",
            "1.0b2",
            "1.0b2.post345.dev456",
            "1.0b2.post345",
            "1.0rc1.dev456",
            "1.0rc1",
            "1.0",
            "1.0+abc.5",
            "1.0+abc.7",
            "1.0+5",
            "1.0.post456.dev34",
            "1.0.post456",
            "1.0.15",
            "1.1.dev1",
            "2.0",
            "2013.10",
            "1!0.1",
            "1!1.0",
            "2!0.0.dev0",
        ],
    );
    // Local labels: numeric segments sort above alphanumeric ones; a longer label sorts above
    // its own prefix.
    assert_ascending(
        Ecosystem::PyPi,
        &[
            "1.0+abc",
            "1.0+abc.def",
            "1.0+abc.1",
            "1.0+abc.1.2",
            "1.0+1",
        ],
    );
    assert_equal(
        Ecosystem::PyPi,
        &[
            ("1.0", "1.0.0"),
            ("1.0", "1.0.0.0"),
            ("1.0", "v1.0"),
            ("1.0", "0!1.0"),
            ("1.0a1", "1.0-alpha1"),
            ("1.0a1", "1.0.alpha.1"),
            ("1.0b2", "1.0beta2"),
            ("1.0rc1", "1.0c1"),
            ("1.0rc1", "1.0pre1"),
            ("1.0rc1", "1.0preview1"),
            ("1.0rc1", "1.0RC1"),
            ("1.0a0", "1.0a"),
            ("1.0.post0", "1.0.post"),
            ("1.0.post1", "1.0-1"),
            ("1.0.post1", "1.0.rev1"),
            ("1.0.post1", "1.0-r1"),
            ("1.0.dev0", "1.0-dev"),
            ("1.0+ubuntu.1", "1.0+ubuntu-1"),
            ("1.0+ubuntu.1", "1.0+Ubuntu_1"),
            ("1.0+abc.7", "1.0.0+abc.7"),
        ],
    );
    assert_rejected(
        Ecosystem::PyPi,
        &[
            "",
            "latest",
            "1.0.*",
            ">=1.0",
            "1.0+",
            "1.0+abc..1",
            "1.0-",
            "1.0a1b2",
            "french toast",
        ],
    );
}

#[test]
fn display_drops_the_semver_prefix_and_normalises_pep440() {
    assert_eq!(parse(Ecosystem::Go, "v1.2.3").to_string(), "1.2.3");
    assert_eq!(parse(Ecosystem::PyPi, "1.0-Alpha1").to_string(), "1.0a1");
    assert_eq!(parse(Ecosystem::PyPi, "1.0.post").to_string(), "1.0.post0");
}
