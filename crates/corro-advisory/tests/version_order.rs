//! Property tests: each version scheme is a total order (M6 6.3).
//!
//! The generators use small numbers and short identifier lists so that equal, prefix and
//! near-equal versions come up often.

use std::cmp::Ordering;
use std::hash::{DefaultHasher, Hash, Hasher};

use corro_advisory::version::{Version, VersionScheme};
use proptest::collection::vec;
use proptest::option;
use proptest::prelude::*;
use proptest::sample::select;

fn semver_identifier() -> impl Strategy<Value = String> {
    prop_oneof![
        (0_u64..12).prop_map(|n| n.to_string()),
        select(vec![
            "a", "alpha", "b", "beta", "rc", "x-y", "A", "Z9", "-", "0a"
        ])
        .prop_map(str::to_owned),
    ]
}

fn semver_text() -> impl Strategy<Value = String> {
    (
        select(vec!["", "v"]),
        (0_u64..3, 0_u64..3, 0_u64..3),
        vec(semver_identifier(), 0..4),
        vec(select(vec!["build", "5", "sha", "incompatible"]), 0..3),
    )
        .prop_map(|(prefix, (major, minor, patch), pre, build)| {
            let mut text = format!("{prefix}{major}.{minor}.{patch}");
            if !pre.is_empty() {
                text.push('-');
                text.push_str(&pre.join("."));
            }
            if !build.is_empty() {
                text.push('+');
                text.push_str(&build.join("."));
            }
            text
        })
}

fn pep440_text() -> impl Strategy<Value = String> {
    let pre = (
        select(vec!["", ".", "-", "_"]),
        select(vec!["a", "b", "rc", "c", "alpha", "beta", "pre", "preview"]),
        option::of(0_u64..3),
    );
    let post = prop_oneof![
        Just(String::new()),
        (
            select(vec!["", ".", "-", "_"]),
            select(vec!["post", "rev", "r"]),
            option::of(0_u64..3)
        )
            .prop_map(|(sep, word, n)| format!(
                "{sep}{word}{}",
                n.map(|n| n.to_string()).unwrap_or_default()
            )),
        (0_u64..3).prop_map(|n| format!("-{n}")),
    ];
    let dev = (select(vec!["", ".", "-", "_"]), option::of(0_u64..3));
    (
        select(vec!["", "v"]),
        option::of(0_u64..3),
        vec(0_u64..3, 1..4),
        option::of(pre),
        post,
        option::of(dev),
        vec(select(vec!["abc", "1", "2", "10", "ubuntu", "Z"]), 0..3),
    )
        .prop_map(|(prefix, epoch, release, pre, post, dev, local)| {
            let mut text = prefix.to_owned();
            if let Some(epoch) = epoch {
                text.push_str(&format!("{epoch}!"));
            }
            let release: Vec<String> = release.iter().map(u64::to_string).collect();
            text.push_str(&release.join("."));
            if let Some((sep, word, n)) = pre {
                text.push_str(&format!(
                    "{sep}{word}{}",
                    n.map(|n| n.to_string()).unwrap_or_default()
                ));
            }
            text.push_str(&post);
            if let Some((sep, n)) = dev {
                text.push_str(&format!(
                    "{sep}dev{}",
                    n.map(|n| n.to_string()).unwrap_or_default()
                ));
            }
            if !local.is_empty() {
                text.push('+');
                text.push_str(&local.join("."));
            }
            text
        })
}

fn version(scheme: VersionScheme, text: &str) -> Result<Version, TestCaseError> {
    Version::parse(scheme, text).map_err(|error| TestCaseError::fail(format!("`{text}`: {error}")))
}

fn hash_of(version: &Version) -> u64 {
    let mut hasher = DefaultHasher::new();
    version.hash(&mut hasher);
    hasher.finish()
}

fn cmp(left: &Version, right: &Version) -> Result<Ordering, TestCaseError> {
    left.compare(right)
        .ok_or_else(|| TestCaseError::fail(format!("`{left}` and `{right}` are not comparable")))
}

/// Reflexivity, antisymmetry and agreement of `Eq` and `Hash` with the order.
fn check_pair(a: &Version, b: &Version) -> Result<(), TestCaseError> {
    prop_assert_eq!(cmp(a, a)?, Ordering::Equal);
    let ab = cmp(a, b)?;
    prop_assert_eq!(ab, cmp(b, a)?.reverse());
    prop_assert_eq!(a == b, ab == Ordering::Equal);
    if a == b {
        prop_assert_eq!(hash_of(a), hash_of(b));
    }
    Ok(())
}

/// Transitivity of `<=`, `<` and `==` over three versions.
fn check_triple(a: &Version, b: &Version, c: &Version) -> Result<(), TestCaseError> {
    let (ab, bc, ac) = (cmp(a, b)?, cmp(b, c)?, cmp(a, c)?);
    if ab != Ordering::Greater && bc != Ordering::Greater {
        prop_assert_ne!(ac, Ordering::Greater, "`{}` <= `{}` <= `{}`", a, b, c);
    }
    if (ab == Ordering::Less && bc != Ordering::Greater)
        || (ab != Ordering::Greater && bc == Ordering::Less)
    {
        prop_assert_eq!(ac, Ordering::Less, "`{}` < `{}` < `{}`", a, b, c);
    }
    if ab == Ordering::Equal && bc == Ordering::Equal {
        prop_assert_eq!(ac, Ordering::Equal);
    }
    Ok(())
}

/// Sorting is consistent: every neighbour pair is ordered, whatever the input order.
fn check_sort(mut versions: Vec<Version>) -> Result<(), TestCaseError> {
    let mut reversed = versions.clone();
    reversed.reverse();
    let sort = |items: &mut Vec<Version>| {
        items.sort_by(|left, right| left.compare(right).unwrap_or(Ordering::Equal));
    };
    sort(&mut versions);
    sort(&mut reversed);
    for pair in versions.windows(2) {
        prop_assert_ne!(cmp(&pair[0], &pair[1])?, Ordering::Greater);
    }
    for (left, right) in versions.iter().zip(&reversed) {
        prop_assert_eq!(cmp(left, right)?, Ordering::Equal);
    }
    Ok(())
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    #[test]
    fn semver_is_a_total_order(a in semver_text(), b in semver_text(), c in semver_text()) {
        let (a, b, c) = (
            version(VersionScheme::SemVer, &a)?,
            version(VersionScheme::SemVer, &b)?,
            version(VersionScheme::SemVer, &c)?,
        );
        check_pair(&a, &b)?;
        check_triple(&a, &b, &c)?;
    }

    #[test]
    fn pep440_is_a_total_order(a in pep440_text(), b in pep440_text(), c in pep440_text()) {
        let (a, b, c) = (
            version(VersionScheme::Pep440, &a)?,
            version(VersionScheme::Pep440, &b)?,
            version(VersionScheme::Pep440, &c)?,
        );
        check_pair(&a, &b)?;
        check_triple(&a, &b, &c)?;
    }

    #[test]
    fn semver_sorting_is_consistent(texts in vec(semver_text(), 0..24)) {
        let versions = texts
            .iter()
            .map(|text| version(VersionScheme::SemVer, text))
            .collect::<Result<Vec<_>, _>>()?;
        check_sort(versions)?;
    }

    #[test]
    fn pep440_sorting_is_consistent(texts in vec(pep440_text(), 0..24)) {
        let versions = texts
            .iter()
            .map(|text| version(VersionScheme::Pep440, text))
            .collect::<Result<Vec<_>, _>>()?;
        check_sort(versions)?;
    }

    #[test]
    fn display_round_trips(semver in semver_text(), pep440 in pep440_text()) {
        for (scheme, text) in [(VersionScheme::SemVer, semver), (VersionScheme::Pep440, pep440)] {
            let parsed = version(scheme, &text)?;
            let again = version(scheme, &parsed.to_string())?;
            prop_assert_eq!(cmp(&parsed, &again)?, Ordering::Equal);
            prop_assert_eq!(parsed.to_string(), again.to_string());
        }
    }
}
