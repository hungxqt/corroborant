use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use corro_model::Ecosystem;

use super::raw::{
    RawAdvisory, RawConfidence, RawGate, RawOsv, RawPlugins, RawProfile, RawRetention, RawSandbox,
    RawServer, RawSource,
};
use super::*;

const REFERENCE: &str = include_str!("../corro.reference.toml");

/// Tables whose keys are user-chosen names; their entries count once, as `<table>.*`.
const NAMED_TABLES: &[&str] = &["profiles"];

fn leaf_keys(table: &toml::Table, prefix: &str, out: &mut BTreeSet<String>) {
    for (key, value) in table {
        let path = if prefix.is_empty() {
            key.clone()
        } else {
            format!("{prefix}.{key}")
        };
        match value {
            toml::Value::Table(inner) if NAMED_TABLES.contains(&path.as_str()) => {
                for entry in inner.values() {
                    if let toml::Value::Table(entry) = entry {
                        leaf_keys(entry, &format!("{path}.*"), out);
                    }
                }
            }
            toml::Value::Table(inner) => leaf_keys(inner, &path, out),
            _ => {
                out.insert(path);
            }
        }
    }
}

fn keys_of(text: &str) -> BTreeSet<String> {
    let table: toml::Table = text.parse().unwrap();
    let mut keys = BTreeSet::new();
    leaf_keys(&table, "", &mut keys);
    keys
}

/// Every key the parser accepts. The struct literals are exhaustive, so a new field does not
/// compile until it is added here, and then the reference file must list it too.
fn every_key() -> RawConfig {
    RawConfig {
        data_dir: Some(PathBuf::from("/data")),
        gate: Some(RawGate {
            skew_seconds: Some(0),
        }),
        sandbox: Some(RawSandbox {
            fuel: Some(1),
            memory_bytes: Some(1),
            wall_clock_ms: Some(1),
            output_bytes: Some(1),
        }),
        plugins: Some(RawPlugins {
            dir: Some(PathBuf::from("/plugins")),
            trusted_keys: Some(PathBuf::from("/keys.json")),
        }),
        advisory: Some(RawAdvisory {
            osv: Some(RawOsv {
                url: Some("https://osv.example".into()),
                ecosystems: Some(vec!["cargo".into()]),
            }),
            kev: Some(RawSource {
                url: Some("https://kev.example".into()),
            }),
            epss: Some(RawSource {
                url: Some("https://epss.example".into()),
            }),
        }),
        retention: Some(RawRetention {
            raw_output: Some(CanonDuration::from_days(30)),
            tool_log: Some(CanonDuration::from_days(30)),
            raw_output_server: Some(CanonDuration::from_days(90)),
            tool_log_server: Some(CanonDuration::from_days(90)),
            finding_history: Some(CanonDuration::from_days(730)),
            custody: Some(CanonDuration::from_days(2555)),
            operational_log: Some(CanonDuration::from_days(30)),
        }),
        confidence: Some(RawConfidence {
            standard_bps: Some(7500),
            proof_bps: Some(9500),
            deterministic_bps: Some(9900),
        }),
        server: Some(RawServer {
            bind: Some("127.0.0.1:8080".into()),
            database_url: Some("postgres://corro_app@127.0.0.1:5432/corro".into()),
            max_body_bytes: Some(16_777_216),
            tsa_url: Some("https://tsa.example/timestamp".into()),
            web_dist_dir: Some(PathBuf::from("/web")),
        }),
        profiles: Some(BTreeMap::from([(
            "x".to_owned(),
            RawProfile {
                fail_at: Some(Severity::High),
                strict_coverage: Some(true),
                format: Some(ReportFormat::Sarif),
            },
        )])),
    }
}

#[test]
fn the_reference_file_lists_exactly_the_accepted_keys() {
    let accepted = keys_of(&toml::to_string(&every_key()).unwrap());
    assert_eq!(keys_of(REFERENCE), accepted);
    assert!(accepted.len() <= 40, "{} keys", accepted.len());
}

#[test]
fn the_reference_file_is_a_valid_configuration_of_the_defaults() {
    #[cfg(windows)]
    let owned = REFERENCE
        .replace("\"/var/", "\"C:/var/")
        .replace("\"/opt/", "\"C:/opt/");
    #[cfg(windows)]
    let reference: &str = &owned;
    #[cfg(not(windows))]
    let reference: &str = REFERENCE;
    let config = Config::parse(reference).unwrap();
    let defaults = Config::default();
    assert_eq!(config.gate, defaults.gate);
    assert_eq!(config.sandbox, defaults.sandbox);
    assert_eq!(config.advisory, defaults.advisory);
    assert_eq!(config.confidence, defaults.confidence);
    let (in_file, default) = (
        config.retention.approve(|_| false).unwrap(),
        defaults.retention.approve(|_| false).unwrap(),
    );
    for class in RetentionClass::ALL {
        assert_eq!(in_file.duration(class), default.duration(class), "{class}");
    }
    assert_eq!(in_file.tool_log(), default.tool_log());
    assert_eq!(in_file.raw_output_server(), default.raw_output_server());
    assert_eq!(in_file.tool_log_server(), default.tool_log_server());
    assert_eq!(
        config.profile(Some("nightly")).unwrap(),
        Profile {
            fail_at: Severity::Medium,
            strict_coverage: true,
            format: Some(ReportFormat::Sarif),
        }
    );
}

#[test]
fn an_empty_file_is_the_default_configuration() {
    assert_eq!(Config::parse("").unwrap(), Config::default());
    assert_eq!(
        Config::default().profile(None).unwrap(),
        BuiltinProfile::Default.settings()
    );
}

#[test]
fn unknown_keys_are_refused_everywhere() {
    for text in [
        "colour = true",
        "[gate]\nskew = 5",
        "[sandbox]\nfuel_units = 1",
        "[advisory.osv]\nmirror = \"https://x.example\"",
        "[advisory.ghsa]\nurl = \"https://x.example\"",
        "[retention]\nlogs = \"P30D\"",
        "[profiles.nightly]\nskew_seconds = 5",
        "[profile.nightly]\nfail_at = \"high\"",
    ] {
        assert!(
            matches!(Config::parse(text), Err(ConfigError::Invalid(_))),
            "{text}"
        );
    }
}

#[test]
fn wrong_types_and_values_are_refused() {
    for text in [
        "[gate]\nskew_seconds = \"5\"",
        "[sandbox]\nfuel = -1",
        "[retention]\nraw_output = \"P1Y\"",
        "[profiles.nightly]\nfail_at = \"severe\"",
        "[profiles.nightly]\nformat = \"xml\"",
    ] {
        assert!(
            matches!(Config::parse(text), Err(ConfigError::Invalid(_))),
            "{text}"
        );
    }
}

#[test]
fn skew_above_the_cap_is_a_fatal_config_error() {
    assert!(GateSettings::from_raw(300).is_ok());
    assert_eq!(
        Config::parse("[gate]\nskew_seconds = 301"),
        Err(ConfigError::Skew(SkewError::AboveCap { seconds: 301 }))
    );
}

#[test]
fn sandbox_limits_stay_within_their_ceilings() {
    let config = Config::parse("[sandbox]\nmemory_bytes = 4294967296\nfuel = 0").unwrap();
    assert_eq!(config.sandbox.memory_bytes, 4 << 30);
    assert_eq!(config.sandbox.fuel, 0);
    assert_eq!(
        Config::parse("[sandbox]\nwall_clock_ms = 3600001"),
        Err(ConfigError::AboveCeiling {
            key: "wall_clock_ms",
            value: 3_600_001,
            ceiling: 3_600_000,
        })
    );
}

#[test]
fn advisory_sources_must_be_https_p0_ecosystems() {
    assert_eq!(
        Config::parse("[advisory.kev]\nurl = \"http://mirror.example/kev.json\""),
        Err(ConfigError::NotHttps {
            key: "advisory.kev.url",
            value: "http://mirror.example/kev.json".into(),
        })
    );
    assert_eq!(
        Config::parse("[advisory.osv]\necosystems = [\"maven\"]"),
        Err(ConfigError::UnknownEcosystem("maven".into()))
    );
    let config =
        Config::parse("[advisory.osv]\necosystems = [\"pypi\", \"cargo\", \"pypi\"]").unwrap();
    assert_eq!(
        config.advisory.osv_ecosystems,
        vec![Ecosystem::Cargo, Ecosystem::PyPi]
    );
}

#[test]
fn file_profiles_inherit_the_default_and_cannot_shadow_builtins() {
    let config = Config::parse("[profiles.quick]\nformat = \"json\"").unwrap();
    assert_eq!(
        config.profile(Some("quick")).unwrap(),
        Profile {
            format: Some(ReportFormat::Json),
            ..BuiltinProfile::Default.settings()
        }
    );
    assert_eq!(
        config.profile(Some("ci-strict")).unwrap(),
        BuiltinProfile::CiStrict.settings()
    );
    assert_eq!(
        config.profile(Some("slow")),
        Err(ConfigError::UnknownProfile("slow".into()))
    );
    assert_eq!(
        Config::parse("[profiles.ci-strict]\nfail_at = \"low\""),
        Err(ConfigError::BuiltinProfileRedefined("ci-strict".into()))
    );
    assert_eq!(
        Config::parse("[profiles.Quick]\nfail_at = \"low\""),
        Err(ConfigError::InvalidProfileName("Quick".into()))
    );
    assert_eq!(
        Config::parse("[profiles.quick]\nfail_at = \"none\""),
        Err(ConfigError::InvalidFailAt("quick".into()))
    );
}

#[test]
fn shortened_retention_without_a_signed_policy_is_fatal() {
    let config = Config::parse("[retention]\nraw_output = \"PT168H\"").unwrap();
    assert_eq!(
        config.retention.shortenings(),
        vec![Shortening {
            class: RetentionClass::RawOutput,
            configured: CanonDuration::from_days(7),
            floor: CanonDuration::from_days(30),
        }]
    );
    let error = config.retention.approve(|_| false).unwrap_err();
    assert_eq!(
        error.to_string(),
        "retention.raw_output: P7D is shorter than the raw-output floor of P30D, and no signed \
         retention policy allows it"
    );
}

#[test]
fn a_missing_file_is_reported_as_not_found() {
    let path = std::env::temp_dir()
        .join("corro-config-test-does-not-exist")
        .join("corro.toml");
    assert!(matches!(Config::load(&path), Err(ConfigError::NotFound(_))));
}

#[test]
fn relative_or_empty_paths_and_url_credentials_are_refused_without_leaking_secrets() {
    for text in [
        "data_dir = \"\"",
        "data_dir = \"relative/data\"",
        "[plugins]\ndir = \"\"",
        "[plugins]\ndir = \"plugins\"",
        "[plugins]\ntrusted_keys = \"keys.json\"",
    ] {
        assert!(Config::parse(text).is_err(), "m17: must refuse {text}");
    }
    let http_secret =
        Config::parse("[advisory.kev]\nurl = \"http://alice:s3cr3t@mirror.example/kev.json\"")
            .unwrap_err()
            .to_string();
    assert!(
        !http_secret.contains("s3cr3t"),
        "leaked password: {http_secret}"
    );
    assert!(
        !http_secret.contains("alice"),
        "leaked username: {http_secret}"
    );

    let https_secret =
        Config::parse("[advisory.epss]\nurl = \"https://alice:s3cr3t@mirror.example/epss.gz\"")
            .unwrap_err()
            .to_string();
    assert!(
        !https_secret.contains("s3cr3t"),
        "leaked password: {https_secret}"
    );
    assert!(
        !https_secret.contains("alice"),
        "leaked username: {https_secret}"
    );

    assert!(
        Config::parse("[advisory.osv]\nurl = \"https://mirror.example/osv?token=xyz\"").is_err()
    );
}

#[test]
fn server_settings_validate_bounds_and_schemes() {
    assert!(Config::parse("[server]\nmax_body_bytes = 512").is_err());
    assert!(Config::parse("[server]\nmax_body_bytes = 100000000").is_err());
    assert!(Config::parse("[server]\ntsa_url = \"http://remote.example/tsa\"").is_err());
    assert!(Config::parse("[server]\ndatabase_url = \"sqlite:///tmp/x.db\"").is_err());
    assert!(Config::parse("[server]\nweb_dist_dir = \"relative/web\"").is_err());
    let ok = Config::parse(
        "[server]\nbind = \"127.0.0.1:9000\"\nmax_body_bytes = 4096\ntsa_url = \"http://127.0.0.1:9999/tsa\"",
    )
    .unwrap();
    assert_eq!(ok.server.bind, "127.0.0.1:9000");
    assert_eq!(ok.server.max_body_bytes, 4096);
}

#[test]
fn confidence_and_extra_retention_enforce_raise_only_floors() {
    assert!(Config::parse("[confidence]\nstandard_bps = 7499").is_err());
    assert!(Config::parse("[confidence]\nproof_bps = 9499").is_err());
    assert!(Config::parse("[confidence]\ndeterministic_bps = 9800").is_err());
    assert!(Config::parse("[confidence]\nstandard_bps = 9600\nproof_bps = 9500").is_err());
    let raised = Config::parse("[confidence]\nstandard_bps = 8000\nproof_bps = 9700").unwrap();
    assert_eq!(raised.confidence.standard_bps, 8000);
    assert_eq!(raised.confidence.proof_bps, 9700);
    assert_eq!(raised.confidence.deterministic_bps, 9900);

    let shortened_extra = Config::parse(
        "[retention]\ntool_log = \"P14D\"\nraw_output_server = \"P30D\"\ntool_log_server = \"P45D\"",
    )
    .unwrap();
    assert!(matches!(
        shortened_extra.retention.approve(|_| false),
        Err(ConfigError::RetentionBelowFloor {
            key: "raw_output_server",
            class: RetentionClass::RawOutput,
            ..
        })
    ));
    let approved_extra = shortened_extra
        .retention
        .approve(|s| s.class == RetentionClass::RawOutput)
        .unwrap();
    assert_eq!(approved_extra.tool_log(), CanonDuration::from_days(14));
    assert_eq!(
        approved_extra.raw_output_server(),
        CanonDuration::from_days(30)
    );
    assert_eq!(
        approved_extra.tool_log_server(),
        CanonDuration::from_days(45)
    );

    let ok = Config::parse(
        "[retention]\ntool_log = \"P45D\"\nraw_output_server = \"P120D\"\ntool_log_server = \"P120D\"",
    )
    .unwrap();
    let approved_ok = ok.retention.approve(|_| false).unwrap();
    assert_eq!(approved_ok.tool_log(), CanonDuration::from_days(45));
    assert_eq!(
        approved_ok.raw_output_server(),
        CanonDuration::from_days(120)
    );
    assert_eq!(approved_ok.tool_log_server(), CanonDuration::from_days(120));
}

#[test]
fn p5_confidence_server_debug_and_url_spoof_boundaries() {
    // Exact boundary values for confidence thresholds (INV-44).
    assert!(Config::parse("[confidence]\nstandard_bps = 7499").is_err());
    assert!(Config::parse("[confidence]\nstandard_bps = 7500").is_ok());
    assert!(Config::parse("[confidence]\nstandard_bps = 9900\nproof_bps = 9900").is_ok());
    assert!(Config::parse("[confidence]\nstandard_bps = 9901").is_err());
    assert!(Config::parse("[confidence]\nproof_bps = 9499").is_err());
    assert!(Config::parse("[confidence]\nproof_bps = 9500").is_ok());
    assert!(Config::parse("[confidence]\nproof_bps = 9901").is_err());
    assert!(Config::parse("[confidence]\ndeterministic_bps = 9900").is_ok());
    assert!(Config::parse("[confidence]\ndeterministic_bps = 9901").is_err());

    // Server raw_output_server P90D floor exact boundary.
    let p89 = Config::parse("[retention]\nraw_output_server = \"P89D\"").unwrap();
    assert!(matches!(
        p89.retention.approve(|_| false),
        Err(ConfigError::RetentionBelowFloor {
            key: "raw_output_server",
            ..
        })
    ));
    let p90 = Config::parse("[retention]\nraw_output_server = \"P90D\"").unwrap();
    assert!(p90.retention.approve(|_| false).is_ok());

    // Prefix-spoofed loopback URL must be rejected.
    assert!(Config::parse("[server]\ntsa_url = \"http://127.0.0.1.evil.example/tsa\"").is_err());

    // ServerSettings Debug must mask embedded URL credentials even when constructed directly.
    let direct = ServerSettings {
        bind: "127.0.0.1:8080".to_owned(),
        database_url: Some("postgres://corro_app:TopSecretPW99@127.0.0.1:5432/corro".to_owned()),
        max_body_bytes: 16 * 1024 * 1024,
        tsa_url: Some("https://tsa_user:TsaSecretPW88@tsa.example/ts".to_owned()),
        web_dist_dir: None,
    };
    let direct_dbg = format!("{direct:?}");
    assert!(
        !direct_dbg.contains("TopSecretPW99"),
        "Debug leaked db pw: {direct_dbg}"
    );
    assert!(
        !direct_dbg.contains("TsaSecretPW88"),
        "Debug leaked tsa pw: {direct_dbg}"
    );
}
