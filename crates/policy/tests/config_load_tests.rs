//! Tests for `load_policy`: schema strictness and validation.

use acb_policy::load::{load_policy, LoadError};

fn minimal_yaml() -> String {
    r#"
server:
  bind: "127.0.0.1"
  port: 39100
  log_file: "./x.log"
  log_rotation: "daily"

chromium:
  binary: null
  user_data_dir: "./p"
  viewport: { width: 1280, height: 800 }
  screencast: { format: "jpeg", quality: 70, max_fps: 8 }

resource_policy:
  subresources_inherit_page: true
  always_block_schemes: ["javascript"]
  bypass_service_worker: true

rules: []
"#
    .to_string()
}

#[test]
fn minimal_config_loads() {
    let cfg = load_policy(&minimal_yaml()).expect("minimal config");
    assert_eq!(cfg.server.port, 39100);
    assert!(cfg.rules.is_empty());
}

#[test]
fn unknown_top_level_field_rejected() {
    let mut yaml = minimal_yaml();
    yaml.push_str("\nfoo: bar\n");
    let err = load_policy(&yaml).expect_err("unknown field must reject");
    assert!(matches!(err, LoadError::Parse(_)), "got {err:?}");
}

#[test]
fn duplicate_rule_names_rejected() {
    let yaml = r#"
server:
  bind: "127.0.0.1"
  port: 39100
  log_file: "./x.log"
  log_rotation: "daily"
chromium:
  binary: null
  user_data_dir: "./p"
  viewport: { width: 1280, height: 800 }
  screencast: { format: "jpeg", quality: 70, max_fps: 8 }
resource_policy:
  subresources_inherit_page: true
  always_block_schemes: []
  bypass_service_worker: true
rules:
  - name: "dup"
    match: { kind: "fqdn", host: "a.example", subdomains: false }
    allowed_classes: []
  - name: "dup"
    match: { kind: "fqdn", host: "b.example", subdomains: false }
    allowed_classes: []
"#;
    let err = load_policy(yaml).expect_err("duplicate names must reject");
    assert!(matches!(err, LoadError::DuplicateRule(_)), "got {err:?}");
}

#[test]
fn invalid_regex_rejected() {
    let yaml = r#"
server:
  bind: "127.0.0.1"
  port: 39100
  log_file: "./x.log"
  log_rotation: "daily"
chromium:
  binary: null
  user_data_dir: "./p"
  viewport: { width: 1280, height: 800 }
  screencast: { format: "jpeg", quality: 70, max_fps: 8 }
resource_policy:
  subresources_inherit_page: true
  always_block_schemes: []
  bypass_service_worker: true
rules:
  - name: "bad"
    match: { kind: "regex", pattern: "([" }
    allowed_classes: []
"#;
    let err = load_policy(yaml).expect_err("invalid regex must reject");
    assert!(matches!(err, LoadError::InvalidRegex { .. }), "got {err:?}");
}

#[test]
fn invalid_cidr_rejected() {
    let yaml = r#"
server:
  bind: "127.0.0.1"
  port: 39100
  log_file: "./x.log"
  log_rotation: "daily"
chromium:
  binary: null
  user_data_dir: "./p"
  viewport: { width: 1280, height: 800 }
  screencast: { format: "jpeg", quality: 70, max_fps: 8 }
resource_policy:
  subresources_inherit_page: true
  always_block_schemes: []
  bypass_service_worker: true
rules:
  - name: "bad-cidr"
    match: { kind: "ip_cidr", cidr: "999.0.0.0/8" }
    allowed_classes: []
"#;
    let err = load_policy(yaml).expect_err("invalid cidr must reject");
    assert!(matches!(err, LoadError::InvalidCidr { .. }), "got {err:?}");
}

#[test]
fn port_zero_rejected() {
    let mut yaml = minimal_yaml();
    yaml = yaml.replace("port: 39100", "port: 0");
    let err = load_policy(&yaml).expect_err("port=0 must reject");
    assert!(
        matches!(err, LoadError::InvalidServer { .. }),
        "got {err:?}"
    );
}

#[test]
fn loaded_etag_is_stable() {
    let cfg1 = load_policy(&minimal_yaml()).unwrap();
    let cfg2 = load_policy(&minimal_yaml()).unwrap();
    assert_eq!(cfg1.etag, cfg2.etag);
}

#[test]
fn loaded_etag_changes_on_content_change() {
    let cfg1 = load_policy(&minimal_yaml()).unwrap();
    let yaml2 = minimal_yaml().replace("port: 39100", "port: 39101");
    let cfg2 = load_policy(&yaml2).unwrap();
    assert_ne!(cfg1.etag, cfg2.etag);
}

// --- YAML dialect ---------------------------------------------------------
//
// The policy is a security boundary, so how a scalar is interpreted must not
// drift when the YAML crate changes. These pin the accepted dialect.

fn yaml_with_rule(rule: &str) -> String {
    minimal_yaml().replace("rules: []", &format!("rules:\n{rule}"))
}

#[test]
fn example_config_loads() {
    let cfg = load_policy(include_str!("../../../config.example.yaml")).expect("example config");
    assert_eq!(cfg.rules.len(), 4);
}

#[test]
fn yaml_1_1_booleans_rejected() {
    for word in ["yes", "no", "on", "off", "y", "n"] {
        let yaml = minimal_yaml().replace(
            "subresources_inherit_page: true",
            &format!("subresources_inherit_page: {word}"),
        );
        let err = load_policy(&yaml).expect_err("only true/false are booleans");
        assert!(matches!(err, LoadError::Parse(_)), "{word}: got {err:?}");
    }
}

#[test]
fn merge_keys_rejected() {
    let yaml = yaml_with_rule(
        r#"  - &base
    name: "a"
    match: { kind: "fqdn", host: "a.example" }
    allowed_classes: ["x"]
  - <<: *base
    name: "b"
"#,
    );
    let err = load_policy(&yaml).expect_err("merge keys must not be expanded");
    assert!(matches!(err, LoadError::Parse(_)), "got {err:?}");
}

#[test]
fn duplicate_keys_rejected() {
    let yaml = yaml_with_rule(
        r#"  - name: "a"
    match: { kind: "fqdn", host: "a.example" }
    allowed_classes: ["x"]
    allowed_classes: ["y"]
"#,
    );
    let err = load_policy(&yaml).expect_err("duplicate keys must reject");
    assert!(matches!(err, LoadError::Parse(_)), "got {err:?}");
}

#[test]
fn nonstandard_integers_rejected() {
    for port in ["39_100", "0100", "\"39100\"", "99999", "-1"] {
        let yaml = minimal_yaml().replace("port: 39100", &format!("port: {port}"));
        let err = load_policy(&yaml).expect_err("must not parse as a port");
        assert!(matches!(err, LoadError::Parse(_)), "{port}: got {err:?}");
    }
}

#[test]
fn multiple_documents_rejected() {
    let yaml = format!("{0}---\n{0}", minimal_yaml());
    let err = load_policy(&yaml).expect_err("one document only");
    assert!(matches!(err, LoadError::Parse(_)), "got {err:?}");
}

#[test]
fn blank_list_is_empty() {
    let yaml = yaml_with_rule(
        "  - name: a\n    match: { kind: fqdn, host: a.example }\n    allowed_classes:\n",
    );
    let cfg = load_policy(&yaml).expect("blank list");
    assert!(cfg.rules[0].allowed_classes.is_empty());
}

// Parse errors reach the agent through /admin/reload and the event stream, so
// they must not quote surrounding lines of the policy file.
#[test]
fn parse_error_does_not_quote_policy() {
    let yaml = yaml_with_rule(
        r#"  - name: "secret-rule"
    match: { kind: "fqdn", host: "secret.internal.example" }
    bogus: 1
"#,
    );
    let msg = load_policy(&yaml).expect_err("unknown field").to_string();
    assert!(!msg.contains("secret"), "leaks policy content: {msg}");
    assert_eq!(msg.lines().count(), 1, "multi-line error: {msg}");
}
