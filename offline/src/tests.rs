use super::*;

fn sample() -> [Value; 6] {
    bundle(|i, _| parse(DEMO[i])).unwrap()
}
#[test]
fn original_fixture_is_consistent() {
    let r = demo().unwrap();
    assert_eq!(r["test"]["accepted"], 2705);
    assert_eq!(r["test"]["abstained"], 295);
    assert_eq!(r["validation"]["accepted"], 2699);
    assert_eq!(r["validation"]["upper_bound"], 0.023557817822898595);
}
#[test]
fn no_acceptances_give_no_bound() {
    assert_eq!(bound(0, 0, 0.05, 0.05).unwrap(), (None, false));
}
#[test]
fn exact_boundary() {
    assert!(!bound(599, 0, 0.05, 0.05).unwrap().1);
    assert!(bound(600, 0, 0.05, 0.05).unwrap().1);
    assert!(!bound(600, 1, 0.05, 0.05).unwrap().1);
}
#[test]
fn errors_never_exceed_accepted() {
    assert!(bound(5, 6, 0.05, 0.05).is_err());
}
#[test]
fn cap_at_one() {
    assert_eq!(bound(10, 10, 0.05, 0.05).unwrap(), (Some(1.), false));
}
#[test]
fn invalid_parameters() {
    for x in [0., 1., -2., f64::NAN, f64::INFINITY, 1.0e-320] {
        assert!(bound(10, 0, 0.05, x).is_err());
    }
    assert!(bound(10, 0, -0.1, 0.05).is_err());
    assert!(bound(100001, 0, 0.05, 0.05).is_err());
}
#[test]
fn duplicate_keys() {
    assert!(parse(br#"{"x":{"a":1,"\u0061":2}}"#).is_err());
}
#[test]
fn reject_nonfinite() {
    for s in ["1e400", "NaN", "Infinity", "-Infinity"] {
        assert!(parse(s.as_bytes()).is_err())
    }
}
#[test]
fn reject_bad_or_deep_json() {
    assert!(parse(b"{} {}").is_err());
    assert!(parse(&[0xff]).is_err());
    assert!(parse(&[b'['; 256]).is_err());
}
#[test]
fn order_does_not_change_digest() {
    assert_eq!(
        digest(&parse(br#"{"b":0, "a":1}"#).unwrap()),
        digest(&json!({"a":1,"b":0}))
    );
}
#[test]
fn duplicate_units() {
    assert!(ids(&json!(["one", "one"]), false).is_err());
}
#[test]
fn unit_token_validation() {
    for v in [
        json!([]),
        json!([4]),
        json!([""]),
        json!(["a b"]),
        json!(["a".repeat(129)]),
    ] {
        assert!(ids(&v, false).is_err())
    }
}
#[test]
fn null_required_for_undefined_risk() {
    let mut m = json!({"accepted":0,"errors":0,"coverage":0,"selective_error":null});
    assert_eq!(summary(&m, 5).unwrap(), (0, 0));
    m["selective_error"] = json!(0);
    assert!(summary(&m, 5).is_err());
}
#[test]
fn reject_inconsistent_coverage() {
    assert!(
        summary(
            &json!({"accepted":2,"errors":0,"coverage":1,"selective_error":0}),
            5
        )
        .is_err()
    )
}
#[test]
fn boolean_not_count() {
    assert!(count(&json!({"n":true}), "n", 100).is_err());
}
#[test]
fn false_pass_even_after_rehash() {
    let mut d = sample();
    d[4]["epsilon"] = json!(0.01);
    d[5]["certificate_sha256"] = json!(digest(&d[4]));
    assert!(audit(&d, None).unwrap_err().contains("certified flag"));
    d[4]["certified"] = json!(false);
    d[5]["certificate_sha256"] = json!(digest(&d[4]));
    d[5]["validation_certified"] = json!(false);
    assert_eq!(audit(&d, None).unwrap()["validation"]["bound_met"], false);
}
#[test]
fn reject_numerical_flag() {
    let mut d = sample();
    d[4]["certified"] = json!(1);
    assert!(audit(&d, None).unwrap_err().contains("certified flag"));
}
#[test]
fn reject_edited_bound() {
    let mut d = sample();
    d[4]["risk_upper_bound"] = json!(0.0);
    assert!(audit(&d, None).unwrap_err().contains("risk bound mismatch"));
}
#[test]
fn reject_data_overlap() {
    let mut d = sample();
    d[2][0]["unit_id"] = d[1][0]["unit_id"].clone();
    assert!(audit(&d, None).unwrap_err().contains("reused"));
}
#[test]
fn reject_changed_input() {
    let mut d = sample();
    d[0][0]["label"] = json!("changed");
    assert!(audit(&d, None).unwrap_err().contains("training_sha256"));
}
#[test]
fn trusted_pin_detects_summary_changes() {
    let mut d = sample();
    let pin = digest(&d[5]);
    assert!(audit(&d, Some(&pin)).is_ok());
    d[5]["warning"] = json!("changed");
    assert!(
        audit(&d, Some(&pin))
            .unwrap_err()
            .contains("digest mismatch")
    );
}
#[test]
fn alpha4_exponents() {
    let v = parse(b"[1e-5,0.0001,1e16,-0.0,1.0,1.2345678e-7]").unwrap();
    assert_eq!(
        digest(&v),
        "73aaa4fabf013fa470deb144ab2528ac61fffd85ad31dc163b18123dd1ea57ad",
        "{v}"
    );
}
#[test]
fn edited_assumptions() {
    let mut d = sample();
    d[4]["assumptions"] = json!("");
    assert!(audit(&d, None).unwrap_err().contains("assumptions"));
}
#[test]
fn edited_certificate_link() {
    let mut d = sample();
    d[5]["certificate_sha256"] = json!("1234");
    assert!(audit(&d, None).unwrap_err().contains("certificate_sha256"));
}
