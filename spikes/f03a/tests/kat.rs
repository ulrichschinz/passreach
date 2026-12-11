//! Known-answer tests against NIST ACVP-Server and Wycheproof vectors (ML-KEM-1024
//! only), run for every adapter. The same case logic is mirrored in `wasm/run.mjs`
//! for the wasm32 build; the per-file case counts must match.

use f03a::{Error, MlKem1024};
use serde_json::Value;

fn load(rel: &str) -> Value {
    let path = format!("{}/vectors/{rel}", env!("CARGO_MANIFEST_DIR"));
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path}: {e}"));
    serde_json::from_str(&text).unwrap()
}

fn hex(v: &Value) -> Vec<u8> {
    let s = v.as_str().expect("hex string");
    assert!(s.len().is_multiple_of(2), "odd hex length");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex digit"))
        .collect()
}

#[derive(Default)]
struct Tally {
    pass: u32,
    fail: u32,
    failed_ids: Vec<String>,
}

impl Tally {
    fn record(&mut self, id: String, ok: bool) {
        if ok {
            self.pass += 1;
        } else {
            self.fail += 1;
            self.failed_ids.push(id);
        }
    }
}

fn groups_1024(file: &Value) -> impl Iterator<Item = &Value> {
    file["testGroups"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|g| g["parameterSet"] == "ML-KEM-1024")
}

/// ACVP ML-KEM keyGen (FIPS 203): (d, z) -> (ek, dk).
fn acvp_keygen<I: MlKem1024>(t: &mut Tally) {
    let file = load("acvp/ML-KEM-keyGen-FIPS203.internalProjection.json");
    for g in groups_1024(&file) {
        for tc in g["tests"].as_array().unwrap() {
            let seed = [hex(&tc["d"]), hex(&tc["z"])].concat();
            let ok = match I::keygen(&seed) {
                Ok((ek, dk)) => ek[..] == hex(&tc["ek"])[..] && dk[..] == hex(&tc["dk"])[..],
                Err(_) => false,
            };
            t.record(format!("acvp-keygen/{}", tc["tcId"]), ok);
        }
    }
}

/// ACVP ML-KEM encapDecap (FIPS 203): encapsulation AFT, decapsulation VAL and the
/// two key-check functions.
fn acvp_encap_decap<I: MlKem1024>(t: &mut Tally) {
    let file = load("acvp/ML-KEM-encapDecap-FIPS203.internalProjection.json");
    for g in groups_1024(&file) {
        let function = g["function"].as_str().unwrap();
        for tc in g["tests"].as_array().unwrap() {
            let ok = match function {
                "encapsulation" => {
                    let enc = I::encaps(&hex(&tc["ek"]), &hex(&tc["m"]));
                    let dec = I::dk_from_expanded(&hex(&tc["dk"]))
                        .and_then(|dk| I::decaps(&dk, &hex(&tc["c"])));
                    let k = hex(&tc["k"]);
                    matches!(enc, Ok((c, ss)) if c[..] == hex(&tc["c"])[..] && ss[..] == k[..])
                        && matches!(dec, Ok(ss) if ss[..] == k[..])
                }
                // `k` is the value Decaps must output, also for modified ciphertexts
                // (implicit rejection).
                "decapsulation" => {
                    let dec = I::dk_from_expanded(&hex(&tc["dk"]))
                        .and_then(|dk| I::decaps(&dk, &hex(&tc["c"])));
                    matches!(dec, Ok(ss) if ss[..] == hex(&tc["k"])[..])
                }
                "decapsulationKeyCheck" => {
                    I::dk_from_expanded(&hex(&tc["dk"])).is_ok()
                        == tc["testPassed"].as_bool().unwrap()
                }
                "encapsulationKeyCheck" => {
                    I::check_ek(&hex(&tc["ek"])).is_ok() == tc["testPassed"].as_bool().unwrap()
                }
                other => panic!("unknown ACVP function {other}"),
            };
            t.record(format!("acvp-{function}/{}", tc["tcId"]), ok);
        }
    }
}

fn is_valid(tc: &Value) -> bool {
    match tc["result"].as_str().unwrap() {
        "valid" => true,
        "invalid" => false,
        other => panic!("unexpected result {other}"),
    }
}

/// Wycheproof `mlkem_1024_test.json`: seed -> ek, decaps(c) -> K; invalid cases have
/// wrong seed or ciphertext lengths and must be rejected.
fn wycheproof_decaps<I: MlKem1024>(t: &mut Tally) {
    let file = load("wycheproof/mlkem_1024_test.json");
    for g in groups_1024(&file) {
        for tc in g["tests"].as_array().unwrap() {
            let seed = hex(&tc["seed"]);
            let res: Result<bool, Error> = (|| {
                let (ek, _) = I::keygen(&seed)?;
                let dk = I::dk_from_seed(&seed)?;
                let ss = I::decaps(&dk, &hex(&tc["c"]))?;
                Ok(ek[..] == hex(&tc["ek"])[..] && ss[..] == hex(&tc["K"])[..])
            })();
            let ok = if is_valid(tc) {
                res == Ok(true)
            } else {
                res.is_err()
            };
            t.record(format!("wp-decaps/{}", tc["tcId"]), ok);
        }
    }
}

/// Wycheproof `mlkem_1024_encaps_test.json`: (ek, m) -> (c, K); invalid cases are
/// unreduced or wrong-length encapsulation keys and must be rejected.
fn wycheproof_encaps<I: MlKem1024>(t: &mut Tally) {
    let file = load("wycheproof/mlkem_1024_encaps_test.json");
    for g in groups_1024(&file) {
        for tc in g["tests"].as_array().unwrap() {
            let res = I::encaps(&hex(&tc["ek"]), &hex(&tc["m"]));
            let ok = if is_valid(tc) {
                matches!(res, Ok((c, ss)) if c[..] == hex(&tc["c"])[..] && ss[..] == hex(&tc["K"])[..])
            } else {
                res.is_err()
            };
            t.record(format!("wp-encaps/{}", tc["tcId"]), ok);
        }
    }
}

/// Wycheproof `mlkem_1024_keygen_seed_test.json`: seed -> (ek, dk).
fn wycheproof_keygen<I: MlKem1024>(t: &mut Tally) {
    let file = load("wycheproof/mlkem_1024_keygen_seed_test.json");
    for g in groups_1024(&file) {
        for tc in g["tests"].as_array().unwrap() {
            let res = I::keygen(&hex(&tc["seed"]));
            let ok = if is_valid(tc) {
                matches!(res, Ok((ek, dk)) if ek[..] == hex(&tc["ek"])[..] && dk[..] == hex(&tc["dk"])[..])
            } else {
                res.is_err()
            };
            t.record(format!("wp-keygen/{}", tc["tcId"]), ok);
        }
    }
}

/// Wycheproof `mlkem_1024_semi_expanded_decaps_test.json`: expanded dk import with
/// validation, then decapsulation.
fn wycheproof_expanded<I: MlKem1024>(t: &mut Tally) {
    let file = load("wycheproof/mlkem_1024_semi_expanded_decaps_test.json");
    for g in groups_1024(&file) {
        for tc in g["tests"].as_array().unwrap() {
            let res =
                I::dk_from_expanded(&hex(&tc["dk"])).and_then(|dk| I::decaps(&dk, &hex(&tc["c"])));
            let ok = if is_valid(tc) {
                matches!(res, Ok(ss) if ss[..] == hex(&tc["K"])[..])
            } else {
                res.is_err()
            };
            t.record(format!("wp-expanded/{}", tc["tcId"]), ok);
        }
    }
}

fn run_all<I: MlKem1024>() {
    type Suite = (&'static str, fn(&mut Tally), u32);
    let suites: [Suite; 6] = [
        ("ACVP keyGen", acvp_keygen::<I>, 25),
        ("ACVP encapDecap", acvp_encap_decap::<I>, 55),
        ("Wycheproof mlkem_1024_test", wycheproof_decaps::<I>, 202),
        (
            "Wycheproof mlkem_1024_encaps_test",
            wycheproof_encaps::<I>,
            269,
        ),
        (
            "Wycheproof mlkem_1024_keygen_seed_test",
            wycheproof_keygen::<I>,
            100,
        ),
        (
            "Wycheproof mlkem_1024_semi_expanded_decaps_test",
            wycheproof_expanded::<I>,
            9,
        ),
    ];
    let mut total = Tally::default();
    for (name, f, expected) in suites {
        let mut t = Tally::default();
        f(&mut t);
        println!(
            "KAT [{}] {name}: {} passed, {} failed {:?}",
            I::NAME,
            t.pass,
            t.fail,
            t.failed_ids
        );
        assert_eq!(t.pass + t.fail, expected, "{name}: unexpected case count");
        total.pass += t.pass;
        total.fail += t.fail;
    }
    println!(
        "KAT [{}] TOTAL: {} passed, {} failed",
        I::NAME,
        total.pass,
        total.fail
    );
    assert_eq!(total.fail, 0);
}

#[test]
fn kat_rustcrypto() {
    run_all::<f03a::rc::RustCrypto>();
}

#[test]
fn kat_libcrux() {
    run_all::<f03a::lc::Libcrux>();
}

#[test]
fn kat_libcrux_portable() {
    run_all::<f03a::lc::LibcruxPortable>();
}

#[test]
fn kat_libcrux_portable_unpacked() {
    run_all::<f03a::lc::LibcruxPortableUnpacked>();
}
