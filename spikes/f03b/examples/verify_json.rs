//! Verify, natively, a signature produced by the WASM build:
//!   cargo run --release --example verify_json -- target/wasm/run1.sig.json
use f03b_composite_sig::VerifyingKey;

fn main() {
    let path = std::env::args().nth(1).expect("path to *.sig.json");
    let v: serde_json::Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    let h = |k: &str| hex::decode(v[k].as_str().unwrap()).unwrap();
    let vk = VerifyingKey::from_bytes(&h("pk")).unwrap();
    let label = v["label"].as_str().unwrap().as_bytes();
    vk.verify(label, &h("msg"), &h("sig")).unwrap();
    println!(
        "native verify of WASM-produced signature: ok (key_id {})",
        hex::encode(vk.key_id())
    );
}
