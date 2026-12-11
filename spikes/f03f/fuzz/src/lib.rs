//! Shared fuzz oracles.
//!
//! Every input is offered to all four decoders (strict outer structures and the
//! preserving `ItemBody` decoder) and to the generic validator. Oracles:
//!
//! * no panic, no abort, no runaway allocation (libFuzzer's malloc and rss limits);
//! * whenever a decoder accepts, `encode(decode(b)) == b`;
//! * the re-encoded bytes decode to the same value again;
//! * whatever a typed decoder accepts, the generic validator accepts too.

use f03f::{Backend, Codec};

macro_rules! structure {
    ($b:ty, $data:expr, $dec:ident, $enc:ident) => {{
        match Codec::<$b>::$dec($data) {
            Ok(v) => {
                let out = Codec::<$b>::$enc(&v).expect("accepted value must encode");
                assert_eq!(&out[..], $data, "encode(decode(b)) != b");
                assert_eq!(Codec::<$b>::$dec(&out).expect("own output must decode"), v);
                assert!(
                    Codec::<$b>::validate($data).is_ok(),
                    "typed decoder accepted what the validator rejects"
                );
                true
            }
            Err(_) => false,
        }
    }};
}

/// Run all oracles for one backend. Returns which of the four structures accepted.
pub fn check<B: Backend>(data: &[u8]) -> [bool; 4] {
    let _ = Codec::<B>::validate(data);
    if let Ok(raw) = Codec::<B>::raw(data) {
        assert_eq!(raw.as_bytes(), data);
    }
    [
        structure!(B, data, decode_record, encode_record),
        structure!(B, data, decode_commit, encode_commit),
        structure!(B, data, decode_vault_heads, encode_vault_heads),
        structure!(B, data, decode_item_body, encode_item_body),
    ]
}

/// All three backends must reach the same verdict and the same value.
pub fn differential(data: &[u8]) {
    use f03f::{cib::Cib, mini::Mini, own::Own};
    let a = check::<Own>(data);
    assert_eq!(a, check::<Mini>(data), "own vs minicbor verdict");
    assert_eq!(a, check::<Cib>(data), "own vs ciborium-ll verdict");
    let v = Codec::<Own>::validate(data).is_ok();
    assert_eq!(
        v,
        Codec::<Mini>::validate(data).is_ok(),
        "validator: own vs minicbor"
    );
    assert_eq!(
        v,
        Codec::<Cib>::validate(data).is_ok(),
        "validator: own vs ciborium-ll"
    );
    macro_rules! same {
        ($dec:ident) => {
            if let Ok(x) = Codec::<Own>::$dec(data) {
                assert_eq!(Codec::<Mini>::$dec(data).as_ref(), Ok(&x));
                assert_eq!(Codec::<Cib>::$dec(data).as_ref(), Ok(&x));
            }
        };
    }
    same!(decode_record);
    same!(decode_commit);
    same!(decode_vault_heads);
    same!(decode_item_body);
}
