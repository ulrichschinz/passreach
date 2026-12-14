// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Splitting and joining canonical CBOR at the level the merge needs
//! (ADR 0622): an integer-keyed map into its entries, an array into its
//! elements, and back.
//!
//! The input is always the output of a `pr-format` encoder (an encoded
//! [`ItemBody`](pr_format::ItemBody) or one of its elements), so it is
//! known to be one item of the deterministic profile. The scanner still
//! checks every length against the buffer and returns `None` instead of
//! panicking on anything unexpected; the merge reports that as an error.
//! Buffers hold item plaintext and are wiped on drop ([`Buf`]).

use alloc::vec::Vec;
use zeroize::Zeroizing;

/// An owned, wiped-on-drop byte buffer holding plaintext CBOR.
pub(crate) type Buf = Zeroizing<Vec<u8>>;

/// Major type and argument of the head at `pos`, and the position after it.
fn head(bytes: &[u8], pos: usize) -> Option<(u8, u64, usize)> {
    let first = *bytes.get(pos)?;
    let major = first >> 5;
    let info = first & 0x1f;
    let (arg, len) = match info {
        0..=23 => (u64::from(info), 0),
        24 => (u64::from(*bytes.get(pos + 1)?), 1),
        25 => (
            u64::from(u16::from_be_bytes(
                slice(bytes, pos + 1, 2)?.try_into().ok()?,
            )),
            2,
        ),
        26 => (
            u64::from(u32::from_be_bytes(
                slice(bytes, pos + 1, 4)?.try_into().ok()?,
            )),
            4,
        ),
        27 => (
            u64::from_be_bytes(slice(bytes, pos + 1, 8)?.try_into().ok()?),
            8,
        ),
        _ => return None,
    };
    Some((major, arg, pos.checked_add(1 + len)?))
}

fn slice(bytes: &[u8], pos: usize, len: usize) -> Option<&[u8]> {
    bytes.get(pos..pos.checked_add(len)?)
}

/// End position of the item that starts at `pos`. Recursion depth is
/// bounded by the profile's depth limit of the (already validated) input;
/// `depth` guards against anything deeper anyway.
fn item_end(bytes: &[u8], pos: usize, depth: u32) -> Option<usize> {
    if depth > pr_format::limits::MAX_DEPTH {
        return None;
    }
    let (major, arg, mut p) = head(bytes, pos)?;
    let n = usize::try_from(arg).ok()?;
    match major {
        0 | 1 | 7 => Some(p),
        2 | 3 => {
            let end = p.checked_add(n)?;
            (end <= bytes.len()).then_some(end)
        }
        4 => {
            for _ in 0..n {
                p = item_end(bytes, p, depth + 1)?;
            }
            Some(p)
        }
        5 => {
            for _ in 0..n.checked_mul(2)? {
                p = item_end(bytes, p, depth + 1)?;
            }
            Some(p)
        }
        // Tag 24 and its byte string count as one level (protocol §2.1).
        6 => item_end(bytes, p, depth),
        _ => None,
    }
}

/// The entries of an integer-keyed map, in encoded (ascending) order.
pub(crate) fn map_entries(bytes: &[u8]) -> Option<Vec<(u64, &[u8])>> {
    let (major, n, mut p) = head(bytes, 0)?;
    if major != 5 {
        return None;
    }
    let mut out = Vec::new();
    for _ in 0..n {
        let (kmajor, key, vstart) = head(bytes, p)?;
        if kmajor != 0 {
            return None;
        }
        let vend = item_end(bytes, vstart, 1)?;
        out.push((key, bytes.get(vstart..vend)?));
        p = vend;
    }
    (p == bytes.len()).then_some(out)
}

/// The elements of an array.
pub(crate) fn array_items(bytes: &[u8]) -> Option<Vec<&[u8]>> {
    let (major, n, mut p) = head(bytes, 0)?;
    if major != 4 {
        return None;
    }
    let mut out = Vec::new();
    for _ in 0..n {
        let end = item_end(bytes, p, 1)?;
        out.push(bytes.get(p..end)?);
        p = end;
    }
    (p == bytes.len()).then_some(out)
}

/// An unsigned integer item.
pub(crate) fn as_uint(bytes: &[u8]) -> Option<u64> {
    match head(bytes, 0)? {
        (0, v, end) if end == bytes.len() => Some(v),
        _ => None,
    }
}

/// A text item.
pub(crate) fn as_text(bytes: &[u8]) -> Option<&[u8]> {
    match head(bytes, 0)? {
        (3, n, start) => {
            let n = usize::try_from(n).ok()?;
            (start.checked_add(n)? == bytes.len()).then(|| &bytes[start..])
        }
        _ => None,
    }
}

/// Write a head with the shortest argument.
pub(crate) fn write_head(out: &mut Vec<u8>, major: u8, arg: u64) {
    let m = major << 5;
    match arg {
        0..=23 => out.push(m | arg as u8),
        24..=0xff => out.extend_from_slice(&[m | 24, arg as u8]),
        0x100..=0xffff => {
            out.push(m | 25);
            out.extend_from_slice(&(arg as u16).to_be_bytes());
        }
        0x1_0000..=0xffff_ffff => {
            out.push(m | 26);
            out.extend_from_slice(&(arg as u32).to_be_bytes());
        }
        _ => {
            out.push(m | 27);
            out.extend_from_slice(&arg.to_be_bytes());
        }
    }
}

/// `usize` → CBOR argument (lossless on every supported target).
fn len_arg(n: usize) -> u64 {
    u64::try_from(n).unwrap_or(u64::MAX)
}

/// An unsigned integer item.
pub(crate) fn uint(v: u64) -> Buf {
    let mut out = Zeroizing::new(Vec::with_capacity(9));
    write_head(&mut out, 0, v);
    out
}

/// A byte string item.
pub(crate) fn bytes(v: &[u8]) -> Buf {
    let mut out = Zeroizing::new(Vec::with_capacity(v.len() + 9));
    write_head(&mut out, 2, len_arg(v.len()));
    out.extend_from_slice(v);
    out
}

/// `null`.
pub(crate) fn null() -> Buf {
    Zeroizing::new(alloc::vec![0xf6])
}

/// A map from entries; the caller passes keys in ascending order.
pub(crate) fn map<'a>(entries: impl IntoIterator<Item = (u64, &'a [u8])>) -> Buf {
    let entries: Vec<(u64, &[u8])> = entries.into_iter().collect();
    let mut out = Zeroizing::new(Vec::new());
    write_head(&mut out, 5, len_arg(entries.len()));
    for (k, v) in entries {
        write_head(&mut out, 0, k);
        out.extend_from_slice(v);
    }
    out
}

/// An array from encoded elements.
pub(crate) fn array<'a>(items: impl IntoIterator<Item = &'a [u8]>) -> Buf {
    let items: Vec<&[u8]> = items.into_iter().collect();
    let mut out = Zeroizing::new(Vec::new());
    write_head(&mut out, 4, len_arg(items.len()));
    for i in items {
        out.extend_from_slice(i);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    #[test]
    fn heads_round_trip_at_every_width() {
        for v in [
            0,
            23,
            24,
            255,
            256,
            65_535,
            65_536,
            u64::from(u32::MAX),
            u64::MAX,
        ] {
            let b = uint(v);
            assert_eq!(as_uint(&b), Some(v));
        }
    }

    #[test]
    fn splits_and_joins_maps_and_arrays() {
        let inner = array([&uint(1)[..], &bytes(b"ab")[..], &null()[..]]);
        let m = map([
            (1, &uint(7)[..]),
            (4, &inner[..]),
            (300, &bytes(&[0; 40])[..]),
        ]);
        let e = map_entries(&m).unwrap();
        assert_eq!(e.len(), 3);
        assert_eq!(e[0], (1, &uint(7)[..]));
        assert_eq!(e[2].0, 300);
        let items = array_items(e[1].1).unwrap();
        assert_eq!(items, vec![&uint(1)[..], &bytes(b"ab")[..], &[0xf6][..]]);
        assert_eq!(&*map(e.iter().copied()), &*m);
    }

    #[test]
    fn rejects_what_it_cannot_split() {
        assert!(map_entries(&[]).is_none());
        assert!(map_entries(&[0x80]).is_none(), "array is not a map");
        assert!(map_entries(&[0xa1, 0x61, 0x61, 0x00]).is_none(), "text key");
        assert!(map_entries(&[0xa1, 0x01]).is_none(), "missing value");
        assert!(map_entries(&[0xa1, 0x01, 0x00, 0x00]).is_none(), "trailing");
        assert!(array_items(&[0xa0]).is_none(), "map is not an array");
        assert!(
            array_items(&[0x81, 0x5a, 0xff, 0xff, 0xff, 0xff]).is_none(),
            "long string"
        );
        assert!(array_items(&[0x81, 0x1c]).is_none(), "reserved info");
        assert!(array_items(&[0x81, 0x19, 0x01]).is_none(), "truncated head");
        assert!(as_uint(&[0x20]).is_none());
        assert!(as_uint(&[0x00, 0x00]).is_none());
        assert!(as_text(&[0x62, 0x61]).is_none());
        assert_eq!(as_text(&[0x62, 0x61, 0x62]), Some(&b"ab"[..]));
        // Nested beyond the depth limit.
        let mut deep = vec![0x81; 40];
        deep.push(0x00);
        assert!(array_items(&deep).is_none());
        // Tag 24 around a byte string is one item.
        assert_eq!(
            array_items(&[0x81, 0xd8, 0x18, 0x41, 0x00]).unwrap().len(),
            1
        );
    }
}
