// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! A CBOR-aware mutation for the byte-level targets (ADR 0525 amendment):
//! re-encode one item head of the input in another width.
//!
//! A non-shortest head is the profile violation a byte mutator rarely
//! builds: widening a 1-byte head to the 4-byte width needs one byte changed
//! and three zero bytes inserted at the same place, and in a structure of
//! fixed-size fields almost every other attempt breaks the schema first.
//! This mutation does it in one step and keeps the rest of the input intact,
//! so the decoder reaches the shortest-form check with an otherwise valid
//! structure. It also narrows heads (to the shortest form or another width),
//! which produces valid inputs from wide ones.

/// The byte length of a head with additional information `ai` (1, 2, 3, 5
/// or 9), or `None` for 28…31.
const fn head_len(ai: u8) -> Option<usize> {
    match ai {
        0..=23 => Some(1),
        24 => Some(2),
        25 => Some(3),
        26 => Some(5),
        27 => Some(9),
        _ => None,
    }
}

/// One head found in the input: offset, current length, argument.
#[derive(Clone, Copy)]
struct Head {
    at: usize,
    len: usize,
    arg: u64,
}

/// The heads of `data` in order, walking items linearly: string bodies are
/// skipped, everything else is read as a sequence of heads. Stops at the
/// first malformed head or after `limit` heads. The walk does not check
/// nesting; any head it finds is a valid place to re-encode.
fn heads(data: &[u8], limit: usize) -> Vec<Head> {
    let mut out = Vec::new();
    let mut at = 0usize;
    while at < data.len() && out.len() < limit {
        let Some(&first) = data.get(at) else { break };
        let (major, ai) = (first >> 5, first & 0x1f);
        let Some(len) = head_len(ai) else { break };
        let Some(bytes) = data.get(at + 1..at + len) else {
            break;
        };
        let arg = if len == 1 {
            u64::from(ai)
        } else {
            bytes.iter().fold(0u64, |a, b| (a << 8) | u64::from(*b))
        };
        out.push(Head { at, len, arg });
        at += len;
        if major == 2 || major == 3 {
            match usize::try_from(arg).ok().and_then(|n| at.checked_add(n)) {
                Some(end) if end <= data.len() => at = end,
                _ => break,
            }
        }
    }
    out
}

/// The encoding of a head of major type `major` with argument `arg` in
/// `len` bytes (1, 2, 3, 5 or 9), or `None` if `arg` does not fit.
fn encode_head(major: u8, arg: u64, len: usize) -> Option<Vec<u8>> {
    let (ai, width) = match len {
        1 if arg < 24 => (u8::try_from(arg).ok()?, 0),
        2 if arg <= 0xff => (24, 1),
        3 if arg <= 0xffff => (25, 2),
        5 if arg <= 0xffff_ffff => (26, 4),
        9 => (27, 8),
        _ => return None,
    };
    let mut out = vec![(major << 5) | ai];
    out.extend_from_slice(&arg.to_be_bytes()[8 - width..]);
    Some(out)
}

/// Re-encodes one head of `data[..size]` in another width chosen by `seed`.
/// Returns the new size, or `None` when there is no head to change or the
/// result would exceed `max_size` (the caller then uses the default
/// mutator).
pub fn reencode_head(data: &mut [u8], size: usize, max_size: usize, seed: u32) -> Option<usize> {
    let input = data.get(..size)?;
    let found = heads(input, 4096);
    if found.is_empty() {
        return None;
    }
    let pick = found[(seed as usize >> 3) % found.len()];
    let major = input[pick.at] >> 5;
    // Another width than the current one, chosen by the low seed bits.
    let widths = [1usize, 2, 3, 5, 9];
    let start = (seed & 7) as usize;
    let new = (0..widths.len())
        .map(|i| widths[(start + i) % widths.len()])
        .filter(|w| *w != pick.len)
        .find_map(|w| encode_head(major, pick.arg, w))?;
    let new_size = size - pick.len + new.len();
    if new_size > max_size || new_size > data.len() {
        return None;
    }
    let tail: Vec<u8> = input[pick.at + pick.len..].to_vec();
    data[pick.at..pick.at + new.len()].copy_from_slice(&new);
    data[pick.at + new.len()..new_size].copy_from_slice(&tail);
    Some(new_size)
}

#[cfg(test)]
mod tests {
    use super::reencode_head;

    #[test]
    fn widens_and_narrows() {
        // [1, "ab"] → some head in another width, rest intact.
        let mut buf = [0u8; 32];
        let input = [0x82, 0x01, 0x62, b'a', b'b'];
        buf[..5].copy_from_slice(&input);
        let n = reencode_head(&mut buf, 5, 32, 0b1000 | 3).unwrap();
        // seed >> 3 = 1 picks the head 0x01; low bits 3 start at width 5.
        assert_eq!(&buf[..n], &[0x82, 0x1a, 0, 0, 0, 1, 0x62, b'a', b'b']);
        // And back to the shortest form.
        let n2 = reencode_head(&mut buf, n, 32, 0b1000).unwrap();
        assert_eq!(&buf[..n2], &input);
    }

    #[test]
    fn respects_max_size() {
        // Widening 0x01 to any other width needs at least 2 bytes.
        let mut buf = [0x01u8, 0, 0, 0];
        assert_eq!(reencode_head(&mut buf, 1, 1, 3), None);
        assert_eq!(buf, [0x01, 0, 0, 0]);
    }
}
