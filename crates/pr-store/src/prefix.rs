// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Prefix ranges over byte-string keys.

/// The smallest key greater than every key that starts with `prefix`, or
/// `None` if there is none (the prefix is empty or all `0xFF`).
///
/// `scan(prefix)` is the half-open range `prefix .. prefix_end(prefix)`
/// under unsigned byte-wise order.
///
/// ```
/// assert_eq!(pr_store::prefix_end(b"ab"), Some(b"ac".to_vec()));
/// assert_eq!(pr_store::prefix_end(&[1, 0xFF]), Some(vec![2]));
/// assert_eq!(pr_store::prefix_end(&[0xFF, 0xFF]), None);
/// assert_eq!(pr_store::prefix_end(&[]), None);
/// ```
pub fn prefix_end(prefix: &[u8]) -> Option<Vec<u8>> {
    let last = prefix.iter().rposition(|&b| b != 0xFF)?;
    let mut end = prefix[..=last].to_vec();
    if let Some(byte) = end.last_mut() {
        *byte += 1;
    }
    Some(end)
}

#[cfg(test)]
mod tests {
    use super::prefix_end;
    use proptest::prelude::*;

    proptest! {
        // Every key with the prefix sorts below the end, every key without
        // it and not below the prefix sorts at or above it.
        #[test]
        fn end_bounds_exactly_the_prefixed_keys(
            prefix in proptest::collection::vec(any::<u8>(), 0..4),
            key in proptest::collection::vec(any::<u8>(), 0..6),
        ) {
            let in_range = key.as_slice() >= prefix.as_slice()
                && prefix_end(&prefix).is_none_or(|end| key < end);
            prop_assert_eq!(in_range, key.starts_with(&prefix));
        }
    }

    #[test]
    fn edge_cases() {
        assert_eq!(prefix_end(&[0]), Some(vec![1]));
        assert_eq!(prefix_end(&[0xFE]), Some(vec![0xFF]));
        assert_eq!(prefix_end(&[0xFF]), None);
        assert_eq!(prefix_end(&[3, 0xFF, 0xFF]), Some(vec![4]));
    }
}
