// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Errors of the local store.

use core::fmt;

/// A failure of the local store.
///
/// `detail` is for developers and logs. It never contains a key or a value,
/// only the operation and the error code of the backend.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StoreError {
    /// The storage is full.
    Full,
    /// The storage is corrupt or unreadable; `detail` has no secrets.
    Corrupt {
        /// For developers.
        detail: String,
    },
    /// Another failure; `detail` has no secrets.
    Other {
        /// For developers.
        detail: String,
    },
}

impl StoreError {
    /// A [`StoreError::Other`] with the given detail (for implementations
    /// of [`Store`](crate::Store); never put a key or value in it).
    pub fn other(detail: impl Into<String>) -> Self {
        StoreError::Other {
            detail: detail.into(),
        }
    }

    /// A [`StoreError::Corrupt`] with the given detail (same rule).
    pub fn corrupt(detail: impl Into<String>) -> Self {
        StoreError::Corrupt {
            detail: detail.into(),
        }
    }
}

impl fmt::Display for StoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            StoreError::Full => f.write_str("local store: storage full"),
            StoreError::Corrupt { detail } => write!(f, "local store corrupt: {detail}"),
            StoreError::Other { detail } => write!(f, "local store: {detail}"),
        }
    }
}

impl std::error::Error for StoreError {}

#[cfg(test)]
mod tests {
    use super::StoreError;

    #[test]
    fn display_names_the_kind() {
        assert_eq!(StoreError::Full.to_string(), "local store: storage full");
        assert_eq!(
            StoreError::corrupt("x").to_string(),
            "local store corrupt: x"
        );
        assert_eq!(StoreError::other("y").to_string(), "local store: y");
    }
}
