// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! User texts for the refusals around a key rotation or a changed master
//! password, and after a restore (ADR 0807, 0808, 0818, 0838).
//!
//! `ClientError` is frozen, and [`ClientError::InvalidState`] carries only a
//! reason for developers. These refusals tell the user what to do next, so
//! each has a text in the catalogue; the interfaces ask here if
//! [`ClientError::message`] has none.

use super::{mend, recovery, restored, rotation};
use crate::{ClientError, UserMessage};

/// What a reason contains, and the text for it.
const WORDS: [(&str, &str); 7] = [
    (rotation::OTHER_WINDOW, "rotate-other-window"),
    (rotation::STILL_BELOW, "rotate-still-below"),
    (mend::LEFT_BEHIND, "rotate-left-behind"),
    (recovery::NEWER_PASSWORD, "device-pair-newer-password"),
    (recovery::KIT_NOT_YET, "kit-not-yet"),
    (restored::KEYS_GONE, "restored-keys-gone"),
    (restored::MAYBE_SENT, "restored-maybe-sent"),
];

/// The user text for `e`: its own, or one of those above.
#[must_use]
pub fn message_of(e: &ClientError) -> Option<UserMessage> {
    e.message().or_else(|| match e {
        ClientError::InvalidState { reason } => WORDS
            .iter()
            .find(|(part, _)| reason.contains(part))
            .map(|(_, id)| UserMessage::new(id)),
        _ => None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_refusals_of_a_rotation_have_a_text() {
        let id = |e: &ClientError| message_of(e).map(|m| m.id);
        for (reason, id_of) in WORDS {
            let e = ClientError::InvalidState {
                reason: format!("2 change(s) are {reason}; and more"),
            };
            assert_eq!(id(&e).as_deref(), Some(id_of));
        }
        for (e, want) in [
            (ClientError::GrantRejected, "diag-grant-rejected"),
            (ClientError::Locked, "lock-title"),
        ] {
            assert_eq!(id(&e).as_deref(), Some(want));
        }
        let other = ClientError::InvalidState {
            reason: "anything else".to_owned(),
        };
        assert_eq!(id(&other), None);
    }
}
