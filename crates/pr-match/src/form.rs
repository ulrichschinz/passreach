// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Form field classification as data (C-08, E-05).
//!
//! The content script stays free of dependencies and reads [`RULES`] (as
//! JSON through the WASM core); [`classify_field`] is the reference
//! implementation the tests and the CLI use. `autocomplete` wins over
//! every heuristic; then the input type; then words in `name`, `id`,
//! label and placeholder (German and English).

/// What a field holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FieldClass {
    /// User name or e-mail address of a login.
    Username,
    /// The current password.
    CurrentPassword,
    /// A new password (sign-up, change password).
    NewPassword,
    /// A one-time code (never offered for saving, SCR-02 rule 3).
    OneTimeCode,
    /// Card number.
    CardNumber,
    /// Card security code (never a credential, SCR-02 rule 3).
    CardCvv,
    /// Card expiry.
    CardExpiry,
    /// Card holder name.
    CardName,
    /// E-mail address outside a login.
    Email,
    /// Search or anything else.
    Other,
}

/// What the content script knows about a field (read through the
/// prototypes, never through clobberable properties).
#[derive(Clone, Debug, Default)]
pub struct FieldHints<'a> {
    /// `type` attribute, lower case.
    pub input_type: &'a str,
    /// `autocomplete` attribute.
    pub autocomplete: &'a str,
    /// `name` and `id` attributes, label text and placeholder, joined.
    pub words: &'a str,
}

/// A word rule: if any needle occurs in the lower-cased words, the class.
pub struct WordRule {
    /// The class.
    pub class: FieldClass,
    /// Needles, lower case.
    pub needles: &'static [&'static str],
}

/// `autocomplete` tokens and their classes.
pub const AUTOCOMPLETE: &[(&str, FieldClass)] = &[
    ("username", FieldClass::Username),
    ("current-password", FieldClass::CurrentPassword),
    ("new-password", FieldClass::NewPassword),
    ("one-time-code", FieldClass::OneTimeCode),
    ("cc-number", FieldClass::CardNumber),
    ("cc-csc", FieldClass::CardCvv),
    ("cc-exp", FieldClass::CardExpiry),
    ("cc-exp-month", FieldClass::CardExpiry),
    ("cc-exp-year", FieldClass::CardExpiry),
    ("cc-name", FieldClass::CardName),
    ("email", FieldClass::Email),
];

/// Word rules in order; the first that matches wins.
pub const RULES: &[WordRule] = &[
    WordRule {
        class: FieldClass::CardCvv,
        needles: &[
            "cvv",
            "cvc",
            "csc",
            "sicherheitscode",
            "prüfnummer",
            "security code",
        ],
    },
    WordRule {
        class: FieldClass::OneTimeCode,
        needles: &[
            "otp",
            "totp",
            "2fa",
            "one-time",
            "onetime",
            "verification code",
            "einmalcode",
            "bestätigungscode",
            "authenticator",
        ],
    },
    WordRule {
        class: FieldClass::CardNumber,
        needles: &[
            "cardnumber",
            "card-number",
            "card_number",
            "ccnumber",
            "kartennummer",
        ],
    },
    WordRule {
        class: FieldClass::CardExpiry,
        needles: &["expiry", "exp-date", "expdate", "ablauf", "gültig bis"],
    },
    WordRule {
        class: FieldClass::NewPassword,
        needles: &[
            "new-password",
            "newpassword",
            "new_password",
            "neues passwort",
            "confirm",
            "bestätigen",
            "wiederholen",
            "repeat",
        ],
    },
    WordRule {
        class: FieldClass::Username,
        needles: &[
            "user",
            "login",
            "benutzer",
            "anmeldename",
            "account",
            "konto",
            "e-mail",
            "email",
            "mail",
        ],
    },
];

/// Classifies one field.
#[must_use]
pub fn classify_field(h: &FieldHints<'_>) -> FieldClass {
    for token in h.autocomplete.split_whitespace() {
        let token = token.to_ascii_lowercase();
        if let Some((_, c)) = AUTOCOMPLETE.iter().find(|(t, _)| *t == token) {
            return *c;
        }
    }
    let words = h.words.to_lowercase();
    let rule = RULES
        .iter()
        .find(|r| r.needles.iter().any(|n| words.contains(n)))
        .map(|r| r.class);
    match h.input_type {
        "password" => match rule {
            Some(c @ (FieldClass::NewPassword | FieldClass::CardCvv | FieldClass::OneTimeCode)) => {
                c
            }
            _ => FieldClass::CurrentPassword,
        },
        "email" => FieldClass::Username,
        "search" | "hidden" | "checkbox" | "radio" | "submit" | "button" | "file" => {
            FieldClass::Other
        }
        _ => rule.unwrap_or(FieldClass::Other),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn c(t: &str, ac: &str, w: &str) -> FieldClass {
        classify_field(&FieldHints {
            input_type: t,
            autocomplete: ac,
            words: w,
        })
    }

    #[test]
    fn classifies() {
        assert_eq!(c("text", "username", ""), FieldClass::Username);
        assert_eq!(c("password", "", "pass"), FieldClass::CurrentPassword);
        assert_eq!(c("password", "", "Neues Passwort"), FieldClass::NewPassword);
        assert_eq!(c("password", "", "cvv"), FieldClass::CardCvv);
        assert_eq!(c("text", "", "Benutzername"), FieldClass::Username);
        assert_eq!(c("text", "one-time-code", "user"), FieldClass::OneTimeCode);
        assert_eq!(c("tel", "", "otp-code"), FieldClass::OneTimeCode);
        assert_eq!(c("text", "", "Kartennummer"), FieldClass::CardNumber);
        assert_eq!(c("search", "", "user"), FieldClass::Other);
        assert_eq!(c("email", "", ""), FieldClass::Username);
    }
}
