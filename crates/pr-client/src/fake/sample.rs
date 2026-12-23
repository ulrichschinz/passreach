// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! The deterministic sample vault of the fake (`05` §2.1, ADR 0576):
//! 200 items of every template and field kind, with tags, favourites,
//! trash, archive, passkeys, TOTP, password history, attachments, app
//! links, a conflict, pending changes and a damaged item.

use std::collections::BTreeMap;

use crate::fake::data::{
    AttachmentData, ConflictData, FieldData, ItemData, ItemRecord, PasskeyData, RevisionData,
};
use crate::platform::splitmix64;
use crate::{
    AppLink, AttachmentId, ConflictId, ConflictRef, DeviceId, FieldId, FieldKind, ItemId,
    MatchMode, UriView,
};

/// 2026-12-12T00:00:00Z, the fake's "now" at start.
pub(crate) const START: u64 = 1_797_033_600;
const DAY: u64 = 86_400;

/// Deterministic randomness for the sample vault and the fake.
#[derive(Clone, Debug)]
pub(crate) struct Rng(pub u64);

impl Rng {
    pub fn next(&mut self) -> u64 {
        splitmix64(&mut self.0)
    }

    pub fn below(&mut self, n: u64) -> u64 {
        if n == 0 { 0 } else { self.next() % n }
    }

    pub fn chance(&mut self, percent: u64) -> bool {
        self.below(100) < percent
    }

    pub fn pick<'a, T>(&mut self, items: &'a [T]) -> &'a T {
        let i = usize::try_from(self.below(items.len() as u64)).unwrap_or(0);
        &items[i.min(items.len().saturating_sub(1))]
    }

    pub fn bytes<const N: usize>(&mut self) -> [u8; N] {
        let mut out = [0u8; N];
        for chunk in out.chunks_mut(8) {
            for (dst, src) in chunk.iter_mut().zip(self.next().to_le_bytes()) {
                *dst = src;
            }
        }
        out
    }

    pub fn text(&mut self, alphabet: &[u8], len: usize) -> String {
        (0..len).map(|_| char::from(*self.pick(alphabet))).collect()
    }
}

/// The three devices of the sample account.
pub(crate) fn device_ids(seed: u64) -> [DeviceId; 3] {
    let mut rng = Rng(seed ^ 0xD5D5_D5D5);
    [
        DeviceId::from_bytes(rng.bytes()),
        DeviceId::from_bytes(rng.bytes()),
        DeviceId::from_bytes(rng.bytes()),
    ]
}

const SERVICES: &[&str] = &[
    "Atlas", "Birch", "Copper", "Delta", "Ember", "Fjord", "Garnet", "Harbor", "Indigo", "Juniper",
    "Kestrel", "Lumen", "Meadow", "Nimbus", "Orchid", "Pebble", "Quill", "Raven", "Saffron",
    "Tundra", "Umber", "Vessel", "Willow", "Xenon", "Yarrow", "Zephyr",
];
const PREFIXES: &[&str] = &["", "www.", "login.", "accounts.", "app."];
const TLDS: &[&str] = &["test", "example", "test", "example.co.uk"];
const USERS: &[&str] = &["alex", "sam", "kim", "robin", "luca", "mira", "jo", "noor"];
const TAGS: &[&str] = &[
    "private",
    "work",
    "work/dev",
    "work/ops",
    "finance",
    "finance/bank",
    "shopping",
    "family",
    "travel",
    "games",
];
const WEAK: &[&str] = &["123456", "password1", "sommer2024", "qwertz", "letmein"];
const SHARED: &[&str] = &["Tr0mbone-Garden!", "blue-river-42", "Kaffee&Kuchen9"];
const ALNUM: &[u8] = b"abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789";
const SYMBOLS: &[u8] = b"abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789-_!$%&*";
const BASE32: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
const DIGITS: &[u8] = b"0123456789";

/// Logins with addresses that exercise the matching rules (`08` §6, SCR-02,
/// T-03 hosts): `(name, uri, mode)`.
const SPECIAL_LOGINS: &[(&str, &str, MatchMode)] = &[
    ("Mail", "https://www.mail.test", MatchMode::Host),
    ("Shop", "https://login.shop.test", MatchMode::Host),
    ("Bank", "https://banking.bank.test", MatchMode::Host),
    ("DevHub", "https://devhub.test", MatchMode::Host),
    ("News", "https://www.news.test", MatchMode::Host),
    ("Forum", "https://community.forum.test", MatchMode::Host),
    ("Intranet", "http://intranet.test", MatchMode::Host),
    ("Versand", "https://www.versand.test", MatchMode::Host),
    (
        "Versand B2B",
        "https://www.versand.test:8443",
        MatchMode::Host,
    ),
    ("NAS", "https://nas.tail1234.ts.net", MatchMode::Host),
    ("Blog", "https://alice.github.io", MatchMode::Host),
    ("Router", "https://192.168.1.1", MatchMode::Exact),
    ("Dev server", "http://localhost:3000", MatchMode::Exact),
    ("Cloud", "https://cloud.example.com", MatchMode::Domain),
    ("Bücher", "https://xn--bcher-kva.example", MatchMode::Host),
    ("Wiki", "https://wiki.example.org/start", MatchMode::Prefix),
    ("Tickets", "https://tickets.example.org", MatchMode::Regex),
    ("Old portal", "https://portal.example.org", MatchMode::Never),
];

struct Builder {
    rng: Rng,
    devices: [DeviceId; 3],
    items: BTreeMap<ItemId, ItemRecord>,
    order: Vec<ItemId>,
}

impl Builder {
    fn field(&mut self, kind: FieldKind, label: &str, value: String) -> FieldData {
        FieldData {
            id: FieldId::from_bytes(self.rng.bytes()),
            sensitive: kind.sensitive_by_default(),
            kind,
            label: label.to_owned(),
            section: None,
            value,
        }
    }

    fn password(&mut self) -> String {
        let n = self.rng.below(100);
        if n < 8 {
            (*self.rng.pick(WEAK)).to_owned()
        } else if n < 16 {
            (*self.rng.pick(SHARED)).to_owned()
        } else {
            self.rng.text(SYMBOLS, 18)
        }
    }

    fn add(&mut self, mut data: ItemData) {
        let id = ItemId::from_bytes(self.rng.bytes());
        let age = DAY * (1 + self.rng.below(900));
        data.created_at = START - age;
        data.modified_at = START - self.rng.below(age);
        if self.rng.chance(40) {
            let tag = (*self.rng.pick(TAGS)).to_owned();
            data.tags.push(tag);
        }
        // One to three revisions for "Verlauf".
        let revisions_n = 1 + self.rng.below(3);
        let mut revisions = Vec::new();
        for r in 1..=revisions_n {
            let mut old = data.clone();
            if r < revisions_n {
                old.name = format!("{} (rev {r})", data.name);
                old.modified_at = data.created_at + (r - 1) * DAY;
            }
            let device = self.rng.pick(&self.devices).clone();
            revisions.push(RevisionData {
                revision: r,
                data: old,
                device,
            });
        }
        let last_used = self
            .rng
            .chance(60)
            .then(|| START - self.rng.below(60 * DAY));
        self.order.push(id.clone());
        self.items.insert(
            id.clone(),
            ItemRecord {
                id,
                data,
                revisions,
                pending: false,
                damaged_by: None,
                last_used,
            },
        );
    }

    fn login(&mut self, name: String, uri: String, mode: MatchMode) -> ItemData {
        let user = format!("{}@{}", self.rng.pick(USERS), "mail.test");
        let pw = self.password();
        let mut d = ItemData {
            template: "login".into(),
            name,
            uris: vec![UriView {
                uri,
                match_mode: mode,
            }],
            ..ItemData::default()
        };
        d.fields
            .push(self.field(FieldKind::Username, "Username", user));
        d.fields
            .push(self.field(FieldKind::Password, "Password", pw));
        d
    }
}

/// Number of items per template in the sample vault.
#[cfg(test)]
const COUNTS: &[(&str, usize)] = &[
    ("login", 110),
    ("card", 12),
    ("identity", 8),
    ("note", 15),
    ("ssh_key", 6),
    ("wifi", 8),
    ("license", 8),
    ("bank_account", 8),
    ("id_document", 6),
    ("api_access", 10),
    ("custom", 9),
];

/// Builds the name and fields of the `k`-th item of a template.
type MakeItem = dyn Fn(&mut Builder, usize) -> (String, Vec<FieldData>);

fn add_simple(b: &mut Builder, template: &str, n: usize, make: &MakeItem) {
    for k in 0..n {
        let (name, fields) = make(b, k);
        b.add(ItemData {
            template: template.to_owned(),
            name,
            fields,
            ..ItemData::default()
        });
    }
}

/// Builds the sample vault for `seed`; the same seed gives the same vault.
pub(crate) fn vault(seed: u64) -> (BTreeMap<ItemId, ItemRecord>, Vec<ItemId>) {
    let mut b = Builder {
        rng: Rng(seed),
        devices: device_ids(seed),
        items: BTreeMap::new(),
        order: Vec::new(),
    };

    // Logins: the special addresses first, then generated services.
    for (name, uri, mode) in SPECIAL_LOGINS {
        let d = b.login((*name).to_owned(), (*uri).to_owned(), *mode);
        b.add(d);
    }
    let mut i = 0usize;
    while b.order.len() < 110 {
        let service = SERVICES[i % SERVICES.len()];
        let round = i / SERVICES.len();
        let prefix = *b.rng.pick(PREFIXES);
        let tld = *b.rng.pick(TLDS);
        let host = format!(
            "{prefix}{}{}.{tld}",
            service.to_lowercase(),
            if round > 0 {
                round.to_string()
            } else {
                String::new()
            }
        );
        let name = if round > 0 {
            format!("{service} {}", round + 1)
        } else {
            service.to_owned()
        };
        let mut d = b.login(name, format!("https://{host}"), MatchMode::Host);
        if i.is_multiple_of(9) {
            // A second address on a related host.
            d.uris.push(UriView {
                uri: format!("https://shop.{}.{tld}", service.to_lowercase()),
                match_mode: MatchMode::Host,
            });
        }
        b.add(d);
        i += 1;
    }

    add_simple(&mut b, "card", 12, &|b, k| {
        let number = format!("4{}", b.rng.text(DIGITS, 15));
        let expiry = format!("20{}-{:02}", 27 + k % 4, 1 + k % 12);
        let cvv = b.rng.text(DIGITS, 3);
        let pin = b.rng.text(DIGITS, 4);
        let holder = format!("{} Example", b.rng.pick(USERS));
        let fields = vec![
            b.field(FieldKind::Text, "Cardholder", holder),
            b.field(FieldKind::CardNumber, "Number", number),
            b.field(FieldKind::MonthYear, "Expiry", expiry),
            b.field(FieldKind::Cvv, "Security code", cvv),
            b.field(FieldKind::Pin, "PIN", pin),
        ];
        (format!("Card {}", k + 1), fields)
    });
    add_simple(&mut b, "identity", 8, &|b, k| {
        let user = *b.rng.pick(USERS);
        let phone = format!("+49 30 {}", b.rng.text(DIGITS, 7));
        let fields = vec![
            b.field(FieldKind::Text, "Full name", format!("{user} Example")),
            b.field(FieldKind::Email, "Email", format!("{user}@mail.test")),
            b.field(FieldKind::Phone, "Phone", phone),
            b.field(
                FieldKind::Date,
                "Date of birth",
                format!("19{}-0{}-1{}", 60 + k, 1 + k % 9, k % 9),
            ),
            b.field(
                FieldKind::Multiline,
                "Address",
                format!("Musterweg {}\n10115 Berlin", k + 1),
            ),
        ];
        (format!("Identity {}", k + 1), fields)
    });
    add_simple(&mut b, "note", 15, &|b, k| {
        let fields = vec![b.field(
            FieldKind::Multiline,
            "Note",
            format!("Sample note {} with some text.", k + 1),
        )];
        (format!("Note {}", k + 1), fields)
    });
    add_simple(&mut b, "ssh_key", 6, &|b, k| {
        let key = b.rng.text(ALNUM, 43);
        let fields = vec![
            b.field(FieldKind::SshPrivate, "Private key", format!("-----BEGIN OPENSSH PRIVATE KEY-----\nFAKE{key}\n-----END OPENSSH PRIVATE KEY-----")),
            b.field(FieldKind::SshPublic, "Public key", format!("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5{key} host{k}")),
            b.field(FieldKind::Text, "Comment", format!("server {}", k + 1)),
        ];
        (format!("SSH key {}", k + 1), fields)
    });
    add_simple(&mut b, "wifi", 8, &|b, k| {
        let pw = b.password();
        let fields = vec![
            b.field(FieldKind::Text, "Network name", format!("Home-{}", k + 1)),
            b.field(FieldKind::Password, "Password", pw),
            b.field(FieldKind::Text, "Security", "WPA3".to_owned()),
        ];
        (format!("Wi-Fi {}", k + 1), fields)
    });
    add_simple(&mut b, "license", 8, &|b, k| {
        let key = b.rng.text(BASE32, 20);
        let fields = vec![
            b.field(FieldKind::Text, "Product", format!("Product {}", k + 1)),
            b.field(FieldKind::Secret, "Licence key", key),
            b.field(
                FieldKind::Email,
                "Registered to",
                "kim@mail.test".to_owned(),
            ),
            b.field(
                FieldKind::Date,
                "Purchased",
                format!("2025-0{}-15", 1 + k % 9),
            ),
        ];
        (format!("Licence {}", k + 1), fields)
    });
    add_simple(&mut b, "bank_account", 8, &|b, k| {
        let iban = format!("DE89{}", b.rng.text(DIGITS, 18));
        let pin = b.rng.text(DIGITS, 5);
        let fields = vec![
            b.field(FieldKind::Text, "Bank", format!("Sample Bank {}", k + 1)),
            b.field(FieldKind::Iban, "IBAN", iban),
            b.field(FieldKind::Text, "BIC", "TESTDEFFXXX".to_owned()),
            b.field(FieldKind::Pin, "PIN", pin),
        ];
        (format!("Bank account {}", k + 1), fields)
    });
    add_simple(&mut b, "id_document", 6, &|b, k| {
        let number = b.rng.text(BASE32, 9);
        let fields = vec![
            b.field(FieldKind::Text, "Document number", number),
            b.field(
                FieldKind::Date,
                "Valid until",
                format!("203{}-06-30", k % 10),
            ),
            b.field(FieldKind::Text, "Issuing country", "DE".to_owned()),
        ];
        (format!("ID document {}", k + 1), fields)
    });
    for k in 0..10 {
        let secret = b.rng.text(SYMBOLS, 32);
        let key_id = b.rng.text(ALNUM, 12);
        let fields = vec![
            b.field(
                FieldKind::Url,
                "Endpoint",
                format!("https://api.service{k}.test/v1"),
            ),
            b.field(FieldKind::Username, "Key id", key_id),
            b.field(FieldKind::Secret, "Secret", secret),
        ];
        b.add(ItemData {
            template: "api_access".into(),
            name: format!("API {}", k + 1),
            fields,
            uris: vec![UriView {
                uri: format!("https://api.service{k}.test"),
                match_mode: MatchMode::Host,
            }],
            ..ItemData::default()
        });
    }
    // Custom items carry every field kind, a section, a valid and a broken
    // link, and a kind this client does not know.
    for k in 0..9 {
        let mut fields = Vec::new();
        for kind in FieldKind::KNOWN.iter().filter(|k| **k != FieldKind::Linked) {
            let value = match kind {
                FieldKind::Boolean => if k % 2 == 0 { "true" } else { "false" }.to_owned(),
                FieldKind::Date => "2026-01-31".to_owned(),
                FieldKind::MonthYear => "2027-08".to_owned(),
                FieldKind::Totp => b.rng.text(BASE32, 32),
                FieldKind::Email => "noor@mail.test".to_owned(),
                FieldKind::Url => "https://custom.test".to_owned(),
                _ => b.rng.text(ALNUM, 12),
            };
            let label = format!("{} field", kind.name());
            let mut f = b.field(kind.clone(), &label, value);
            f.section = Some(if f.sensitive { "Secrets" } else { "Details" }.to_owned());
            fields.push(f);
        }
        let target = fields
            .first()
            .map(|f| f.id.as_str().to_owned())
            .unwrap_or_default();
        fields.push(b.field(FieldKind::Linked, "Same as text", target));
        fields.push(b.field(
            FieldKind::Linked,
            "Broken link",
            "00000000000000ff".to_owned(),
        ));
        let codes = b.rng.text(ALNUM, 24);
        let mut unknown = b.field(
            FieldKind::Unknown("recovery_codes".into()),
            "Recovery codes",
            codes,
        );
        unknown.sensitive = true;
        fields.push(unknown);
        b.add(ItemData {
            template: "custom".into(),
            name: format!("Custom {}", k + 1),
            fields,
            ..ItemData::default()
        });
    }

    decorate(&mut b);
    (b.items, b.order)
}

/// Adds the special states to chosen items.
fn decorate(b: &mut Builder) {
    let ids = b.order.clone();
    let logins: Vec<ItemId> = ids
        .iter()
        .filter(|id| b.items.get(*id).is_some_and(|r| r.data.template == "login"))
        .cloned()
        .collect();
    let others: Vec<ItemId> = ids
        .iter()
        .filter(|id| b.items.get(*id).is_some_and(|r| r.data.template != "login"))
        .cloned()
        .collect();
    let devices = b.devices.clone();
    let mut rng = b.rng.clone();

    let mut edit = |id: &ItemId, f: &mut dyn FnMut(&mut ItemRecord, &mut Rng)| {
        if let Some(r) = b.items.get_mut(id) {
            f(r, &mut rng);
            if let Some(last) = r.revisions.last_mut() {
                last.data = r.data.clone();
            }
        }
    };

    // TOTP on 25 logins (skipping the special ones that tests use bare).
    for id in logins.iter().skip(20).step_by(3).take(25) {
        edit(id, &mut |r, rng| {
            let secret = rng.text(BASE32, 32);
            r.data.fields.push(FieldData {
                id: FieldId::from_bytes(rng.bytes()),
                kind: FieldKind::Totp,
                label: "One-time code".into(),
                section: None,
                sensitive: true,
                value: format!("otpauth://totp/Sample?secret={secret}&period=30&digits=6"),
            });
        });
    }
    // Passkeys on 6 logins, one of them without a password.
    for (n, id) in logins.iter().skip(21).step_by(7).take(6).enumerate() {
        edit(id, &mut |r, rng| {
            let host = r.data.first_host().unwrap_or_default();
            r.data.passkeys.push(PasskeyData {
                credential_id: base64url(&rng.bytes::<16>()),
                rp_id: crate::fake::matching::registrable_domain(&host).unwrap_or(host),
                user_name: r
                    .data
                    .username()
                    .map(|f| f.value.clone())
                    .unwrap_or_default(),
                user_handle: rng.bytes::<16>().to_vec(),
                created_at: START - 10 * DAY,
            });
            if n == 0 {
                r.data.fields.retain(|f| f.kind != FieldKind::Password);
                r.data.name = format!("{} (passkey only)", r.data.name);
            }
        });
    }
    // Favourites: 15.
    for id in ids.iter().step_by(13).take(15) {
        edit(id, &mut |r, _| r.data.favorite = true);
    }
    // Password history on 20 logins; old passwords for the health report.
    for id in logins.iter().skip(25).step_by(4).take(20) {
        edit(id, &mut |r, rng| {
            for k in 0..(1 + rng.below(3)) {
                let old = rng.text(SYMBOLS, 14);
                r.data
                    .password_history
                    .push((old, START - (k + 1) * 90 * DAY));
            }
        });
    }
    // Reprompt on 5 items: the bank login and four others.
    if let Some(bank) = logins.get(2) {
        edit(bank, &mut |r, _| r.data.reprompt = true);
    }
    for id in others.iter().step_by(17).take(4) {
        edit(id, &mut |r, _| r.data.reprompt = true);
    }
    // Attachments on 3 items.
    for (n, id) in others.iter().skip(2).step_by(29).take(3).enumerate() {
        edit(id, &mut |r, rng| {
            r.data.attachments.push(AttachmentData {
                id: AttachmentId::from_bytes(rng.bytes()),
                name: format!("scan-{}.pdf", n + 1),
                content: format!("%PDF-1.7 fake attachment {}", n + 1)
                    .into_bytes()
                    .into(),
            });
        });
    }
    // App links on 2 logins (wave B).
    for id in logins.iter().skip(30).take(2) {
        edit(id, &mut |r, rng| {
            r.data.app_links.push(AppLink {
                package: format!(
                    "test.sample.{}",
                    r.data.name.to_lowercase().replace(' ', "")
                ),
                cert_sha256: crate::ids::to_hex(&rng.bytes::<32>()),
                verified_by_assetlinks: true,
            });
        });
    }
    // Archive: 8, trash: 10 (one 29 days old), from the generated logins
    // and the other templates.
    for id in logins
        .iter()
        .skip(60)
        .step_by(5)
        .take(5)
        .chain(others.iter().skip(5).step_by(23).take(3))
    {
        edit(id, &mut |r, _| r.data.archived = true);
    }
    for (n, id) in logins
        .iter()
        .skip(62)
        .step_by(5)
        .take(6)
        .chain(others.iter().skip(7).step_by(19).take(4))
        .enumerate()
    {
        edit(id, &mut |r, _| {
            let days = if n == 0 { 29 } else { 1 + n as u64 * 2 };
            r.data.trashed_at = Some(START - days * DAY);
        });
    }
    // Old passwords: 6 logins unchanged for more than a year.
    for id in logins.iter().skip(40).step_by(6).take(6) {
        edit(id, &mut |r, _| {
            r.data.created_at = START - 800 * DAY;
            r.data.modified_at = START - 500 * DAY;
            r.data.password_history.clear();
        });
    }
    // The conflict: "Mail" (first login) got a name and a password from
    // another device at the same time.
    if let Some(mail) = logins.first() {
        let other = devices[1].clone();
        edit(mail, &mut |r, rng| {
            let pw_field = r.data.password().map(|f| (f.id.clone(), f.label.clone()));
            r.data.conflicts.push(ConflictData {
                id: ConflictId::from_bytes(rng.bytes()),
                target: ConflictRef::Key { key: "name".into() },
                label: "name".into(),
                value: "Mail (work)".into(),
                sensitive: false,
                device: other.clone(),
                time: START - DAY,
            });
            if let Some((field_id, label)) = pw_field {
                r.data.conflicts.push(ConflictData {
                    id: ConflictId::from_bytes(rng.bytes()),
                    target: ConflictRef::Field { field_id },
                    label,
                    value: rng.text(SYMBOLS, 16),
                    sensitive: true,
                    device: other.clone(),
                    time: START - DAY,
                });
            }
        });
    }
    // Pending changes: 4 items edited locally and not yet pushed.
    for id in ids.iter().skip(3).step_by(47).take(4) {
        edit(id, &mut |r, _| {
            r.pending = true;
            r.data.notes = "Changed offline.".into();
            r.data.modified_at = START - 3600;
        });
    }
    // One damaged item (a record that did not open; previous revision shown).
    if let Some(id) = others.get(11) {
        let by = devices[2].clone();
        edit(id, &mut |r, _| r.damaged_by = Some(by.clone()));
    }
}

/// Applies a contract-suite scenario (`FakeClient::seed`) to the vault.
pub(crate) fn seed(s: &mut crate::fake::State, scenario: crate::fake::Scenario) {
    use crate::fake::Scenario;
    let find = |s: &crate::fake::State, name: &str| {
        s.items
            .values()
            .find(|r| r.data.name == name)
            .map(|r| r.id.clone())
    };
    let other = device_ids(s.seed)[1].clone();
    let now = s.now;
    match scenario {
        Scenario::Conflict => {
            let Some(id) = find(s, "Mail") else { return };
            let conflict_id = ConflictId::from_bytes(s.rng.bytes());
            let value = s.rng.text(SYMBOLS, 16);
            if let Some(r) = s.items.get_mut(&id)
                && let Some(pw) = r.data.password().map(|f| (f.id.clone(), f.label.clone()))
                && !r.data.conflicts.iter().any(|c| {
                    c.target
                        == ConflictRef::Field {
                            field_id: pw.0.clone(),
                        }
                })
            {
                r.data.conflicts.push(ConflictData {
                    id: conflict_id,
                    target: ConflictRef::Field { field_id: pw.0 },
                    label: pw.1,
                    value,
                    sensitive: true,
                    device: other,
                    time: now - DAY,
                });
            }
        }
        Scenario::PendingWrite => {
            if let Some(r) = find(s, "Mail").and_then(|id| s.items.get_mut(&id)) {
                r.pending = true;
            }
        }
        Scenario::Damaged => {
            let by = device_ids(s.seed)[2].clone();
            if let Some(r) = find(s, "Note 1").and_then(|id| s.items.get_mut(&id)) {
                r.damaged_by = Some(by);
            }
        }
        Scenario::HealthFindings => {
            for name in ["Shop", "News"] {
                if let Some(r) = find(s, name).and_then(|id| s.items.get_mut(&id))
                    && let Some(f) = r
                        .data
                        .fields
                        .iter_mut()
                        .find(|f| f.kind == FieldKind::Password)
                {
                    f.value = "123456".to_owned();
                }
            }
        }
        Scenario::Unreadable => {
            let id = ItemId::from_bytes(s.rng.bytes());
            let r = ItemRecord {
                id: id.clone(),
                data: ItemData {
                    created_at: now,
                    modified_at: now,
                    ..ItemData::default()
                },
                revisions: Vec::new(),
                pending: false,
                damaged_by: Some(other),
                last_used: None,
            };
            s.items.insert(id.clone(), r);
            s.items_changed(vec![id]);
        }
        Scenario::TrashNearlyExpired => {
            if let Some(r) = find(s, "Atlas").and_then(|id| s.items.get_mut(&id)) {
                r.data.trashed_at = Some(now - 30 * DAY + 3600);
            }
        }
    }
}

/// The sample vault as neutral JSON (`tests/contract/sample-vault.json`):
/// what a real client imports to get the contract suite's sample account.
/// Item states that only sync produces (conflicts, pending changes, damage)
/// are not in it; the fixture hooks prepare them.
pub(crate) fn neutral_json(seed: u64) -> String {
    use crate::fake::tools::json_str as q;
    let (items, order) = vault(seed);
    let mut out = String::from("{\n  \"format\": \"passreach-sample-vault/1\",\n");
    out.push_str("  \"equivalentDomains\": [[\"versand.test\", \"versand-partner.test\"]],\n");
    out.push_str("  \"neverSaveHosts\": [\"intranet.test\"],\n  \"items\": [\n");
    let mut first = true;
    for id in &order {
        let Some(r) = items.get(id) else { continue };
        let d = &r.data;
        if !first {
            out.push_str(",\n");
        }
        first = false;
        let index_of = |fid: &str| d.fields.iter().position(|f| f.id.as_str() == fid);
        let fields: Vec<String> = d
            .fields
            .iter()
            .map(|f| {
                let value = if f.kind == FieldKind::Linked {
                    format!(
                        "\"linkedTo\": {}",
                        index_of(&f.value).map_or_else(|| "null".to_owned(), |i| i.to_string())
                    )
                } else {
                    format!("\"value\": {}", q(&f.value))
                };
                format!(
                    "{{\"kind\": {}, \"label\": {}, \"sensitive\": {}, \"section\": {}, {value}}}",
                    q(f.kind.name()),
                    q(&f.label),
                    f.sensitive,
                    f.section.as_deref().map_or_else(|| "null".to_owned(), q),
                )
            })
            .collect();
        let uris: Vec<String> = d
            .uris
            .iter()
            .map(|u| {
                let mode = match u.match_mode {
                    MatchMode::Host => "host",
                    MatchMode::Domain => "domain",
                    MatchMode::Exact => "exact",
                    MatchMode::Prefix => "prefix",
                    MatchMode::Regex => "regex",
                    MatchMode::Never => "never",
                };
                format!("{{\"uri\": {}, \"match\": {}}}", q(&u.uri), q(mode))
            })
            .collect();
        let apps: Vec<String> = d
            .app_links
            .iter()
            .map(|a| {
                format!(
                    "{{\"package\": {}, \"certSha256\": {}, \"verifiedBy\": {}}}",
                    q(&a.package),
                    q(&a.cert_sha256),
                    q(if a.verified_by_assetlinks {
                        "assetlinks"
                    } else {
                        "user"
                    })
                )
            })
            .collect();
        let attachments: Vec<String> = d
            .attachments
            .iter()
            .map(|a| {
                format!(
                    "{{\"name\": {}, \"text\": {}}}",
                    q(&a.name),
                    q(&String::from_utf8_lossy(&a.content))
                )
            })
            .collect();
        let passkeys: Vec<String> = d
            .passkeys
            .iter()
            .map(|p| {
                format!(
                    "{{\"rpId\": {}, \"userName\": {}, \"credentialId\": {}, \"userHandle\": {}}}",
                    q(&p.rp_id),
                    q(&p.user_name),
                    q(&p.credential_id),
                    q(&base64url(&p.user_handle))
                )
            })
            .collect();
        let tags: Vec<String> = d.tags.iter().map(|t| q(t)).collect();
        out.push_str(&format!(
            "    {{\"template\": {}, \"name\": {}, \"notes\": {}, \"tags\": [{}], \"favorite\": {}, \"archived\": {}, \"trashed\": {}, \"reprompt\": {},\n     \"uris\": [{}],\n     \"appLinks\": [{}],\n     \"attachments\": [{}],\n     \"passkeys\": [{}],\n     \"fields\": [\n       {}\n     ]}}",
            q(&d.template),
            q(&d.name),
            q(&d.notes),
            tags.join(", "),
            d.favorite,
            d.archived,
            d.trashed_at.is_some(),
            d.reprompt,
            uris.join(", "),
            apps.join(", "),
            attachments.join(", "),
            passkeys.join(", "),
            fields.join(",\n       "),
        ));
    }
    out.push_str("\n  ]\n}\n");
    out
}

/// Base64url without padding.
pub(crate) fn base64url(bytes: &[u8]) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        let chars = chunk.len() + 1;
        for i in 0..chars {
            out.push(char::from(A[((n >> (18 - 6 * i)) & 63) as usize]));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64url_known_values() {
        assert_eq!(base64url(b""), "");
        assert_eq!(base64url(b"f"), "Zg");
        assert_eq!(base64url(b"fo"), "Zm8");
        assert_eq!(base64url(b"foo"), "Zm9v");
        assert_eq!(base64url(&[0xfb, 0xff]), "-_8");
    }

    #[test]
    fn counts_per_template() {
        let (items, order) = vault(1);
        assert_eq!(items.len(), 200);
        assert_eq!(order.len(), 200);
        for (template, n) in COUNTS {
            let got = items
                .values()
                .filter(|r| r.data.template == *template)
                .count();
            assert_eq!(got, *n, "{template}");
        }
    }

    #[test]
    fn rng_helpers() {
        let mut r = Rng(1);
        assert_eq!(r.below(0), 0);
        assert!(r.below(10) < 10);
        assert_eq!(r.text(b"a", 3), "aaa");
    }
}
