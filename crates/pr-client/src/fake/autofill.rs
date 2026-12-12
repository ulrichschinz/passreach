// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! `Autofill`, `PendingSaves`, `Passkeys` and `Totp` of the fake.

use crate::fake::data::{FieldData, ItemData, PasskeyData};
use crate::fake::sample::base64url;
use crate::fake::vault::{insert, sort, write};
use crate::fake::{Captured, FakeClient, State, matching};
use crate::platform::splitmix64;
use crate::{
    ApiFuture, Autofill, Candidate, Candidates, CapturedLogin, Classification, ClientError,
    ClientEvent, ClientResult, ConfirmationKind, FieldId, FieldKind, FillPayload, FillRequest,
    FillValue, InvalidReason, ItemId, ItemSummary, ItemView, MatchLevel, MatchMode, MismatchReason,
    NotFoundKind, Origin, PasskeyAssertion, PasskeyCandidate, PasskeyCreateRequest, PasskeyCreated,
    PasskeyGetRequest, Passkeys, PendingSave, PendingSaveId, PendingSaveKind, PendingSaves,
    SecretString, SortOrder, Totp, TotpCode, TotpSetup, UriView,
};

/// Captured logins are dropped after this many seconds (`07` §4.3).
const CAPTURE_TTL: u64 = 300;

fn classify_item(s: &State, id: &ItemId, page: &Origin) -> ClientResult<Classification> {
    let r = s.item(id)?;
    Ok(matching::classify(
        &r.data.uris,
        &s.settings.equivalent_domains,
        page,
    ))
}

/// The display form of an origin for dialogs: host for `https` on the
/// default port, else the full origin.
fn shown(o: &Origin) -> String {
    if o.scheme == "https" && o.port.is_none() {
        o.host.clone()
    } else {
        o.to_url()
    }
}

/// The confirmations a fill needs, in the order the UI asks for them.
fn needed(s: &State, req: &FillRequest) -> ClientResult<Vec<(ConfirmationKind, String, String)>> {
    let c = classify_item(s, &req.item_id, &req.frame)?;
    let saved = c.saved.clone().unwrap_or_default();
    let mut out = Vec::new();
    match (c.level, c.reason) {
        (MatchLevel::Hit, _) => {}
        (MatchLevel::Related, _) => out.push((ConfirmationKind::Related, saved, c.current.clone())),
        (MatchLevel::Unrelated, Some(MismatchReason::InsecureScheme)) => {
            out.push((ConfirmationKind::InsecureScheme, saved, c.current.clone()));
        }
        (MatchLevel::Unrelated, _) => {
            out.push((ConfirmationKind::Unrelated, saved, c.current.clone()))
        }
    }
    if req.frame.scheme == "http"
        && !out
            .iter()
            .any(|(k, ..)| *k == ConfirmationKind::InsecureScheme)
    {
        out.push((
            ConfirmationKind::InsecureScheme,
            req.frame.to_url(),
            req.frame.to_url(),
        ));
    }
    if let Some(top) = &req.top
        && *top != req.frame
    {
        out.push((
            ConfirmationKind::CrossOriginFrame,
            top.host_port(),
            req.frame.host_port(),
        ));
    }
    if let Some(target) = &req.form_action {
        let frame_site =
            matching::registrable_domain(&req.frame.host).unwrap_or(req.frame.host.clone());
        let target_site = matching::registrable_domain(&target.host).unwrap_or(target.host.clone());
        if target_site != frame_site {
            out.push((
                ConfirmationKind::CrossSiteFormAction,
                shown(&req.frame),
                shown(target),
            ));
        } else if req.frame.scheme == "https" && target.scheme == "http" {
            out.push((
                ConfirmationKind::InsecureScheme,
                req.frame.to_url(),
                target.to_url(),
            ));
        }
    }
    Ok(out)
}

/// A fake TOTP code: deterministic in secret and time step, not RFC 6238.
pub(crate) fn fake_totp(secret: &str, now: u64, period: u64) -> (String, u32) {
    let step = now / period.max(1);
    let mut h = step;
    for b in secret.bytes() {
        h = h.rotate_left(5) ^ u64::from(b);
        let _ = splitmix64(&mut h);
    }
    let code = splitmix64(&mut h) % 1_000_000;
    let remaining = u32::try_from(period - now % period.max(1)).unwrap_or(30);
    (format!("{code:06}"), remaining)
}

/// The secret and period of a TOTP field value (`otpauth://` or bare
/// base32).
fn totp_params(value: &str) -> (String, u64) {
    let Some(query) = value
        .strip_prefix("otpauth://")
        .and_then(|r| r.split_once('?'))
        .map(|(_, q)| q)
    else {
        return (value.to_owned(), 30);
    };
    let mut secret = String::new();
    let mut period = 30;
    for pair in query.split('&') {
        match pair.split_once('=') {
            Some(("secret", v)) => secret = v.to_owned(),
            Some(("period", v)) => period = v.parse().unwrap_or(30),
            _ => {}
        }
    }
    (secret, period)
}

fn totp_field(d: &ItemData) -> Option<&FieldData> {
    d.first_of(&[FieldKind::Totp])
}

impl Autofill for FakeClient {
    fn classify(&self, origin: Origin, item: ItemId) -> ApiFuture<'_, Classification> {
        self.op(move |s| {
            s.need_unlocked()?;
            classify_item(s, &item, &origin)
        })
    }

    fn candidates(&self, origin: Origin) -> ApiFuture<'_, Candidates> {
        self.op(move |s| {
            s.need_unlocked()?;
            let mut hits = Vec::new();
            let mut related = Vec::new();
            for r in s.items.values() {
                if r.data.trashed_at.is_some() || r.data.archived || r.data.uris.is_empty() {
                    continue;
                }
                let c = matching::classify(&r.data.uris, &s.settings.equivalent_domains, &origin);
                let candidate = |level| Candidate {
                    item: r.summary(),
                    level,
                    matched_uri: c.matched_uri.clone().unwrap_or_default(),
                };
                match c.level {
                    MatchLevel::Hit => hits.push(candidate(MatchLevel::Hit)),
                    MatchLevel::Related => related.push(candidate(MatchLevel::Related)),
                    MatchLevel::Unrelated => {}
                }
            }
            let order = |list: &mut Vec<Candidate>, by: SortOrder| {
                let mut items: Vec<ItemSummary> = list.iter().map(|c| c.item.clone()).collect();
                sort(&mut items, by);
                list.sort_by_key(|c| items.iter().position(|i| i.id == c.item.id));
            };
            order(&mut hits, SortOrder::LastUsed);
            order(&mut related, SortOrder::Name);
            Ok(Candidates { hits, related })
        })
    }

    fn fill_payload(&self, request: FillRequest) -> ApiFuture<'_, FillPayload> {
        self.op(move |s| {
            s.need_unlocked()?;
            let r = s.item(&request.item_id)?;
            if r.data.trashed_at.is_some() {
                return Err(ClientError::InvalidState {
                    reason: "item is in the trash".into(),
                });
            }
            for (confirmation, saved, current) in needed(s, &request)? {
                if !request.confirmed.contains(&confirmation) {
                    return Err(ClientError::ConfirmationRequired {
                        confirmation,
                        saved,
                        current,
                    });
                }
            }
            s.check_reprompt(&request.item_id)?;
            let now = s.now;
            let r = s.item_mut(&request.item_id)?;
            r.last_used = Some(now);
            let d = &r.data;
            let secret = |f: Option<&FieldData>| f.map(|f| SecretString::from(f.value.as_str()));
            let totp = totp_field(d).map(|f| {
                let (secret, period) = totp_params(&f.value);
                SecretString::from(fake_totp(&secret, now, period).0)
            });
            let is_login_field = |f: &&FieldData| {
                matches!(
                    f.kind,
                    FieldKind::Username | FieldKind::Email | FieldKind::Password | FieldKind::Totp
                )
            };
            let fields = if d.template == "login" {
                Vec::new()
            } else {
                d.fields
                    .iter()
                    .filter(|f| !is_login_field(f) && f.kind != FieldKind::Linked)
                    .map(|f| FillValue {
                        kind: f.kind.clone(),
                        label: f.label.clone(),
                        value: SecretString::from(f.value.as_str()),
                    })
                    .collect()
            };
            Ok(FillPayload {
                item_id: request.item_id.clone(),
                username: secret(d.username()),
                password: secret(d.password()),
                totp,
                fields,
            })
        })
    }

    fn remember_site(&self, origin: Origin, item: ItemId) -> ApiFuture<'_, ItemView> {
        self.op(move |s| {
            s.need_unlocked()?;
            let c = classify_item(s, &item, &origin)?;
            if c.level != MatchLevel::Related {
                return Err(ClientError::invalid("origin", InvalidReason::NotAllowed));
            }
            let mut data = s.item(&item)?.data.clone();
            data.uris.push(UriView {
                uri: origin.to_url(),
                match_mode: MatchMode::Host,
            });
            write(s, &item, data)
        })
    }
}

fn drop_expired(s: &mut State) {
    let now = s.now;
    s.pending_saves.retain(|c| c.save.expires_at > now);
}

impl PendingSaves for FakeClient {
    fn offer(&self, login: CapturedLogin) -> ApiFuture<'_, Option<PendingSave>> {
        self.op(move |s| {
            s.need_unlocked()?;
            drop_expired(s);
            if login.password.is_empty() {
                return Err(ClientError::invalid("password", InvalidReason::Empty));
            }
            let origin = login.origin;
            if s.settings.never_save_hosts.contains(&origin.host) {
                return Ok(None);
            }
            let username = login.username.filter(|u| !u.trim().is_empty());
            let mut update: Option<(ItemId, String)> = None;
            for r in s
                .items
                .values()
                .filter(|r| r.data.trashed_at.is_none() && r.data.template == "login")
            {
                let c = matching::classify(&r.data.uris, &s.settings.equivalent_domains, &origin);
                let insecure_twin = c.level == MatchLevel::Unrelated
                    && c.reason == Some(MismatchReason::InsecureScheme);
                if c.level != MatchLevel::Hit && !insecure_twin {
                    continue;
                }
                let same_user = r.data.username().map(|f| f.value.as_str()) == username.as_deref();
                let same_password = r
                    .data
                    .password()
                    .is_some_and(|f| f.value == login.password.expose());
                if same_user && same_password {
                    // SCR-02 rule 2: same credentials, also on the http twin.
                    return Ok(None);
                }
                // SCR-02 rule 1: only hits are updated.
                if same_user && c.level == MatchLevel::Hit && update.is_none() {
                    update = Some((r.id.clone(), r.data.name.clone()));
                }
            }
            let kind = match update {
                Some((item_id, item_name)) => PendingSaveKind::Update { item_id, item_name },
                None => PendingSaveKind::New,
            };
            s.pending_saves
                .retain(|c| !(c.save.origin == origin && c.save.username == username));
            let save = PendingSave {
                id: PendingSaveId::from_bytes(s.rng.bytes()),
                origin,
                username,
                kind,
                expires_at: s.now + CAPTURE_TTL,
            };
            s.pending_saves.push(Captured {
                save: save.clone(),
                password: login.password,
            });
            s.events.push(ClientEvent::PendingSaveOffered {
                id: save.id.clone(),
            });
            Ok(Some(save))
        })
    }

    fn list(&self) -> ApiFuture<'_, Vec<PendingSave>> {
        self.op(|s| {
            s.need_unlocked()?;
            drop_expired(s);
            Ok(s.pending_saves.iter().map(|c| c.save.clone()).collect())
        })
    }

    fn accept(&self, id: PendingSaveId) -> ApiFuture<'_, ItemView> {
        self.op(move |s| {
            s.need_unlocked()?;
            drop_expired(s);
            let pos = s
                .pending_saves
                .iter()
                .position(|c| c.save.id == id)
                .ok_or(ClientError::not_found(NotFoundKind::PendingSave))?;
            let captured = s.pending_saves.remove(pos);
            let password = captured.password.expose().to_owned();
            match captured.save.kind {
                PendingSaveKind::Update { item_id, .. } => {
                    let mut data = s.item(&item_id)?.data.clone();
                    let now = s.now;
                    match data
                        .fields
                        .iter_mut()
                        .find(|f| f.kind == FieldKind::Password)
                    {
                        Some(f) => {
                            data.password_history
                                .insert(0, (std::mem::take(&mut f.value), now));
                            data.password_history.truncate(20);
                            f.value = password;
                        }
                        None => data.fields.push(new_field(
                            s,
                            FieldKind::Password,
                            "Password",
                            password,
                        )),
                    }
                    write(s, &item_id, data)
                }
                PendingSaveKind::New => {
                    let origin = captured.save.origin;
                    let name =
                        matching::registrable_domain(&origin.host).unwrap_or(origin.host.clone());
                    let mut fields = Vec::new();
                    if let Some(u) = captured.save.username {
                        fields.push(new_field(s, FieldKind::Username, "Username", u));
                    }
                    fields.push(new_field(s, FieldKind::Password, "Password", password));
                    let data = ItemData {
                        template: "login".into(),
                        name,
                        fields,
                        uris: vec![UriView {
                            uri: origin.to_url(),
                            match_mode: MatchMode::Host,
                        }],
                        ..ItemData::default()
                    };
                    Ok(insert(s, data))
                }
            }
        })
    }

    fn dismiss(&self, id: PendingSaveId) -> ApiFuture<'_, ()> {
        self.op(move |s| {
            s.need_unlocked()?;
            let before = s.pending_saves.len();
            s.pending_saves.retain(|c| c.save.id != id);
            if s.pending_saves.len() == before {
                return Err(ClientError::not_found(NotFoundKind::PendingSave));
            }
            Ok(())
        })
    }

    fn never_for_site(&self, id: PendingSaveId) -> ApiFuture<'_, ()> {
        self.op(move |s| {
            s.need_unlocked()?;
            let pos = s
                .pending_saves
                .iter()
                .position(|c| c.save.id == id)
                .ok_or(ClientError::not_found(NotFoundKind::PendingSave))?;
            let host = s.pending_saves.remove(pos).save.origin.host;
            if !s.settings.never_save_hosts.contains(&host) {
                s.settings.never_save_hosts.push(host.clone());
            }
            s.pending_saves.retain(|c| c.save.origin.host != host);
            Ok(())
        })
    }
}

fn new_field(s: &mut State, kind: FieldKind, label: &str, value: String) -> FieldData {
    FieldData {
        id: FieldId::from_bytes(s.rng.bytes()),
        sensitive: kind.sensitive_by_default(),
        kind,
        label: label.to_owned(),
        section: None,
        value,
    }
}

/// `https` only; the RP id must be the host or a registrable parent of it.
fn check_rp(rp_id: &str, origin: &Origin) -> ClientResult<()> {
    let host = &origin.host;
    let parent_ok = host == rp_id
        || (host.ends_with(&format!(".{rp_id}")) && matching::registrable_domain(rp_id).is_some());
    if origin.scheme != "https" || !parent_ok {
        return Err(ClientError::invalid("rpId", InvalidReason::NotAllowed));
    }
    Ok(())
}

/// Fake authenticator data: rpIdHash stand-in, flags, counter 0.
fn auth_data(rp_id: &str, uv: bool) -> Vec<u8> {
    let mut h = 0xA0A0_u64;
    let mut out = Vec::with_capacity(37);
    for b in rp_id.bytes() {
        h ^= u64::from(b);
        let _ = splitmix64(&mut h);
    }
    for _ in 0..4 {
        out.extend_from_slice(&splitmix64(&mut h).to_be_bytes());
    }
    out.push(0x01 | if uv { 0x04 } else { 0 });
    out.extend_from_slice(&[0, 0, 0, 0]);
    out
}

impl Passkeys for FakeClient {
    fn list(&self, rp_id: &str) -> ApiFuture<'_, Vec<PasskeyCandidate>> {
        let rp_id = rp_id.to_owned();
        self.op(move |s| {
            s.need_unlocked()?;
            let mut out = Vec::new();
            for r in s.items.values().filter(|r| r.data.trashed_at.is_none()) {
                for p in r.data.passkeys.iter().filter(|p| p.rp_id == rp_id) {
                    out.push(PasskeyCandidate {
                        item: r.summary(),
                        credential_id: p.credential_id.clone(),
                        user_name: p.user_name.clone(),
                    });
                }
            }
            Ok(out)
        })
    }

    fn create(
        &self,
        request: PasskeyCreateRequest,
        origin: Origin,
    ) -> ApiFuture<'_, PasskeyCreated> {
        self.op(move |s| {
            s.need_unlocked()?;
            check_rp(&request.rp_id, &origin)?;
            if request.challenge.is_empty() || request.user_handle.is_empty() {
                return Err(ClientError::invalid("challenge", InvalidReason::Empty));
            }
            let credential_id = base64url(&s.rng.bytes::<16>());
            let passkey = PasskeyData {
                credential_id: credential_id.clone(),
                rp_id: request.rp_id.clone(),
                user_name: request.user_name.clone(),
                user_handle: request.user_handle.clone(),
                created_at: s.now,
            };
            let item_id = match request.item_id {
                Some(id) => {
                    let mut data = s.item(&id)?.data.clone();
                    data.passkeys.push(passkey);
                    write(s, &id, data)?;
                    id
                }
                None => {
                    let mut fields = Vec::new();
                    if !request.user_name.is_empty() {
                        fields.push(new_field(
                            s,
                            FieldKind::Username,
                            "Username",
                            request.user_name.clone(),
                        ));
                    }
                    let data = ItemData {
                        template: "login".into(),
                        name: if request.rp_name.is_empty() {
                            request.rp_id.clone()
                        } else {
                            request.rp_name.clone()
                        },
                        fields,
                        uris: vec![UriView {
                            uri: origin.to_url(),
                            match_mode: MatchMode::Host,
                        }],
                        passkeys: vec![passkey],
                        ..ItemData::default()
                    };
                    insert(s, data).summary.id
                }
            };
            let mut public_key = vec![0xA5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01];
            public_key.extend_from_slice(&s.rng.bytes::<32>());
            Ok(PasskeyCreated {
                item_id,
                credential_id,
                public_key,
                authenticator_data: auth_data(&request.rp_id, request.user_verified),
            })
        })
    }

    fn get(&self, request: PasskeyGetRequest, origin: Origin) -> ApiFuture<'_, PasskeyAssertion> {
        self.op(move |s| {
            s.need_unlocked()?;
            check_rp(&request.rp_id, &origin)?;
            let (id, p) = s
                .items
                .values()
                .filter(|r| r.data.trashed_at.is_none())
                .find_map(|r| {
                    r.data
                        .passkeys
                        .iter()
                        .find(|p| {
                            p.credential_id == request.credential_id && p.rp_id == request.rp_id
                        })
                        .map(|p| (r.id.clone(), p.clone()))
                })
                .ok_or(ClientError::not_found(NotFoundKind::Passkey))?;
            s.check_reprompt(&id)?;
            let now = s.now;
            s.item_mut(&id)?.last_used = Some(now);
            let mut signature = vec![0x30, 0x44];
            signature.extend_from_slice(&s.rng.bytes::<32>());
            Ok(PasskeyAssertion {
                credential_id: p.credential_id,
                user_handle: p.user_handle,
                authenticator_data: auth_data(&request.rp_id, request.user_verified),
                signature,
            })
        })
    }
}

impl Totp for FakeClient {
    fn code(&self, id: ItemId) -> ApiFuture<'_, TotpCode> {
        self.op(move |s| {
            s.need_unlocked()?;
            s.check_reprompt(&id)?;
            let f = totp_field(&s.item(&id)?.data)
                .ok_or(ClientError::not_found(NotFoundKind::Field))?;
            let (secret, period) = totp_params(&f.value);
            let (code, remaining) = fake_totp(&secret, s.now, period);
            Ok(TotpCode {
                code: SecretString::from(code),
                period: u32::try_from(period).unwrap_or(30),
                remaining,
            })
        })
    }

    fn parse_setup(&self, uri: SecretString) -> ApiFuture<'_, TotpSetup> {
        self.op(move |_| parse_otpauth(uri.expose()))
    }
}

/// Parses `otpauth://totp/Label?secret=…&issuer=…&digits=…&period=…`.
pub(crate) fn parse_otpauth(uri: &str) -> ClientResult<TotpSetup> {
    let bad = || ClientError::invalid("uri", InvalidReason::Malformed);
    let rest = uri.strip_prefix("otpauth://totp/").ok_or_else(bad)?;
    let (label, query) = rest.split_once('?').ok_or_else(bad)?;
    let label = label.replace("%20", " ").replace("%3A", ":");
    let (label_issuer, account) = match label.split_once(':') {
        Some((i, a)) => (Some(i.trim().to_owned()), a.trim().to_owned()),
        None => (None, label.trim().to_owned()),
    };
    let mut setup = TotpSetup {
        issuer: label_issuer,
        account: (!account.is_empty()).then_some(account),
        digits: 6,
        period: 30,
        algorithm: "SHA1".into(),
    };
    let mut secret = None;
    for pair in query.split('&') {
        let (k, v) = pair.split_once('=').ok_or_else(bad)?;
        match k {
            "secret" => secret = Some(v.to_owned()),
            "issuer" => setup.issuer = Some(v.replace("%20", " ")),
            "digits" => setup.digits = v.parse().map_err(|_| bad())?,
            "period" => setup.period = v.parse().map_err(|_| bad())?,
            "algorithm" => setup.algorithm = v.to_ascii_uppercase(),
            _ => {}
        }
    }
    let secret = secret.ok_or_else(bad)?;
    let base32 = |c: char| c.is_ascii_uppercase() || ('2'..='7').contains(&c) || c == '=';
    if secret.is_empty() || !secret.to_ascii_uppercase().chars().all(base32) {
        return Err(bad());
    }
    if !(6..=8).contains(&setup.digits)
        || !(1..=300).contains(&setup.period)
        || !["SHA1", "SHA256", "SHA512"].contains(&setup.algorithm.as_str())
    {
        return Err(ClientError::invalid("uri", InvalidReason::OutOfRange));
    }
    Ok(setup)
}
