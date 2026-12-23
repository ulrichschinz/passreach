// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! `Autofill`, `PendingSaves`, `Passkeys` and `Totp` of the fake.

use std::collections::BTreeSet;

use crate::fake::data::{FieldData, ItemData, PasskeyData};
use crate::fake::sample::base64url;
use crate::fake::vault::{insert, sort, write};
use crate::fake::{Captured, FakeClient, State, matching};
use crate::platform::splitmix64;
use crate::{
    ApiFuture, Autofill, Candidate, Candidates, CapturedLogin, Classification, ClientError,
    ClientEvent, ClientResult, Confirmation, ConfirmationKind, ConfirmationToken, FieldId,
    FieldKind, FillMode, FillPayload, FillRequest, FillTarget, FillValue, InvalidReason, ItemId,
    ItemSummary, ItemView, MatchLevel, MatchMode, MismatchReason, NotFoundKind, Origin,
    PasskeyAssertion, PasskeyCandidate, PasskeyCreateRequest, PasskeyCreated, PasskeyGetRequest,
    Passkeys, PendingSave, PendingSaveId, PendingSaveKind, PendingSaves, SecretString, Site,
    SortOrder, Totp, TotpCode, TotpSetup, UriView, UserVerification, fillable, is_payment,
};

/// Captured logins are dropped after this many seconds (`07` §4.3).
const CAPTURE_TTL: u64 = 300;

fn classify_item(s: &State, id: &ItemId, site: &Site) -> ClientResult<Classification> {
    matching::check_site(site)?;
    let r = s.item(id)?;
    Ok(matching::classify(
        &r.data,
        &s.settings.equivalent_domains,
        site,
    ))
}

/// Confirmation tokens kept at once; the oldest go first.
const MAX_TOKENS: usize = 64;

/// What a confirmation token is bound to besides its item: the target
/// without the page address, the mode, the requested kinds, the warning
/// kind and the two texts of the dialog.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Binding {
    item: ItemId,
    target: FillTarget,
    mode: FillMode,
    fields: BTreeSet<String>,
    kind: ConfirmationKind,
    saved: Option<String>,
    current: String,
}

/// An issued, unused confirmation token.
#[derive(Clone, Debug)]
pub(crate) struct Issued {
    pub token: ConfirmationToken,
    pub binding: Binding,
    pub expires_at: u64,
}

type Needed = (ConfirmationKind, Option<String>, String);

/// The requested kinds by name, without repetitions.
fn requested(req: &FillRequest) -> BTreeSet<String> {
    req.fields.iter().map(|k| k.name().to_owned()).collect()
}

/// The confirmations a fill needs, in the order the UI asks for them.
fn needed(s: &State, req: &FillRequest) -> ClientResult<Vec<Needed>> {
    let c = classify_item(s, &req.item_id, &req.target.site())?;
    let payment = req.mode == FillMode::Card && req.fields.iter().any(is_payment);
    let mut out: Vec<Needed> = Vec::new();
    match (c.level, c.reason) {
        (MatchLevel::Hit, _) => {}
        (MatchLevel::Related, _) => out.push((
            ConfirmationKind::Related,
            c.saved.clone(),
            c.current.clone(),
        )),
        (MatchLevel::Unrelated, Some(MismatchReason::InsecureScheme)) => {
            out.push((
                ConfirmationKind::InsecureScheme,
                c.saved.clone(),
                c.current.clone(),
            ));
        }
        (MatchLevel::Unrelated, _) => {
            out.push((
                ConfirmationKind::Unrelated,
                c.saved.clone(),
                c.current.clone(),
            ));
        }
    }
    if payment && c.level != MatchLevel::Hit {
        // Payment data on a page that is not a hit: its own confirmation.
        out.push((
            ConfirmationKind::PaymentData,
            c.saved.clone(),
            c.current.clone(),
        ));
    }
    let FillTarget::Web {
        frame,
        top,
        form_action,
        ..
    } = &req.target
    else {
        return Ok(out);
    };
    let insecure = |out: &Vec<Needed>| {
        out.iter()
            .any(|(k, ..)| *k == ConfirmationKind::InsecureScheme)
    };
    if !frame.is_https() && !insecure(&out) {
        // `08` §6: filling on plain http only after a warning.
        out.push((
            ConfirmationKind::InsecureScheme,
            c.saved.clone(),
            frame.to_url(),
        ));
    }
    if let Some(top) = top
        && !top.is_https()
        && !insecure(&out)
    {
        // An https frame in a plain-http page: the page can read and change
        // what the frame shows (`08` §6, "page, frame or form target").
        out.push((
            ConfirmationKind::InsecureScheme,
            c.saved.clone(),
            top.to_url(),
        ));
    }
    if let Some(top) = top
        && top != frame
    {
        // `04` §6.2 rule 3: a frame of another origin needs a confirmation
        // naming the frame host.
        out.push((
            ConfirmationKind::CrossOriginFrame,
            Some(top.host_port()),
            frame.host_port(),
        ));
    }
    if let Some(target) = form_action {
        let site_of = |o: &Origin| {
            matching::registrable_domain(o.host()).unwrap_or_else(|| o.host().to_owned())
        };
        if site_of(target) != site_of(frame) {
            // SCR-02 rule 5: the form submits to another site.
            out.push((
                ConfirmationKind::CrossSiteFormAction,
                Some(matching::shown(frame)),
                matching::shown(target),
            ));
        }
        if frame.is_https() && !target.is_https() && !insecure(&out) {
            // SCR-02 rule 5: an https page posting to a plain-http target.
            out.push((
                ConfirmationKind::InsecureScheme,
                Some(frame.to_url()),
                target.to_url(),
            ));
        }
    }
    Ok(out)
}

/// The binding target of a request: the page address does not count.
fn binding_target(target: &FillTarget) -> FillTarget {
    match target {
        FillTarget::Web {
            frame,
            top,
            form_action,
            ..
        } => FillTarget::Web {
            frame: frame.clone(),
            top: top.clone(),
            form_action: form_action.clone(),
            url: None,
        },
        FillTarget::App { app } => FillTarget::App { app: app.clone() },
    }
}

/// Uses up the request's tokens and fails with `ConfirmationRequired`
/// (with fresh tokens for every warning) unless each needed confirmation
/// has a valid token.
fn check_confirmations(s: &mut State, req: &FillRequest) -> ClientResult<()> {
    let needed = needed(s, req)?;
    let now = s.now;
    s.confirmations.retain(|i| i.expires_at > now);
    let mut given = Vec::new();
    s.confirmations.retain(|i| {
        if req.confirmations.contains(&i.token) {
            given.push(i.binding.clone());
            false
        } else {
            true
        }
    });
    let target = binding_target(&req.target);
    let fields = requested(req);
    let binding = |(kind, saved, current): &Needed| Binding {
        item: req.item_id.clone(),
        target: target.clone(),
        mode: req.mode,
        fields: fields.clone(),
        kind: *kind,
        saved: saved.clone(),
        current: current.clone(),
    };
    if needed.iter().all(|n| given.contains(&binding(n))) {
        return Ok(());
    }
    let mut confirmations = Vec::new();
    for n in &needed {
        // A new dialog replaces the tokens of an older one for the same
        // fill, and the store never grows without bound.
        let b = binding(n);
        s.confirmations.retain(|i| i.binding != b);
        if s.confirmations.len() >= MAX_TOKENS {
            s.confirmations.remove(0);
        }
        let token = ConfirmationToken::from_bytes(s.rng.bytes());
        let expires_at = now + Confirmation::TTL_SECS;
        s.confirmations.push(Issued {
            token: token.clone(),
            binding: b,
            expires_at,
        });
        confirmations.push(Confirmation::new(
            n.0,
            n.1.clone(),
            n.2.clone(),
            token,
            expires_at,
        ));
    }
    Err(ClientError::ConfirmationRequired { confirmations })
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
    fn classify(&self, site: Site, item: ItemId) -> ApiFuture<'_, Classification> {
        self.op(move |s| {
            s.need_unlocked()?;
            classify_item(s, &item, &site)
        })
    }

    fn candidates(&self, site: Site) -> ApiFuture<'_, Candidates> {
        self.op(move |s| {
            s.need_unlocked()?;
            matching::check_site(&site)?;
            let mut hits = Vec::new();
            let mut related = Vec::new();
            for r in s.items.values() {
                if r.data.trashed_at.is_some() || r.data.archived {
                    continue;
                }
                let c = matching::classify(&r.data, &s.settings.equivalent_domains, &site);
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
            if request.fields.is_empty() {
                return Err(ClientError::invalid("fields", InvalidReason::Empty));
            }
            let r = s.item(&request.item_id)?;
            if r.data.trashed_at.is_some() {
                return Err(ClientError::InvalidState {
                    reason: "item is in the trash".into(),
                });
            }
            if r.data.template != request.mode.template() {
                // Only logins, cards and identities fill, each in its mode.
                return Err(ClientError::invalid("mode", InvalidReason::NotAllowed));
            }
            s.check_reprompt(&request.item_id)?;
            check_confirmations(s, &request)?;
            let now = s.now;
            let r = s.item_mut(&request.item_id)?;
            r.last_used = Some(now);
            Ok(payload(&r.data, &request, now))
        })
    }

    fn remember_site(&self, site: Site, item: ItemId) -> ApiFuture<'_, ItemView> {
        self.op(move |s| {
            s.need_unlocked()?;
            let c = classify_item(s, &item, &site)?;
            let Site::Web { origin, .. } = &site else {
                return Err(ClientError::invalid("site", InvalidReason::NotAllowed));
            };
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

/// The values of the kinds that are requested, allowed by the mode and
/// fillable (`04` §6.2 rules 1 and 4).
fn payload(d: &ItemData, request: &FillRequest, now: u64) -> FillPayload {
    let wanted = requested(request);
    let mode = request.mode;
    let ok = |f: &&FieldData| {
        wanted.contains(f.kind.name()) && mode.allows(&f.kind) && fillable(&f.kind, f.sensitive)
    };
    let login = mode == FillMode::Login;
    let username = d
        .fields
        .iter()
        .filter(|f| login && f.kind == FieldKind::Username)
        .chain(
            d.fields
                .iter()
                .filter(|f| login && f.kind == FieldKind::Email),
        )
        .find(ok);
    let password = d.password().filter(|_| login).filter(ok);
    let totp = totp_field(d).filter(|_| login).filter(ok);
    let fields = d
        .fields
        .iter()
        // A login gives only its non-sensitive text fields besides the
        // three slots; never a second e-mail, card or phone field.
        .filter(|f| !login || f.kind == FieldKind::Text)
        .filter(ok)
        .map(|f| FillValue {
            kind: f.kind.clone(),
            label: f.label.clone(),
            value: SecretString::from(f.value.as_str()),
        })
        .collect();
    let secret = |f: Option<&FieldData>| f.map(|f| SecretString::from(f.value.as_str()));
    FillPayload {
        item_id: request.item_id.clone(),
        username: secret(username),
        password: secret(password),
        totp: totp.map(|f| {
            let (secret, period) = totp_params(&f.value);
            SecretString::from(fake_totp(&secret, now, period).0)
        }),
        fields,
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
            if s.settings
                .never_save_hosts
                .iter()
                .any(|h| h == origin.host())
            {
                return Ok(None);
            }
            let username = login.username.filter(|u| !u.trim().is_empty());
            let mut update: Option<(ItemId, String)> = None;
            for r in s
                .items
                .values()
                .filter(|r| r.data.trashed_at.is_none() && r.data.template == "login")
            {
                let c = matching::classify(
                    &r.data,
                    &s.settings.equivalent_domains,
                    &Site::web(origin.clone()),
                );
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
                    let name = matching::registrable_domain(origin.host())
                        .unwrap_or_else(|| origin.host().to_owned());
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
            let host = s.pending_saves.remove(pos).save.origin.host().to_owned();
            if !s.settings.never_save_hosts.contains(&host) {
                s.settings.never_save_hosts.push(host.clone());
            }
            s.pending_saves.retain(|c| c.save.origin.host() != host);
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
    let host = origin.host();
    let parent_ok = host == rp_id
        || (host.ends_with(&format!(".{rp_id}")) && matching::registrable_domain(rp_id).is_some());
    if !origin.is_https() || !parent_ok {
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

/// Whether the user is verified for a passkey ceremony (`04` §6.2 rule 7):
/// only a valid proof carried in this request. Never the caller's word,
/// never the general "confirm again" window.
fn user_verified(
    s: &mut State,
    proof: Option<&crate::AccessProof>,
    wish: UserVerification,
) -> ClientResult<bool> {
    let verified = match proof {
        Some(p) => {
            s.verify(p)?;
            true
        }
        None => false,
    };
    if wish == UserVerification::Required && !verified {
        return Err(ClientError::RepromptRequired);
    }
    Ok(verified)
}

/// A passkey ceremony on an existing item: never in the trash; `reprompt`
/// needs the window or a proof in the request.
fn check_passkey_item(s: &State, id: &ItemId, verified: bool) -> ClientResult<()> {
    if s.item(id)?.data.trashed_at.is_some() {
        return Err(ClientError::InvalidState {
            reason: "item is in the trash".into(),
        });
    }
    if verified {
        return Ok(());
    }
    s.check_reprompt(id)
}

/// Whether `p` is for the account (relying party and user handle) that
/// `request` registers.
fn same_account(p: &PasskeyData, request: &PasskeyCreateRequest) -> bool {
    p.rp_id == request.rp_id && p.user_handle == request.user_handle
}

impl Passkeys for FakeClient {
    fn list(&self, rp_id: &str, origin: Origin) -> ApiFuture<'_, Vec<PasskeyCandidate>> {
        let rp_id = rp_id.to_owned();
        self.op(move |s| {
            s.need_unlocked()?;
            check_rp(&rp_id, &origin)?;
            let mut out = Vec::new();
            for r in s.items.values().filter(|r| r.data.trashed_at.is_none()) {
                for p in r.data.passkeys.iter().filter(|p| p.rp_id == rp_id) {
                    out.push(PasskeyCandidate {
                        item: r.summary(),
                        credential_id: p.credential_id.clone(),
                        user_name: p.user_name.clone(),
                        user_handle: p.user_handle.clone(),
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
            let uv = user_verified(s, request.proof.as_ref(), request.user_verification)?;
            if let Some(id) = &request.item_id {
                check_passkey_item(s, id, uv)?;
                let unconfirmed = s.item(id)?.data.passkeys.iter().any(|p| {
                    same_account(p, &request) && !request.replace.contains(&p.credential_id)
                });
                if unconfirmed {
                    return Err(crate::model::would_replace());
                }
            }
            let credential_id = base64url(&s.rng.bytes::<16>());
            let passkey = PasskeyData {
                credential_id: credential_id.clone(),
                rp_id: request.rp_id.clone(),
                user_name: request.user_name.clone(),
                user_handle: request.user_handle.clone(),
                created_at: s.now,
            };
            let item_id = match request.item_id.clone() {
                Some(id) => {
                    let mut data = s.item(&id)?.data.clone();
                    // One passkey per relying party and account in an item.
                    data.passkeys.retain(|p| !same_account(p, &request));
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
                authenticator_data: auth_data(&request.rp_id, uv),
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
            let uv = user_verified(s, request.proof.as_ref(), request.user_verification)?;
            check_passkey_item(s, &id, uv)?;
            let now = s.now;
            s.item_mut(&id)?.last_used = Some(now);
            let mut signature = vec![0x30, 0x44];
            signature.extend_from_slice(&s.rng.bytes::<32>());
            Ok(PasskeyAssertion {
                credential_id: p.credential_id,
                user_handle: p.user_handle,
                authenticator_data: auth_data(&request.rp_id, uv),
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
