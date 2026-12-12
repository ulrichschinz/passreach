// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Matching (`08` §6, SCR-02) and filling (`04` §6.2).

use pr_client::{
    AppIdentity, Client, ClientError, Confirmation, ConfirmationKind, ConfirmationToken,
    FieldDraft, FieldKind, FillMode, FillPayload, FillRequest, FillTarget, InvalidReason,
    ItemDraft, ListFilter, ListView, MatchLevel, MatchMode, MismatchReason, Origin, SecretString,
    Site, UriView, fillable, is_payment,
};

use crate::{block_on, item, unlocked};

fn o(text: &str) -> Origin {
    Origin::parse(text).unwrap()
}

fn web(text: &str) -> Site {
    Site::web(o(text))
}

fn level(c: &dyn Client, page: &str, name: &str) -> (MatchLevel, Option<MismatchReason>) {
    let r = block_on(c.autofill().classify(web(page), item(c, name).id)).unwrap();
    (r.level, r.reason)
}

/// The login kinds a sign-in form asks for.
const LOGIN_FORM: [FieldKind; 3] = [FieldKind::Username, FieldKind::Password, FieldKind::Totp];

fn req(c: &dyn Client, name: &str, frame: &str) -> FillRequest {
    FillRequest {
        item_id: item(c, name).id,
        target: FillTarget::Web {
            frame: o(frame),
            top: None,
            form_action: None,
            url: None,
        },
        mode: FillMode::Login,
        fields: LOGIN_FORM.to_vec(),
        confirmations: Vec::new(),
    }
}

/// The mode trusted UI offers for an item of `template`, if any.
fn mode_for(template: &str) -> Option<FillMode> {
    match template {
        "login" => Some(FillMode::Login),
        "card" => Some(FillMode::Card),
        "identity" => Some(FillMode::Identity),
        _ => None,
    }
}

fn set_web(r: &mut FillRequest, top: Option<&str>, action: Option<&str>) {
    if let FillTarget::Web {
        top: t,
        form_action: a,
        ..
    } = &mut r.target
    {
        *t = top.map(o);
        *a = action.map(o);
    }
}

fn fill(c: &dyn Client, r: &FillRequest) -> Result<FillPayload, ClientError> {
    block_on(c.autofill().fill_payload(r.clone()))
}

/// The confirmations a failed fill asks for.
fn asked(r: Result<FillPayload, ClientError>) -> Vec<Confirmation> {
    match r {
        Err(ClientError::ConfirmationRequired { confirmations }) => {
            assert!(!confirmations.is_empty());
            confirmations
        }
        other => panic!("expected ConfirmationRequired, got {other:?}"),
    }
}

fn kinds(list: &[Confirmation]) -> Vec<ConfirmationKind> {
    list.iter().map(|c| c.kind).collect()
}

/// Fills after agreeing to every confirmation asked for.
fn fill_confirmed(c: &dyn Client, r: &FillRequest) -> (Vec<ConfirmationKind>, FillPayload) {
    let mut r = r.clone();
    match fill(c, &r) {
        Ok(p) => (Vec::new(), p),
        Err(e) => {
            let list = asked(Err(e));
            r.confirmations = list.iter().map(|c| c.token.clone()).collect();
            (kinds(&list), fill(c, &r).unwrap())
        }
    }
}

#[test]
fn origins_parse_and_normalise() {
    let a = o("HTTPS://WWW.Mail.Test:443/path?q#f");
    assert_eq!(
        (a.scheme(), a.host(), a.port()),
        ("https", "www.mail.test", None)
    );
    assert_eq!(o("http://x.test:80").port(), None, "default port");
    assert_eq!(o("http://x.test:8080").port(), Some(8080));
    assert_eq!(o("https://[::1]:8443").host(), "[::1]");
    assert_eq!(o("https://[0:0::1]").host(), "[::1]", "canonical IPv6");
    assert_eq!(o("https://[::FFFF:1.2.3.4]").host(), "[::ffff:1.2.3.4]");
    assert_eq!(o("https://127.0.0.1").host(), "127.0.0.1");
    assert_eq!(o("https://x.test.").host(), "x.test");
    assert_eq!(
        Origin::new("HTTPS", "Mail.Test", Some(443)).unwrap(),
        o("https://mail.test")
    );
    for bad in [
        "mail.test",
        "https://",
        "https://x.test:99999",
        "https://x.test:0",
        "://x",
        "https://bü.test",
        "https://a b.test",
        "https://user@evil.test",
        "data://x",
        "file://host",
        "chrome-extension://abc",
        "null",
        "javascript://x.test",
        // Not IPv6 addresses.
        "https://[]",
        "https://[:]",
        "https://[1.2.3.4]",
        // Numeric hosts that are not canonical IPv4 addresses: never host
        // names, or they would bypass "IP addresses only exact" (`08` §6).
        "https://0x7f.1",
        "https://127.1",
        "https://2130706433",
        "https://1.2.3.256",
        "https://01.2.3.4",
        "https://www.192.168.1.1",
    ] {
        assert!(Origin::parse(bad).is_err(), "{bad}");
    }
    for (scheme, host) in [
        ("data", "x"),
        ("", ""),
        ("https", ""),
        ("https", ".."),
        ("ftp", "x.test"),
    ] {
        assert!(
            Origin::new(scheme, host, None).is_err(),
            "{scheme}://{host}"
        );
    }
    assert!(matches!(
        Origin::new("data", "x", None),
        Err(ClientError::InvalidInput {
            reason: InvalidReason::NotAllowed,
            ..
        })
    ));
}

#[test]
fn levels_follow_the_matching_rules() {
    let c = unlocked();
    let c = &*c;
    assert_eq!(
        level(c, "https://mail.test", "Mail"),
        (MatchLevel::Hit, None),
        "leading www ignored"
    );
    assert_eq!(
        level(c, "https://shop.test", "Shop"),
        (MatchLevel::Related, Some(MismatchReason::OtherHost))
    );
    assert_eq!(
        level(c, "https://www.versand.test:8443", "Versand B2B").0,
        MatchLevel::Hit
    );
    assert_eq!(
        level(c, "https://www.versand.test:8443", "Versand"),
        (MatchLevel::Unrelated, Some(MismatchReason::OtherPort)),
        "SCR-02 rule 1"
    );
    assert_eq!(
        level(c, "http://www.mail.test", "Mail"),
        (MatchLevel::Unrelated, Some(MismatchReason::InsecureScheme)),
        "SCR-02 rule 2"
    );
    assert_eq!(
        level(c, "https://intranet.test", "Intranet"),
        (MatchLevel::Unrelated, Some(MismatchReason::OtherScheme)),
        "an https page for an http item is not a hit, but it is not insecure"
    );
    assert_eq!(
        level(c, "http://intranet.test", "Intranet"),
        (MatchLevel::Hit, None)
    );
    assert_eq!(level(c, "https://192.168.1.1", "Router").0, MatchLevel::Hit);
    assert_eq!(
        level(c, "https://192.168.1.1:8080", "Router").0,
        MatchLevel::Unrelated,
        "IPs match exactly only"
    );
    assert_eq!(
        level(c, "https://nas.tail9999.ts.net", "NAS").0,
        MatchLevel::Unrelated,
        "private PSL entries are a boundary"
    );
    assert_eq!(
        level(c, "https://bob.github.io", "Blog").0,
        MatchLevel::Unrelated
    );
    assert_eq!(
        level(c, "https://www.versand-partner.test", "Versand").0,
        MatchLevel::Related,
        "equivalent domains"
    );
    assert_eq!(
        level(c, "https://portal.example.org", "Old portal").0,
        MatchLevel::Unrelated,
        "mode never"
    );
    assert_eq!(
        level(c, "https://cloud.example.com", "Cloud").0,
        MatchLevel::Hit
    );
    assert_eq!(
        level(c, "https://files.example.com", "Cloud").0,
        MatchLevel::Hit,
        "mode domain"
    );
    let r = block_on(
        c.autofill()
            .classify(web("https://www.versand.test:8443"), item(c, "Versand").id),
    )
    .unwrap();
    assert_eq!(r.saved.as_deref(), Some("www.versand.test"));
    assert_eq!(
        r.current, "www.versand.test:8443",
        "host:port when the hosts are equal"
    );
}

#[test]
fn prefix_mode_needs_the_page_address() {
    let c = unlocked();
    let c = &*c;
    let wiki = item(c, "Wiki").id;
    let at = |url: Option<&str>| {
        let site = Site::Web {
            origin: o("https://wiki.example.org"),
            url: url.map(str::to_owned),
        };
        block_on(c.autofill().classify(site, wiki.clone()))
    };
    let hit = at(Some("https://wiki.example.org/start/page?x=1")).unwrap();
    assert_eq!(hit.level, MatchLevel::Hit);
    for url in [Some("https://wiki.example.org/other"), None] {
        let r = at(url).unwrap();
        assert_eq!(
            (r.level, r.reason),
            (MatchLevel::Unrelated, Some(MismatchReason::OtherPath))
        );
    }
    assert!(
        matches!(
            at(Some("https://evil.test/start")),
            Err(ClientError::InvalidInput { .. })
        ),
        "the page address must belong to the origin"
    );
    let cands = block_on(c.autofill().candidates(Site::Web {
        origin: o("https://wiki.example.org"),
        url: Some("https://wiki.example.org/start".into()),
    }))
    .unwrap();
    assert!(cands.hits.iter().any(|x| x.item.name == "Wiki"));
}

#[test]
fn apps_match_by_package_and_certificate() {
    let c = unlocked();
    let c = &*c;
    let all = block_on(c.vault().list(ListFilter::default())).unwrap();
    let with_app = all
        .iter()
        .map(|i| block_on(c.vault().get(i.id.clone())).unwrap())
        .find(|v| !v.app_links.is_empty())
        .expect("the sample vault has app links");
    let link = &with_app.app_links[0];
    let app = AppIdentity {
        package: link.package.clone(),
        cert_sha256: link.cert_sha256.clone(),
    };
    let cands = block_on(c.autofill().candidates(Site::App { app: app.clone() })).unwrap();
    assert!(cands.hits.iter().any(|x| x.item.id == with_app.summary.id));
    // Malformed identities are refused, not matched.
    for (package, cert) in [
        ("", "".to_owned()),
        ("com.x", "zz".to_owned()),
        ("../../etc", "a".repeat(64)),
        ("single", "a".repeat(64)),
        ("com.example", "g".repeat(64)),
    ] {
        let bad = AppIdentity {
            package: package.into(),
            cert_sha256: cert,
        };
        assert!(
            matches!(
                block_on(c.autofill().candidates(Site::App { app: bad })),
                Err(ClientError::InvalidInput { .. })
            ),
            "{package}"
        );
    }
    let forged = AppIdentity {
        cert_sha256: "00".repeat(32),
        ..app.clone()
    };
    let r = block_on(
        c.autofill()
            .classify(Site::App { app: forged }, with_app.summary.id.clone()),
    )
    .unwrap();
    assert_eq!(
        (r.level, r.reason),
        (MatchLevel::Unrelated, Some(MismatchReason::OtherApp))
    );
    // Filling into the verified app needs no confirmation.
    let p = fill(
        c,
        &FillRequest {
            item_id: with_app.summary.id.clone(),
            target: FillTarget::App { app },
            mode: FillMode::Login,
            fields: LOGIN_FORM.to_vec(),
            confirmations: Vec::new(),
        },
    )
    .unwrap();
    assert!(p.password.is_some() || p.username.is_some());
}

#[test]
fn candidates_split_hits_and_related() {
    let c = unlocked();
    let cands = block_on(c.autofill().candidates(web("https://www.mail.test"))).unwrap();
    assert!(cands.hits.iter().any(|x| x.item.name == "Mail"));
    assert!(cands.hits.iter().all(|x| x.level == MatchLevel::Hit));
    let cands = block_on(c.autofill().candidates(web("https://shop.test"))).unwrap();
    assert!(cands.related.iter().any(|x| x.item.name == "Shop"));
    assert!(cands.hits.iter().all(|x| x.item.name != "Shop"));
    let none = block_on(c.autofill().candidates(web("https://nothing-here.test"))).unwrap();
    assert!(none.hits.is_empty() && none.related.is_empty());
    let http = block_on(c.autofill().candidates(web("http://www.mail.test"))).unwrap();
    assert!(http.hits.is_empty() && http.related.iter().all(|x| x.item.name != "Mail"));
}

#[test]
fn archived_and_trashed_items_are_never_candidates() {
    let c = unlocked();
    let c = &*c;
    for view in [ListView::Archive, ListView::Trash] {
        let list = block_on(c.vault().list(ListFilter {
            view,
            ..ListFilter::default()
        }))
        .unwrap();
        let with_host: Vec<_> = list.iter().filter(|i| i.host.is_some()).collect();
        assert!(!with_host.is_empty(), "{view:?} has items with an address");
        for i in with_host {
            let host = i.host.clone().unwrap();
            let cands = block_on(c.autofill().candidates(web(&format!("https://{host}")))).unwrap();
            assert!(
                cands
                    .hits
                    .iter()
                    .chain(&cands.related)
                    .all(|x| x.item.id != i.id),
                "{view:?} item {} offered",
                i.name
            );
        }
    }
    // The same holds after archiving a hit.
    let mail = item(c, "Mail").id;
    block_on(c.vault().set_archived(mail.clone(), true)).unwrap();
    let cands = block_on(c.autofill().candidates(web("https://www.mail.test"))).unwrap();
    assert!(cands.hits.iter().all(|x| x.item.id != mail));
}

#[test]
fn a_hit_fills_without_confirmation() {
    let c = unlocked();
    let c = &*c;
    let p = fill(c, &req(c, "Mail", "https://www.mail.test")).unwrap();
    assert!(p.username.is_some() && p.password.is_some());
    assert!(format!("{p:?}").contains("hidden"));
    let after = item(c, "Mail");
    assert!(after.last_used_at.is_some(), "a fill counts as a use");
}

/// Item, frame, top page, form target, expected confirmations.
type Case = (
    &'static str,
    &'static str,
    Option<&'static str>,
    Option<&'static str>,
    &'static [ConfirmationKind],
);

#[test]
fn every_warning_needs_its_confirmation() {
    let c = unlocked();
    let c = &*c;
    let cases: [Case; 9] = [
        (
            "Shop",
            "https://shop.test",
            None,
            None,
            &[ConfirmationKind::Related],
        ),
        (
            "Mail",
            "https://unrelated.test",
            None,
            None,
            &[ConfirmationKind::Unrelated],
        ),
        (
            "Mail",
            "http://www.mail.test",
            None,
            None,
            &[ConfirmationKind::InsecureScheme],
        ),
        // `08` §6: filling on http only with a warning, also for an http item.
        (
            "Intranet",
            "http://intranet.test",
            None,
            None,
            &[ConfirmationKind::InsecureScheme],
        ),
        (
            "Mail",
            "https://www.mail.test",
            Some("https://evil.test"),
            None,
            &[ConfirmationKind::CrossOriginFrame],
        ),
        (
            "Mail",
            "https://www.mail.test",
            None,
            Some("https://collector.test"),
            &[ConfirmationKind::CrossSiteFormAction],
        ),
        // SCR-02 rule 5: same site, but an https page posting to plain http.
        (
            "Mail",
            "https://www.mail.test",
            None,
            Some("http://www.mail.test/login"),
            &[ConfirmationKind::InsecureScheme],
        ),
        (
            "Mail",
            "https://www.mail.test",
            None,
            Some("https://login.mail.test/submit"),
            &[],
        ),
        (
            "Mail",
            "http://www.mail.test",
            Some("https://evil.test"),
            Some("https://collector.test"),
            &[
                ConfirmationKind::InsecureScheme,
                ConfirmationKind::CrossOriginFrame,
                ConfirmationKind::CrossSiteFormAction,
            ],
        ),
    ];
    for (name, frame, top, action, expected) in cases {
        let mut r = req(c, name, frame);
        set_web(&mut r, top, action);
        let (asked, payload) = fill_confirmed(c, &r);
        assert_eq!(
            asked, expected,
            "{name} on {frame} top {top:?} action {action:?}"
        );
        assert!(payload.password.is_some());
    }
}

#[test]
fn confirmations_name_both_sides() {
    let c = unlocked();
    let c = &*c;
    let list = asked(fill(c, &req(c, "Shop", "https://shop.test")));
    assert_eq!(list[0].saved.as_deref(), Some("login.shop.test"));
    assert_eq!(list[0].current, "shop.test");
    assert_eq!(
        list[0].message.as_ref().unwrap().id,
        "popup-wrong-site-detail"
    );
    let mut r = req(c, "Mail", "https://www.mail.test");
    set_web(&mut r, Some("https://evil.test"), None);
    let list = asked(fill(c, &r));
    assert_eq!(list[0].saved.as_deref(), Some("evil.test"));
    assert_eq!(list[0].current, "www.mail.test");
    assert_eq!(list[0].message.as_ref().unwrap().id, "popup-frame-confirm");
    // An item without an address names no saved site, never an empty one.
    let cards = block_on(c.vault().list(ListFilter {
        view: ListView::Cards,
        ..ListFilter::default()
    }))
    .unwrap();
    let card = cards.iter().find(|i| !i.reprompt).unwrap();
    let mut r = req(c, "Mail", "https://pay.test");
    r.item_id = card.id.clone();
    r.mode = FillMode::Card;
    r.fields = vec![FieldKind::Text];
    let list = asked(fill(c, &r));
    assert_eq!(kinds(&list), [ConfirmationKind::Unrelated]);
    assert_eq!(list[0].saved, None);
    assert_eq!(list[0].current, "pay.test");
}

#[test]
fn confirmation_tokens_are_single_use_and_bound() {
    let c = unlocked();
    let c = &*c;
    let shop = req(c, "Shop", "https://shop.test");
    let tokens: Vec<ConfirmationToken> = asked(fill(c, &shop))
        .iter()
        .map(|x| x.token.clone())
        .collect();

    // Made-up tokens and kinds do not count.
    let mut forged = shop.clone();
    forged.confirmations = vec![ConfirmationToken::from_bytes([7; 16])];
    asked(fill(c, &forged));

    // A token for one item does not fill another item on the same page.
    let tokens2: Vec<ConfirmationToken> = asked(fill(c, &shop))
        .iter()
        .map(|x| x.token.clone())
        .collect();
    let mut other = req(c, "Mail", "https://shop.test");
    other.confirmations = tokens2.clone();
    asked(fill(c, &other));
    // … and is used up by that attempt.
    let mut again = shop.clone();
    again.confirmations = tokens2;
    asked(fill(c, &again));

    // A token for one page does not fill another page.
    let mut elsewhere = req(c, "Shop", "https://www.shop.test");
    elsewhere.confirmations = tokens.clone();
    asked(fill(c, &elsewhere));

    // A token for a fill without frame does not cover a foreign frame.
    let fresh: Vec<ConfirmationToken> = asked(fill(c, &shop))
        .iter()
        .map(|x| x.token.clone())
        .collect();
    let mut framed = shop.clone();
    set_web(&mut framed, Some("https://evil.test"), None);
    framed.confirmations = fresh;
    let k = kinds(&asked(fill(c, &framed)));
    assert!(k.contains(&ConfirmationKind::CrossOriginFrame));

    // The right fresh token fills once, and only once.
    let fresh: Vec<ConfirmationToken> = asked(fill(c, &shop))
        .iter()
        .map(|x| x.token.clone())
        .collect();
    let mut ok = shop.clone();
    ok.confirmations = fresh;
    assert!(fill(c, &ok).is_ok());
    asked(fill(c, &ok));
}

#[test]
fn the_payload_holds_only_requested_fillable_kinds() {
    let c = unlocked();
    let c = &*c;
    let mut r = req(c, "Mail", "https://www.mail.test");
    r.fields = vec![FieldKind::Username];
    let p = fill(c, &r).unwrap();
    assert!(p.username.is_some() && p.password.is_none() && p.totp.is_none());
    r.fields = vec![FieldKind::Password];
    let p = fill(c, &r).unwrap();
    assert!(p.username.is_none() && p.password.is_some());
    r.fields = Vec::new();
    assert!(matches!(fill(c, &r), Err(ClientError::InvalidInput { .. })));

    // Every template, asked for every kind on an unrelated page in the
    // mode trusted UI offers for it: never a secret, PIN, private key or
    // multi-line value, never a kind the mode does not allow; items of
    // other templates never fill.
    let every: Vec<FieldKind> = FieldKind::KNOWN
        .iter()
        .cloned()
        .chain([FieldKind::Unknown("recovery_codes".into())])
        .collect();
    let items = block_on(c.vault().list(ListFilter::default())).unwrap();
    let mut seen = 0;
    for i in items.iter().filter(|i| !i.reprompt) {
        let mut r = req(c, "Mail", "https://evil.test");
        r.item_id = i.id.clone();
        r.fields = every.clone();
        let Some(mode) = mode_for(&i.template) else {
            for mode in [FillMode::Login, FillMode::Card, FillMode::Identity] {
                r.mode = mode;
                assert!(
                    matches!(fill(c, &r), Err(ClientError::InvalidInput { .. })),
                    "{} ({}) must never fill",
                    i.name,
                    i.template
                );
            }
            continue;
        };
        r.mode = mode;
        let (_, p) = fill_confirmed(c, &r);
        let view = block_on(c.vault().get(i.id.clone())).unwrap();
        for f in &p.fields {
            assert!(
                fillable(&f.kind, false) && mode.allows(&f.kind),
                "{}: kind {} must never be filled in {mode:?}",
                i.name,
                f.kind.name()
            );
            let stored = view
                .fields
                .iter()
                .find(|v| v.label == f.label && v.kind == f.kind);
            assert!(
                stored.is_some_and(|v| fillable(&v.kind, v.sensitive)),
                "{}: {} must not be filled",
                i.name,
                f.label
            );
            seen += 1;
        }
        if mode != FillMode::Login {
            assert!(p.username.is_none() && p.password.is_none() && p.totp.is_none());
        }
    }
    assert!(seen > 0);
    for kind in [
        FieldKind::Secret,
        FieldKind::Pin,
        FieldKind::SshPrivate,
        FieldKind::Multiline,
    ] {
        assert!(!fillable(&kind, false), "{}", kind.name());
    }
    assert!(
        !fillable(&FieldKind::Text, true),
        "sensitive text stays secret"
    );
}

#[test]
fn cards_fill_number_and_code_but_never_the_pin() {
    let c = unlocked();
    let c = &*c;
    let cards = block_on(c.vault().list(ListFilter {
        view: ListView::Cards,
        ..ListFilter::default()
    }))
    .unwrap();
    let card = cards.iter().find(|i| !i.reprompt).unwrap();
    let mut r = req(c, "Mail", "https://pay.test");
    r.item_id = card.id.clone();
    r.mode = FillMode::Card;
    r.fields = vec![
        FieldKind::CardNumber,
        FieldKind::Cvv,
        FieldKind::MonthYear,
        FieldKind::Pin,
    ];
    let (_, p) = fill_confirmed(c, &r);
    assert!(p.password.is_none() && p.username.is_none());
    let got: Vec<&FieldKind> = p.fields.iter().map(|f| &f.kind).collect();
    assert!(got.contains(&&FieldKind::CardNumber) && got.contains(&&FieldKind::Cvv));
    assert!(!got.contains(&&FieldKind::Pin));
    r.fields = vec![FieldKind::CardNumber];
    let (_, p) = fill_confirmed(c, &r);
    assert!(p.fields.iter().all(|f| f.kind == FieldKind::CardNumber));
}

#[test]
fn trashed_and_reprompt_items_do_not_fill() {
    let c = unlocked();
    let c = &*c;
    let r = req(c, "Bank", "https://banking.bank.test");
    assert_eq!(fill(c, &r).unwrap_err(), ClientError::RepromptRequired);
    let mail = item(c, "Mail").id;
    block_on(c.vault().trash(mail)).unwrap();
    let r = req(c, "Mail", "https://www.mail.test");
    assert!(matches!(fill(c, &r), Err(ClientError::InvalidState { .. })));
}

#[test]
fn remember_site_only_for_related() {
    let c = unlocked();
    let c = &*c;
    let shop = item(c, "Shop").id;
    let v = block_on(
        c.autofill()
            .remember_site(web("https://shop.test"), shop.clone()),
    )
    .unwrap();
    assert!(v.uris.iter().any(|u| u.uri == "https://shop.test"));
    assert_eq!(level(c, "https://shop.test", "Shop").0, MatchLevel::Hit);
    let err = block_on(
        c.autofill()
            .remember_site(web("https://elsewhere.test"), shop),
    )
    .unwrap_err();
    assert!(
        matches!(err, ClientError::InvalidInput { .. }),
        "no quick remember for unrelated sites"
    );
}

/// A new login on `host` with extra fields of many kinds, as a user could
/// enter it.
fn login_with_extras(c: &dyn Client, host: &str) -> pr_client::ItemView {
    let f = |kind: FieldKind, label: &str, value: &str, sensitive: bool| FieldDraft {
        sensitive,
        ..FieldDraft::new(kind, label, value)
    };
    block_on(c.vault().create(ItemDraft {
        template: "login".into(),
        name: format!("Extras {host}"),
        fields: vec![
            f(FieldKind::Username, "User", "alice", false),
            f(FieldKind::Password, "Password", "pw-1", true),
            f(FieldKind::CardNumber, "Card", "4111111111111111", true),
            f(FieldKind::Cvv, "CVC", "123", true),
            f(FieldKind::Iban, "IBAN", "DE00123", true),
            f(FieldKind::Text, "Customer number", "K-42", false),
            f(FieldKind::Text, "Secret note", "hidden-txt", true),
            f(FieldKind::Email, "Recovery mail", "r@x.test", false),
            f(FieldKind::Pin, "PIN", "0000", true),
            f(FieldKind::Secret, "API", "sk-1", true),
            f(FieldKind::MonthYear, "Exp", "12/30", false),
            f(FieldKind::Phone, "Phone", "+49", false),
        ],
        uris: vec![UriView {
            uri: format!("https://{host}"),
            match_mode: MatchMode::Host,
        }],
        tags: Vec::new(),
        notes: String::new(),
        favorite: false,
        reprompt: false,
        sigil_override: None,
    }))
    .unwrap()
}

/// `04` §6.2 rules 1 and 4: the content script only narrows what the
/// user's choice in trusted UI allows.
#[test]
fn the_mode_from_trusted_ui_decides_what_leaves_the_item() {
    let c = unlocked();
    let c = &*c;
    let item = login_with_extras(c, "acct.shop.test");
    let id = item.summary.id.clone();
    let mut r = req(c, "Mail", "https://acct.shop.test");
    r.item_id = id.clone();
    let every: Vec<FieldKind> = FieldKind::KNOWN.to_vec();
    r.fields = every.clone();
    let p = fill(c, &r).unwrap();
    assert_eq!(p.username.as_ref().map(SecretString::expose), Some("alice"));
    assert_eq!(p.password.as_ref().map(SecretString::expose), Some("pw-1"));
    let got: Vec<(&str, &str)> = p
        .fields
        .iter()
        .map(|f| (f.label.as_str(), f.value.expose()))
        .collect();
    assert_eq!(
        got,
        [("Customer number", "K-42")],
        "a login gives only its non-sensitive text besides the three slots"
    );

    // A page that asks only for card data, or adds hidden `cc-*` inputs to
    // its login form, gets none from a login.
    r.fields = vec![FieldKind::CardNumber, FieldKind::Cvv, FieldKind::Iban];
    let p = fill(c, &r).unwrap();
    assert!(p.username.is_none() && p.password.is_none() && p.fields.is_empty());
    r.fields = vec![
        FieldKind::Username,
        FieldKind::Password,
        FieldKind::CardNumber,
        FieldKind::Cvv,
        FieldKind::MonthYear,
    ];
    let p = fill(c, &r).unwrap();
    assert!(p.password.is_some() && p.fields.is_empty());

    // The mode must fit the template.
    for mode in [FillMode::Card, FillMode::Identity] {
        r.mode = mode;
        r.fields = every.clone();
        assert!(matches!(fill(c, &r), Err(ClientError::InvalidInput { .. })));
    }
}

#[test]
fn payment_data_needs_its_own_confirmation() {
    let c = unlocked();
    let c = &*c;
    let cards = block_on(c.vault().list(ListFilter {
        view: ListView::Cards,
        ..ListFilter::default()
    }))
    .unwrap();
    let card = cards.iter().find(|i| !i.reprompt).unwrap();
    let mut r = req(c, "Mail", "https://pay.test");
    r.item_id = card.id.clone();
    r.mode = FillMode::Card;
    r.fields = vec![FieldKind::Text, FieldKind::CardNumber];
    let list = asked(fill(c, &r));
    assert_eq!(
        kinds(&list),
        [ConfirmationKind::Unrelated, ConfirmationKind::PaymentData]
    );
    // Neither warning's token covers the other.
    let mut partial = r.clone();
    partial.confirmations = vec![list[1].token.clone()];
    let list = asked(fill(c, &partial));
    partial.confirmations = vec![list[0].token.clone()];
    asked(fill(c, &partial));
    let (_, p) = fill_confirmed(c, &r);
    assert!(p.fields.iter().any(|f| is_payment(&f.kind)));
    // Without payment kinds there is no payment warning.
    r.fields = vec![FieldKind::Text];
    assert_eq!(kinds(&asked(fill(c, &r))), [ConfirmationKind::Unrelated]);
}

#[test]
fn tokens_are_bound_to_mode_kinds_and_dialog_texts() {
    let c = unlocked();
    let c = &*c;
    let mut shop = req(c, "Shop", "https://shop.test");
    shop.fields = vec![FieldKind::Password];
    let tokens = |r: &FillRequest| -> Vec<ConfirmationToken> {
        asked(fill(c, r)).iter().map(|x| x.token.clone()).collect()
    };

    // A new dialog for the same fill replaces the older tokens.
    let first = tokens(&shop);
    let _second = tokens(&shop);
    let mut stale = shop.clone();
    stale.confirmations = first;
    let third = asked(fill(c, &stale));
    let mut fresh = shop.clone();
    fresh.confirmations = third.iter().map(|x| x.token.clone()).collect();
    fill(c, &fresh).unwrap();

    // A token is bound to the whole target, also where the target adds no
    // warning: a top page equal to the frame, a same-site form target.
    for (top, action) in [
        (Some("https://shop.test"), None),
        (None, Some("https://shop.test/login")),
    ] {
        let mut other = shop.clone();
        set_web(&mut other, top, action);
        other.confirmations = tokens(&shop);
        let again = asked(fill(c, &other));
        assert_eq!(kinds(&again), [ConfirmationKind::Related]);
    }

    // A token for [password] does not fill [password, username, totp].
    let mut more = shop.clone();
    more.fields = LOGIN_FORM.to_vec();
    more.confirmations = tokens(&shop);
    asked(fill(c, &more));

    // A token stops counting once the item's address changed: the dialog
    // named another saved site.
    let t = tokens(&shop);
    let v = block_on(c.vault().get(shop.item_id.clone())).unwrap();
    let mut d = crate::draft_of(&v);
    d.uris = vec![UriView {
        uri: "https://pay.shop.test".into(),
        match_mode: MatchMode::Host,
    }];
    block_on(c.vault().update(v.summary.id.clone(), v.revision, d)).unwrap();
    let mut after = shop.clone();
    after.confirmations = t;
    let again = asked(fill(c, &after));
    assert_eq!(again[0].saved.as_deref(), Some("pay.shop.test"));

    // Lock drops every token.
    let t = tokens(&shop);
    block_on(c.lock()).unwrap();
    block_on(c.unlock_with_password(SecretString::from(crate::fixture().password()))).unwrap();
    let mut replay = shop.clone();
    replay.confirmations = t;
    asked(fill(c, &replay));
}

#[test]
fn plain_http_page_frame_and_target_are_named() {
    let c = unlocked();
    let c = &*c;
    // An https frame in a plain-http page.
    let mut r = req(c, "Mail", "https://www.mail.test");
    set_web(&mut r, Some("http://portal.test"), None);
    let list = asked(fill(c, &r));
    assert_eq!(
        kinds(&list),
        [
            ConfirmationKind::InsecureScheme,
            ConfirmationKind::CrossOriginFrame
        ]
    );
    assert_eq!(list[0].current, "http://portal.test");
    // A plain-http frame is named with its scheme and port.
    let list = asked(fill(c, &req(c, "Intranet", "http://intranet.test:8080")));
    assert_eq!(
        kinds(&list),
        [
            ConfirmationKind::Unrelated,
            ConfirmationKind::InsecureScheme
        ]
    );
    assert_eq!(list[1].current, "http://intranet.test:8080");
    // A cross-site, plain-http form target asks both warnings.
    let mut r = req(c, "Mail", "https://www.mail.test");
    set_web(&mut r, None, Some("http://collector.test"));
    assert_eq!(
        kinds(&asked(fill(c, &r))),
        [
            ConfirmationKind::CrossSiteFormAction,
            ConfirmationKind::InsecureScheme
        ]
    );
}

#[test]
fn a_fill_counts_as_a_use_and_carries_the_current_code() {
    let c = unlocked();
    let c = &*c;
    let new = login_with_extras(c, "fresh.shop.test");
    assert_eq!(new.summary.last_used_at, None);
    let mut r = req(c, "Mail", "https://fresh.shop.test");
    r.item_id = new.summary.id.clone();
    fill(c, &r).unwrap();
    assert!(item(c, &new.summary.name).last_used_at.is_some());

    // The TOTP slot holds the current code, never the stored secret.
    let codes = block_on(c.vault().list(ListFilter {
        view: ListView::Codes,
        ..ListFilter::default()
    }))
    .unwrap();
    let with_code = codes
        .iter()
        .find(|i| !i.reprompt && i.template == "login" && i.host.is_some())
        .unwrap();
    let host = with_code.host.clone().unwrap();
    let mut r = req(c, "Mail", &format!("https://{host}"));
    r.item_id = with_code.id.clone();
    r.fields = vec![FieldKind::Totp];
    let before = block_on(c.totp().code(with_code.id.clone())).unwrap();
    let (_, p) = fill_confirmed(c, &r);
    let after = block_on(c.totp().code(with_code.id.clone())).unwrap();
    let code = p.totp.unwrap();
    assert!(
        code.expose() == before.code.expose() || code.expose() == after.code.expose(),
        "the payload's code is the item's current code"
    );
    assert!((6..=8).contains(&code.len()) && code.expose().bytes().all(|b| b.is_ascii_digit()));
}

#[test]
fn ip_addresses_and_localhost_match_exactly_only() {
    let c = unlocked();
    let c = &*c;
    block_on(c.vault().create(ItemDraft {
        template: "login".into(),
        name: "Local admin".into(),
        fields: vec![FieldDraft::new(FieldKind::Username, "User", "admin")],
        uris: vec![UriView {
            uri: "https://localhost".into(),
            match_mode: MatchMode::Host,
        }],
        tags: Vec::new(),
        notes: String::new(),
        favorite: false,
        reprompt: false,
        sigil_override: None,
    }))
    .unwrap();
    assert_eq!(
        level(c, "https://localhost", "Local admin").0,
        MatchLevel::Hit
    );
    assert_eq!(
        level(c, "https://www.localhost", "Local admin").0,
        MatchLevel::Unrelated,
        "no www stripping for localhost"
    );
}

/// A card and an identity that also hold values of other kinds: each mode
/// gives only its own kinds, never a password, card number or e-mail
/// the mode does not fill.
#[test]
fn each_mode_gives_only_its_own_kinds() {
    let c = unlocked();
    let c = &*c;
    let draft = |template: &str, name: &str| ItemDraft {
        template: template.into(),
        name: name.into(),
        fields: vec![
            FieldDraft::new(FieldKind::Text, "Name", "Alex Doe"),
            FieldDraft::new(FieldKind::CardNumber, "Number", "4111111111111111"),
            FieldDraft::new(FieldKind::Cvv, "Code", "123"),
            FieldDraft::new(FieldKind::Email, "Mail", "alex@x.test"),
            FieldDraft::new(FieldKind::Phone, "Phone", "+49 1"),
            FieldDraft::new(FieldKind::Password, "Password", "pw"),
            FieldDraft::new(FieldKind::Username, "User", "alex"),
        ],
        uris: Vec::new(),
        tags: Vec::new(),
        notes: String::new(),
        favorite: false,
        reprompt: false,
        sigil_override: None,
    };
    for (template, mode, allowed) in [
        (
            "card",
            FillMode::Card,
            &[FieldKind::Text, FieldKind::CardNumber, FieldKind::Cvv][..],
        ),
        (
            "identity",
            FillMode::Identity,
            &[FieldKind::Text, FieldKind::Email, FieldKind::Phone][..],
        ),
    ] {
        let made = block_on(
            c.vault()
                .create(draft(template, &format!("Mixed {template}"))),
        )
        .unwrap();
        let mut r = req(c, "Mail", "https://pay.test");
        r.item_id = made.summary.id;
        r.mode = mode;
        r.fields = FieldKind::KNOWN.to_vec();
        let (_, p) = fill_confirmed(c, &r);
        assert!(p.username.is_none() && p.password.is_none() && p.totp.is_none());
        let mut got: Vec<&str> = p.fields.iter().map(|f| f.kind.name()).collect();
        got.sort_unstable();
        let mut want: Vec<&str> = allowed.iter().map(FieldKind::name).collect();
        want.sort_unstable();
        assert_eq!(got, want, "{template}");
    }
}
