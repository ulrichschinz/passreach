// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Matching (`08` §6, SCR-02) and filling (`04` §6.2).

use pr_client::{
    AppIdentity, Client, ClientError, Confirmation, ConfirmationKind, ConfirmationToken, FieldKind,
    FillPayload, FillRequest, FillTarget, InvalidReason, ListFilter, ListView, MatchLevel,
    MismatchReason, Origin, Site, fillable,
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
        fields: LOGIN_FORM.to_vec(),
        confirmations: Vec::new(),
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

    // Every template, asked for every kind on an unrelated page: never a
    // secret, PIN, private key or multi-line value.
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
        let (_, p) = fill_confirmed(c, &r);
        let view = block_on(c.vault().get(i.id.clone())).unwrap();
        for f in &p.fields {
            assert!(
                fillable(&f.kind, false),
                "{}: kind {} must never be filled",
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
