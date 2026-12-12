// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Matching (`08` §6, SCR-02) and filling.

use pr_client::{
    Client, ClientError, ConfirmationKind, FillRequest, MatchLevel, MismatchReason, Origin,
};

use crate::{block_on, item, unlocked};

fn o(text: &str) -> Origin {
    Origin::parse(text).unwrap()
}

fn level(c: &dyn Client, page: &str, name: &str) -> (MatchLevel, Option<MismatchReason>) {
    let r = block_on(c.autofill().classify(o(page), item(c, name).id)).unwrap();
    (r.level, r.reason)
}

#[test]
fn origins_parse_and_normalise() {
    let a = o("HTTPS://WWW.Mail.Test:443/path?q#f");
    assert_eq!(
        (a.scheme.as_str(), a.host.as_str(), a.port),
        ("https", "www.mail.test", None)
    );
    assert_eq!(o("http://x.test:8080").port, Some(8080));
    assert_eq!(o("https://[::1]:8443").host, "[::1]");
    assert_eq!(o("https://x.test.").host, "x.test");
    for bad in [
        "mail.test",
        "https://",
        "https://x.test:99999",
        "://x",
        "https://bü.test",
    ] {
        assert!(Origin::parse(bad).is_err(), "{bad}");
    }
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
            .classify(o("https://www.versand.test:8443"), item(c, "Versand").id),
    )
    .unwrap();
    assert_eq!(r.saved.as_deref(), Some("www.versand.test"));
    assert_eq!(
        r.current, "www.versand.test:8443",
        "host:port when the hosts are equal"
    );
}

#[test]
fn candidates_split_hits_and_related() {
    let c = unlocked();
    let cands = block_on(c.autofill().candidates(o("https://www.mail.test"))).unwrap();
    assert!(cands.hits.iter().any(|x| x.item.name == "Mail"));
    assert!(cands.hits.iter().all(|x| x.level == MatchLevel::Hit));
    let cands = block_on(c.autofill().candidates(o("https://shop.test"))).unwrap();
    assert!(cands.related.iter().any(|x| x.item.name == "Shop"));
    assert!(cands.hits.iter().all(|x| x.item.name != "Shop"));
    let none = block_on(c.autofill().candidates(o("https://nothing-here.test"))).unwrap();
    assert!(none.hits.is_empty() && none.related.is_empty());
    let http = block_on(c.autofill().candidates(o("http://www.mail.test"))).unwrap();
    assert!(http.hits.is_empty() && http.related.iter().all(|x| x.item.name != "Mail"));
}

fn req(c: &dyn Client, name: &str, frame: &str) -> FillRequest {
    FillRequest {
        item_id: item(c, name).id,
        frame: o(frame),
        top: None,
        form_action: None,
        confirmed: Vec::new(),
    }
}

fn missing(r: Result<pr_client::FillPayload, ClientError>) -> ConfirmationKind {
    match r {
        Err(ClientError::ConfirmationRequired { confirmation, .. }) => confirmation,
        other => panic!("expected ConfirmationRequired, got {other:?}"),
    }
}

#[test]
fn fill_needs_every_confirmation() {
    let c = unlocked();
    let c = &*c;
    let p = block_on(
        c.autofill()
            .fill_payload(req(c, "Mail", "https://www.mail.test")),
    )
    .unwrap();
    assert!(p.username.is_some() && p.password.is_some());
    assert!(format!("{p:?}").contains("hidden"));
    let after = item(c, "Mail");
    assert!(after.last_used_at.is_some(), "a fill counts as a use");

    let mut r = req(c, "Shop", "https://shop.test");
    assert_eq!(
        missing(block_on(c.autofill().fill_payload(r.clone()))),
        ConfirmationKind::Related
    );
    r.confirmed.push(ConfirmationKind::Related);
    assert!(block_on(c.autofill().fill_payload(r)).is_ok());

    let mut r = req(c, "Mail", "http://www.mail.test");
    assert_eq!(
        missing(block_on(c.autofill().fill_payload(r.clone()))),
        ConfirmationKind::InsecureScheme
    );
    r.confirmed.push(ConfirmationKind::InsecureScheme);
    assert!(block_on(c.autofill().fill_payload(r)).is_ok());

    let mut r = req(c, "Mail", "https://www.mail.test");
    r.top = Some(o("https://evil.test"));
    assert_eq!(
        missing(block_on(c.autofill().fill_payload(r.clone()))),
        ConfirmationKind::CrossOriginFrame
    );

    let mut r = req(c, "Mail", "https://www.mail.test");
    r.form_action = Some(o("https://collector.test"));
    assert_eq!(
        missing(block_on(c.autofill().fill_payload(r.clone()))),
        ConfirmationKind::CrossSiteFormAction
    );
    r.form_action = Some(o("https://login.mail.test/submit"));
    assert!(
        block_on(c.autofill().fill_payload(r)).is_ok(),
        "same-site target fills"
    );

    let mut r = req(c, "Mail", "https://unrelated.test");
    assert_eq!(
        missing(block_on(c.autofill().fill_payload(r.clone()))),
        ConfirmationKind::Unrelated
    );
    r.confirmed.push(ConfirmationKind::Unrelated);
    assert!(block_on(c.autofill().fill_payload(r)).is_ok());

    let r = req(c, "Bank", "https://banking.bank.test");
    assert_eq!(
        block_on(c.autofill().fill_payload(r)).unwrap_err(),
        ClientError::RepromptRequired
    );
}

#[test]
fn cards_fill_their_fields() {
    let c = unlocked();
    let c = &*c;
    let cards = block_on(c.vault().list(pr_client::ListFilter {
        view: pr_client::ListView::Cards,
        ..Default::default()
    }))
    .unwrap();
    let card = cards.iter().find(|i| !i.reprompt).unwrap();
    let r = FillRequest {
        item_id: card.id.clone(),
        frame: o("https://pay.test"),
        top: None,
        form_action: None,
        confirmed: vec![ConfirmationKind::Unrelated],
    };
    let p = block_on(c.autofill().fill_payload(r)).unwrap();
    assert!(p.password.is_none());
    assert!(
        p.fields
            .iter()
            .any(|f| f.kind == pr_client::FieldKind::CardNumber)
    );
}

#[test]
fn remember_site_only_for_related() {
    let c = unlocked();
    let c = &*c;
    let shop = item(c, "Shop").id;
    let v = block_on(
        c.autofill()
            .remember_site(o("https://shop.test"), shop.clone()),
    )
    .unwrap();
    assert!(v.uris.iter().any(|u| u.uri == "https://shop.test"));
    assert_eq!(level(c, "https://shop.test", "Shop").0, MatchLevel::Hit);
    let err = block_on(
        c.autofill()
            .remember_site(o("https://elsewhere.test"), shop),
    )
    .unwrap_err();
    assert!(
        matches!(err, ClientError::InvalidInput { .. }),
        "no quick remember for unrelated sites"
    );
}
