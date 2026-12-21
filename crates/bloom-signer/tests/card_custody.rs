mod support;
use bloom_signer::{
    cards::CardCeremonies,
    hpke::{CUSTODY_INPUT_INFO, CUSTODY_OUTPUT_INFO, HpkeRecipient},
};
use bloom_signer_api::*;
use ed25519_dalek::SigningKey;
use std::sync::Arc;
use support::{VirtualAuthenticator, seal_hpke};
const NOW: u64 = 1_760_000_000_000;

fn person_input(auth: &VirtualAuthenticator, given: &str) -> serde_json::Value {
    let mut input = private(auth, false, false);
    input["record"] = serde_json::json!({"given_name":given,"family_name":"SyntheticFamily",
        "born_on":"1992-02-29","gender":"female","nationality":"CA","email":"fixture@example.com",
        "phone":"+12505550123","document_kind":"passport","document_number":"SYNTHETIC-DOC-123",
        "document_country":"CA","document_expiry":"2030-12-31",
        "address_line1":"Synthetic Street 1","city":"Synthetic City","postal_code":"X1Y2Z3",
        "country":"CA"});
    input
}

fn login_input(auth: &VirtualAuthenticator) -> serde_json::Value {
    let mut input = private(auth, false, false);
    input["record"] =
        serde_json::json!({"username":"fixture@example.com","password":"SyntheticPassword"});
    input
}

fn save_record(op: u8, id: &str, label: &str) -> CardPrepareRequest {
    request(
        op,
        CardEffect::SaveRecord {
            record_id: Token::new(id).unwrap(),
            record_kind: RecordKind::Person,
            label: label.into(),
            origin: None,
        },
    )
}

fn save_login(op: u8, id: &str, origin: &str) -> CardPrepareRequest {
    request(
        op,
        CardEffect::SaveRecord {
            record_id: Token::new(id).unwrap(),
            record_kind: RecordKind::Login,
            label: "Shop".into(),
            origin: Some(origin.into()),
        },
    )
}

fn fill(
    id: &str,
    origin: &str,
    fields: Vec<RecordField>,
    recipient: &HpkeRecipient,
    agent_visible: bool,
) -> CardEffect {
    CardEffect::FillRecord {
        record_id: Token::new(id).unwrap(),
        scope: FillScope {
            origin: origin.into(),
            frame_origins: vec![origin.into()],
            document_binding: Digest32::from_bytes([33; 32]),
            fields,
        },
        recipient_key: recipient.public_key().clone(),
        agent_visible,
        agent_description: "Shipping form".into(),
    }
}

fn open_release(
    p: &SignerPreparedCustody,
    result: &CustodyResult,
    recipient: HpkeRecipient,
) -> serde_json::Value {
    let aad = CustodyOutputHpkeAad {
        surface: p.contribution.surface.clone(),
        ceremony_id: p.contribution.ceremony_id.clone(),
        ceremony_kind: p.contribution.ceremony_kind,
        custody_operation_id: p.contribution.custody_operation_id.clone(),
        signer_contribution_digest: p.contribution.digest().unwrap(),
        public_binding_digest: p.contribution.review_manifest_digest.clone(),
    };
    let encrypted = result.encrypted_browser_result.as_ref().unwrap();
    assert!(
        HpkeRecipient::generate()
            .open(
                encrypted,
                CUSTODY_OUTPUT_INFO,
                &aad.canonical_bytes().unwrap()
            )
            .is_err()
    );
    let released = recipient
        .open(
            encrypted,
            CUSTODY_OUTPUT_INFO,
            &aad.canonical_bytes().unwrap(),
        )
        .unwrap();
    serde_json::from_slice(released.expose_to_backend()).unwrap()
}

#[test]
fn records_are_independent_encrypted_records_with_private_scoped_output() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("custody.sqlite3");
    let cards = service();
    cards.open_storage(&path).unwrap();
    let auth = enroll(&cards);
    for (op, id, label, name) in [
        (2, "wife", "Wife", "SyntheticWife"),
        (3, "self", "Me", "SyntheticSelf"),
    ] {
        let p = cards.prepare(save_record(op, id, label), NOW + 2).unwrap();
        let result = cards
            .complete(
                complete(&auth, &p, person_input(&auth, name), op.into()),
                NOW + 3,
            )
            .unwrap();
        assert!(result.encrypted_browser_result.is_none());
    }
    let public = serde_json::to_string(&cards.records().unwrap()).unwrap();
    assert!(public.contains("Wife") && public.contains("Me") && public.contains("postal_code"));
    for secret in [
        "SyntheticWife",
        "SyntheticSelf",
        "SyntheticFamily",
        "1992-02-29",
        "fixture@example.com",
        "SYNTHETIC-DOC-123",
        "Synthetic Street",
        "X1Y2Z3",
    ] {
        assert!(!public.contains(secret));
        assert!(!String::from_utf8_lossy(&std::fs::read(&path).unwrap()).contains(secret));
    }
    let recipient = HpkeRecipient::generate();
    let fields = vec![
        RecordField::GivenName,
        RecordField::FamilyName,
        RecordField::AddressLine1,
        RecordField::PostalCode,
        RecordField::Country,
    ];
    let effect = fill("wife", "https://shop.example", fields, &recipient, true);
    let p = cards.prepare(request(4, effect.clone()), NOW + 4).unwrap();
    let mut changed = effect;
    if let CardEffect::FillRecord { scope, .. } = &mut changed {
        scope.origin = "https://other.example".into();
    }
    assert!(cards.prepare(request(4, changed), NOW + 4).is_err());
    let completed = complete(&auth, &p, private(&auth, false, false), 4);
    let result = cards.complete(completed.clone(), NOW + 5).unwrap();
    assert!(cards.complete(completed, NOW + 6).is_err());
    assert_eq!(
        open_release(&p, &result, recipient),
        serde_json::json!({"given_name":"SyntheticWife","family_name":"SyntheticFamily",
            "address_line1":"Synthetic Street 1","postal_code":"X1Y2Z3","country":"CA"})
    );
    // A fill is returned once; the retained receipt holds no release.
    let status = cards
        .status(&p.contribution.custody_operation_id, NOW + 6)
        .unwrap();
    assert!(status.receipt.unwrap().encrypted_browser_result.is_none());
    let reopened = service();
    reopened.open_storage(&path).unwrap();
    assert_eq!(reopened.records().unwrap().len(), 2);
    let p = reopened
        .prepare(
            request(
                5,
                CardEffect::DeleteRecord {
                    record_id: Token::new("wife").unwrap(),
                },
            ),
            NOW + 7,
        )
        .unwrap();
    reopened
        .complete(
            complete(&auth, &p, private(&auth, false, false), 5),
            NOW + 8,
        )
        .unwrap();
    assert_eq!(reopened.records().unwrap()[0].record_id.as_str(), "self");
    assert_eq!(reopened.list().unwrap().len(), 1);
}

#[test]
fn approved_person_document_fields_are_released_to_the_agent_page() {
    let cards = service();
    let auth = enroll(&cards);
    let p = cards
        .prepare(save_record(2, "self", "Me"), NOW + 2)
        .unwrap();
    cards
        .complete(complete(&auth, &p, person_input(&auth, "Me"), 2), NOW + 3)
        .unwrap();
    let recipient = HpkeRecipient::generate();
    let passport = vec![RecordField::GivenName, RecordField::DocumentExpiry];
    let agent_fill = cards
        .prepare(
            request(
                3,
                fill(
                    "self",
                    "https://airline.example",
                    passport.clone(),
                    &recipient,
                    true,
                ),
            ),
            NOW + 4,
        )
        .unwrap();
    cards
        .cancel(&agent_fill.contribution.custody_operation_id, NOW + 4)
        .unwrap();
    // The private view may also fill them.
    let private_fill = cards
        .prepare(
            request(
                4,
                fill(
                    "self",
                    "https://airline.example",
                    passport,
                    &recipient,
                    false,
                ),
            ),
            NOW + 4,
        )
        .unwrap();
    cards
        .cancel(&private_fill.contribution.custody_operation_id, NOW + 4)
        .unwrap();
    // Checkout hides a document number, so the agent's page may take it.
    let number = vec![RecordField::GivenName, RecordField::DocumentNumber];
    cards
        .prepare(
            request(
                5,
                fill("self", "https://shop.example", number, &recipient, true),
            ),
            NOW + 4,
        )
        .unwrap();
}

#[test]
fn an_item_holds_one_value_long_enough_to_hide() {
    let cards = service();
    let auth = enroll(&cards);
    let item = |op, id: &str| {
        request(
            op,
            CardEffect::SaveRecord {
                record_id: Token::new(id).unwrap(),
                record_kind: RecordKind::Item,
                label: "Tax ID".into(),
                origin: None,
            },
        )
    };
    let input = |value: serde_json::Value| {
        let mut input = private(&auth, false, false);
        input["record"] = value;
        input
    };
    for (op, refused) in [
        (2, serde_json::json!({"value":"12345"})),
        (
            3,
            serde_json::json!({"value":"20304050","given_name":"Ana"}),
        ),
        (
            4,
            serde_json::json!({"given_name":"Ana","family_name":"Ruiz"}),
        ),
    ] {
        let p = cards.prepare(item(op, "tax"), NOW + 2).unwrap();
        cards
            .complete(complete(&auth, &p, input(refused), op.into()), NOW + 3)
            .unwrap_err();
        let _ = cards.cancel(&p.contribution.custody_operation_id, NOW + 3);
    }
    let p = cards.prepare(item(5, "tax"), NOW + 2).unwrap();
    cards
        .complete(
            complete(&auth, &p, input(serde_json::json!({"value":"20304050"})), 5),
            NOW + 3,
        )
        .unwrap();
    let public = cards.records().unwrap();
    assert_eq!(
        (public[0].kind, public[0].fields.as_slice()),
        (RecordKind::Item, [RecordField::Value].as_slice())
    );
    assert!(!serde_json::to_string(&public).unwrap().contains("20304050"));
    // The agent's page may take it: Checkout hides it there.
    let recipient = HpkeRecipient::generate();
    let shown = fill(
        "tax",
        "https://shop.example",
        vec![RecordField::Value],
        &recipient,
        true,
    );
    cards.prepare(request(6, shown), NOW + 4).unwrap();
}

#[test]
fn a_login_is_released_only_to_its_site_and_never_to_the_agent() {
    let cards = service();
    let auth = enroll(&cards);
    let p = cards
        .prepare(save_login(2, "shop", "https://shop.example"), NOW + 2)
        .unwrap();
    cards
        .complete(complete(&auth, &p, login_input(&auth), 2), NOW + 3)
        .unwrap();
    let public = serde_json::to_string(&cards.records().unwrap()).unwrap();
    assert!(public.contains("https://shop.example"));
    assert!(!public.contains("SyntheticPassword") && !public.contains("fixture@example.com"));
    let recipient = HpkeRecipient::generate();
    let both = vec![RecordField::Username, RecordField::Password];
    let elsewhere = cards
        .prepare(
            request(
                3,
                fill(
                    "shop",
                    "https://evil.example",
                    both.clone(),
                    &recipient,
                    false,
                ),
            ),
            NOW + 4,
        )
        .unwrap_err();
    assert_eq!(elsewhere.message, "record is saved for another site");
    let mut framed = fill(
        "shop",
        "https://shop.example",
        both.clone(),
        &recipient,
        false,
    );
    if let CardEffect::FillRecord { scope, .. } = &mut framed {
        scope.frame_origins.push("https://evil.example".into());
    }
    let framed = cards.prepare(request(3, framed), NOW + 4).unwrap_err();
    assert_eq!(framed.message, "a login is filled only on its own site");
    let shown = cards
        .prepare(
            request(
                3,
                fill(
                    "shop",
                    "https://shop.example",
                    both.clone(),
                    &recipient,
                    true,
                ),
            ),
            NOW + 4,
        )
        .unwrap_err();
    assert_eq!(shown.message, "this record cannot be shown to the agent");
    let p = cards
        .prepare(
            request(
                3,
                fill("shop", "https://shop.example", both, &recipient, false),
            ),
            NOW + 4,
        )
        .unwrap();
    let result = cards
        .complete(
            complete(&auth, &p, private(&auth, false, false), 3),
            NOW + 5,
        )
        .unwrap();
    assert_eq!(
        open_release(&p, &result, recipient),
        serde_json::json!({"username":"fixture@example.com","password":"SyntheticPassword"})
    );
    let status = cards
        .status(&p.contribution.custody_operation_id, NOW + 6)
        .unwrap();
    assert!(status.receipt.unwrap().encrypted_browser_result.is_none());
}

#[test]
fn a_login_needs_an_origin_and_a_person_has_none() {
    let mut login = save_login(2, "shop", "https://shop.example");
    if let CardEffect::SaveRecord { origin, .. } = &mut login.effect {
        *origin = None;
    }
    assert!(login.digest().is_err());
    let mut person = save_record(2, "self", "Me");
    if let CardEffect::SaveRecord { origin, .. } = &mut person.effect {
        *origin = Some("https://shop.example".into());
    }
    assert!(person.digest().is_err());
    // A login record cannot carry person fields, nor a person a password.
    let cards = service();
    let auth = enroll(&cards);
    let p = cards
        .prepare(save_login(3, "shop", "https://shop.example"), NOW + 2)
        .unwrap();
    assert!(
        cards
            .complete(complete(&auth, &p, person_input(&auth, "Me"), 3), NOW + 3)
            .is_err()
    );
    let p = cards
        .prepare(save_record(4, "self", "Me"), NOW + 4)
        .unwrap();
    assert!(
        cards
            .complete(complete(&auth, &p, login_input(&auth), 4), NOW + 5)
            .is_err()
    );
    assert!(cards.records().unwrap().is_empty());
}

#[test]
fn replacing_a_record_changes_revision_and_refuses_kind_change() {
    let cards = service();
    let auth = enroll(&cards);
    let p1 = cards
        .prepare(save_record(2, "self", "Me"), NOW + 2)
        .unwrap();
    cards
        .complete(complete(&auth, &p1, person_input(&auth, "Ana"), 2), NOW + 3)
        .unwrap();
    let rev1 = cards.records().unwrap()[0].revision.clone();
    assert!(!rev1.is_empty());

    // Saving under the same record_id with a different kind is refused at prepare.
    let err = cards
        .prepare(save_login(3, "self", "https://shop.example"), NOW + 4)
        .unwrap_err();
    assert_eq!(err.code, ProtocolErrorCode::OperationIdConflict);
    assert_eq!(err.message, "saved record cannot change kind");

    // Replacing with the same kind succeeds and generates a fresh revision.
    let p2 = cards
        .prepare(save_record(4, "self", "Me Updated"), NOW + 5)
        .unwrap();
    cards
        .complete(
            complete(&auth, &p2, person_input(&auth, "Elena"), 4),
            NOW + 6,
        )
        .unwrap();
    let rev2 = cards.records().unwrap()[0].revision.clone();
    assert!(!rev2.is_empty());
    assert_ne!(rev1, rev2);
}

#[test]
fn records_can_enroll_without_a_card_and_reject_mixed_or_invalid_input() {
    let cards = service();
    let auth = VirtualAuthenticator::generate();
    let p = cards.prepare(save_record(1, "wife", "Wife"), NOW).unwrap();
    cards
        .complete(
            complete(&auth, &p, person_input(&auth, "SyntheticWife"), 1),
            NOW + 1,
        )
        .unwrap();
    assert!(cards.list().unwrap().is_empty());
    let p = cards
        .prepare(save_record(2, "wife", "Wife"), NOW + 2)
        .unwrap();
    let mut input = person_input(&auth, "Replacement");
    input["cvc"] = serde_json::json!("123");
    assert!(
        cards
            .complete(complete(&auth, &p, input, 2), NOW + 3)
            .is_err()
    );
    let p = cards
        .prepare(save_record(3, "wife", "Wife"), NOW + 4)
        .unwrap();
    let mut input = person_input(&auth, "Replacement");
    input["record"]["born_on"] = serde_json::json!("1993-02-29");
    assert!(
        cards
            .complete(complete(&auth, &p, input, 3), NOW + 5)
            .is_err()
    );
    assert_eq!(cards.records().unwrap().len(), 1);
    let p = cards
        .prepare(save_record(4, "self", "Me"), NOW + 6)
        .unwrap();
    assert!(
        cards
            .complete(
                complete(&auth, &p, person_input(&auth, "Late"), 4),
                NOW + 900_007
            )
            .is_err()
    );
}

#[test]
fn manual_checkout_authorizes_view_without_release_and_rejects_cvc() {
    let cards = service();
    let auth = enroll(&cards);
    let p = cards
        .prepare(
            request(
                2,
                CardEffect::ManualCheckout {
                    card_id: Some(Token::new("card-one").unwrap()),
                    agent_description: "Unverified checkout".into(),
                },
            ),
            NOW + 2,
        )
        .unwrap();
    assert!(p.contribution.browser_output_recipient_key.is_none());
    let result = cards
        .complete(
            complete(&auth, &p, private(&auth, false, false), 2),
            NOW + 3,
        )
        .unwrap();
    assert!(result.encrypted_browser_result.is_none());
    let p = cards
        .prepare(
            request(
                3,
                CardEffect::ManualCheckout {
                    card_id: Some(Token::new("card-one").unwrap()),
                    agent_description: "Unverified checkout".into(),
                },
            ),
            NOW + 4,
        )
        .unwrap();
    assert!(
        cards
            .complete(complete(&auth, &p, private(&auth, false, true), 3), NOW + 5)
            .is_err()
    );
    assert_eq!(cards.list().unwrap().len(), 1);
}

#[test]
fn custody_reservation_prevents_replacing_reviewed_records() {
    let cards = service();
    let auth = enroll(&cards);
    let (p, _) = checkout(&cards, 2);
    assert!(cards.prepare(add(3, "card-one"), NOW + 3).is_err());
    assert!(
        cards
            .prepare(save_record(3, "wife", "Wife"), NOW + 3)
            .is_err()
    );
    cards
        .cancel(&p.contribution.custody_operation_id, NOW + 4)
        .unwrap();
    let p = cards
        .prepare(save_record(3, "wife", "Wife"), NOW + 5)
        .unwrap();
    cards
        .complete(
            complete(&auth, &p, person_input(&auth, "Original"), 3),
            NOW + 6,
        )
        .unwrap();
    let recipient = HpkeRecipient::generate();
    for (op, effect) in [
        (
            4,
            fill(
                "wife",
                "https://airline.example",
                vec![RecordField::GivenName],
                &recipient,
                true,
            ),
        ),
        (
            5,
            CardEffect::DeleteRecord {
                record_id: Token::new("wife").unwrap(),
            },
        ),
        (
            6,
            CardEffect::Delete {
                card_id: Token::new("card-one").unwrap(),
            },
        ),
    ] {
        let request = request(op, effect);
        let prepared = cards.prepare(request.clone(), NOW + 7).unwrap();
        assert_eq!(cards.prepare(request, NOW + 8).unwrap(), prepared);
        assert!(
            cards
                .prepare(save_record(7, "wife", "Replacement"), NOW + 8)
                .is_err()
        );
        assert!(cards.prepare(add(8, "card-one"), NOW + 8).is_err());
        cards
            .cancel(&prepared.contribution.custody_operation_id, NOW + 9)
            .unwrap();
    }
    assert!(cards.prepare(add(8, "card-one"), NOW + 10).is_ok());
}

#[test]
fn first_cardless_approval_enrolls_without_storing_a_card() {
    let effects = [
        CardEffect::ManualCheckout {
            card_id: None,
            agent_description: "Review shop".into(),
        },
        CardEffect::SiteCheckout {
            facts: CheckoutFacts {
                origin: "https://shop.example".into(),
                payment_frame_origins: vec![],
                total_minor: Some(199),
                currency: Some("USD".into()),
                installments: Some(1),
                recurring: false,
                renewal_minor: None,
                renewal_period: None,
                renewal_starts_on: None,
            },
            agent_description: "Review purchase".into(),
        },
    ];
    for effect in effects {
        let cards = service();
        let prepared = cards.prepare(request(1, effect), NOW).unwrap();
        let auth = VirtualAuthenticator::generate_with_user_handle(
            &prepared
                .webauthn_options
                .registration_user_handle
                .as_ref()
                .unwrap()
                .decode(),
        );
        let receipt = cards
            .complete(
                complete(&auth, &prepared, private(&auth, false, false), 1),
                NOW + 1,
            )
            .unwrap();
        assert!(receipt.encrypted_browser_result.is_none());
        assert!(cards.list().unwrap().is_empty());
        assert!(cards.records().unwrap().is_empty());
        assert!(
            cards
                .prepare(add(2, "later-card"), NOW + 2)
                .unwrap()
                .webauthn_options
                .registration_user_handle
                .is_none()
        );
    }
}

#[test]
fn takeover_and_site_checkout_release_nothing_and_reject_card_input() {
    let cards = service();
    let auth = enroll(&cards);
    let site = || CardEffect::SiteCheckout {
        facts: CheckoutFacts {
            origin: "https://shop.example".into(),
            payment_frame_origins: vec![],
            total_minor: Some(4990),
            currency: Some("CHF".into()),
            installments: Some(1),
            recurring: false,
            renewal_minor: None,
            renewal_period: None,
            renewal_starts_on: None,
        },
        agent_description: "Order with the shop's saved card".into(),
    };
    let takeover = CardEffect::ManualCheckout {
        card_id: None,
        agent_description: "Log in to the shop".into(),
    };
    for (op, effect) in [(2, takeover), (3, site())] {
        let p = cards.prepare(request(op, effect), NOW + 2).unwrap();
        assert!(p.contribution.browser_output_recipient_key.is_none());
        let result = cards
            .complete(
                complete(&auth, &p, private(&auth, false, false), op.into()),
                NOW + 3,
            )
            .unwrap();
        assert!(result.encrypted_browser_result.is_none());
    }
    let p = cards.prepare(request(4, site()), NOW + 4).unwrap();
    assert!(
        cards
            .complete(complete(&auth, &p, private(&auth, false, true), 4), NOW + 5)
            .is_err()
    );
    let mut framed = site();
    if let CardEffect::SiteCheckout { facts, .. } = &mut framed {
        facts.payment_frame_origins = vec!["https://js.stripe.com".into()];
    }
    assert!(cards.prepare(request(5, framed), NOW + 6).is_err());
    assert_eq!(cards.list().unwrap().len(), 1);
}

#[test]
#[ignore = "generates an explicit retained fixture for released-revision rollback testing"]
fn prepare_released_rollback_fixture() {
    use bloom_signer::{
        ceremony::SignerCeremonyService,
        engine::{SignerAuditKeys, SignerEngine},
        registry::BackendRegistry,
    };
    use std::collections::BTreeMap;
    let root = std::path::PathBuf::from(std::env::var("BLOOM_CARD_ROLLBACK_FIXTURE_DIR").unwrap());
    assert!(
        root.join("signer.sqlite3").is_file(),
        "generate the wallet fixture with the released revision first"
    );
    let engine = SignerEngine::open(
        root.join("signer.sqlite3"),
        Token::new("broker-app-1").unwrap(),
        SigningKey::from_bytes(&[7; 32]).verifying_key(),
        SigningKey::from_bytes(&[9; 32]).verifying_key(),
        Token::new("signer-revocation-key").unwrap(),
        SigningKey::from_bytes(&[4; 32]),
        SignerAuditKeys {
            current_key_id: Token::new("signer-audit-key").unwrap(),
            current_signing_key: SigningKey::from_bytes(&[14; 32]),
            historical_verifying_keys: BTreeMap::new(),
        },
        Arc::new(BackendRegistry::from_compiled(Vec::new()).unwrap()),
    )
    .unwrap();
    let engine = Arc::new(engine);
    let _ceremony = SignerCeremonyService::new(
        engine.clone(),
        Token::new("signer-ceremony-key").unwrap(),
        SigningKey::from_bytes(&[9; 32]),
    )
    .unwrap();
    let db = rusqlite::Connection::open(root.join("signer.sqlite3")).unwrap();
    let before: String = db
        .query_row(
            "SELECT custody_jcs FROM ceremony_wallets WHERE wallet_id='rollback-wallet'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    let cards = service().with_audit(engine);
    cards.open_storage(&root.join("cards.sqlite3")).unwrap();
    let auth = enroll(&cards);
    let (prepared, _) = checkout(&cards, 2);
    cards
        .complete(
            complete(&auth, &prepared, private(&auth, false, true), 2),
            NOW + 3,
        )
        .unwrap();
    assert!(cards.list().unwrap().len() == 1);
    let card_events: i64 = db
        .query_row(
            "SELECT COUNT(*) FROM audit_chain WHERE event_type LIKE 'card.%'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert!(
        card_events > 0,
        "rollback fixture must contain card audit rows"
    );
    let after: String = db
        .query_row(
            "SELECT custody_jcs FROM ceremony_wallets WHERE wallet_id='rollback-wallet'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert!(before == after);
}
fn service() -> CardCeremonies {
    CardCeremonies::new(
        SigningKey::from_bytes(&[7; 32]),
        Token::new("card-signer").unwrap(),
        bloom_signer::webauthn::configured_ceremony_origin().expect("test origin"),
    )
    .unwrap()
}
fn request(op: u8, effect: CardEffect) -> CardPrepareRequest {
    CardPrepareRequest {
        surface: legacy_local_surface(),
        operation_id: OperationId::from_bytes([op; 32]),
        effect,
    }
}
fn add(op: u8, id: &str) -> CardPrepareRequest {
    request(
        op,
        CardEffect::Add {
            card_id: Token::new(id).unwrap(),
            label: "Test card".into(),
        },
    )
}
fn private(auth: &VirtualAuthenticator, card: bool, cvc: bool) -> serde_json::Value {
    let mut v =
        serde_json::json!({"credential_prf":Base64UrlBytes::from_bytes(&auth.deterministic_prf())});
    if card {
        v["card"] = serde_json::json!({"number":"4242424242424242","expiry_month":12,"expiry_year":2034,"name":"Synthetic Test"});
    }
    if cvc {
        v["cvc"] = serde_json::json!("123");
    }
    v
}
fn complete(
    auth: &VirtualAuthenticator,
    p: &SignerPreparedCustody,
    input: serde_json::Value,
    count: u32,
) -> CustodyCompleteRequest {
    let c = &p.contribution;
    let credential_id = auth.credential(0).credential_id;
    let proof = if p.webauthn_options.registration_user_handle.is_some() {
        WebAuthnCeremonyProof::Registration {
            attestation: auth.attestation(&p.challenges[0].canonical_bytes().unwrap()),
            prf_assertion: Some(auth.assertion(&p.challenges[1].canonical_bytes().unwrap(), count)),
        }
    } else {
        WebAuthnCeremonyProof::Assertion {
            assertion: auth.assertion(&p.challenges[0].canonical_bytes().unwrap(), count),
        }
    };
    let aad = CustodyHpkeAad {
        surface: c.surface.clone(),
        ceremony_id: c.ceremony_id.clone(),
        ceremony_kind: c.ceremony_kind,
        custody_operation_id: c.custody_operation_id.clone(),
        signer_nonce: c.signer_nonce.clone(),
        signer_contribution_digest: c.digest().unwrap(),
        wallet_id: None,
        key_ref: None,
        credential_id: Some(credential_id),
        expected_input_class: c.expected_input_class.clone(),
    };
    CustodyCompleteRequest {
        ceremony_kind: c.ceremony_kind,
        custody_operation_id: c.custody_operation_id.clone(),
        ceremony_id: c.ceremony_id.clone(),
        proof,
        encrypted_input: Some(
            seal_hpke(
                &c.hpke_recipient_key,
                CUSTODY_INPUT_INFO,
                &aad.canonical_bytes().unwrap(),
                &serde_json::to_vec(&input).unwrap(),
            )
            .unwrap(),
        ),
        public_binding_digest: c.review_manifest_digest.clone(),
    }
}
fn enroll(s: &CardCeremonies) -> VirtualAuthenticator {
    let p = s.prepare(add(1, "card-one"), NOW).unwrap();
    let auth = VirtualAuthenticator::generate_with_user_handle(
        &p.webauthn_options
            .registration_user_handle
            .as_ref()
            .unwrap()
            .decode(),
    );
    s.complete(complete(&auth, &p, private(&auth, true, false), 1), NOW + 1)
        .unwrap();
    auth
}
fn checkout(s: &CardCeremonies, op: u8) -> (SignerPreparedCustody, HpkeRecipient) {
    let recipient = HpkeRecipient::generate();
    let p = s
        .prepare(
            request(
                op,
                CardEffect::Checkout {
                    card_id: Token::new("card-one").unwrap(),
                    facts: CheckoutFacts {
                        origin: "https://merchant.example".into(),
                        payment_frame_origins: vec!["https://payments.example".into()],
                        total_minor: Some(199),
                        currency: Some("USD".into()),
                        installments: Some(1),
                        recurring: false,
                        renewal_minor: None,
                        renewal_period: None,
                        renewal_starts_on: None,
                    },
                    recipient_key: recipient.public_key().clone(),
                    agent_description: "Digital test item".into(),
                },
            ),
            NOW + 2,
        )
        .unwrap();
    (p, recipient)
}
#[test]
fn approved_release_is_bound_encrypted_and_single_use() {
    let s = service();
    let auth = enroll(&s);
    let (p, recipient) = checkout(&s, 2);
    let completed = complete(&auth, &p, private(&auth, false, true), 2);
    let result = s.complete(completed.clone(), NOW + 3).unwrap();
    let aad = CustodyOutputHpkeAad {
        surface: p.contribution.surface.clone(),
        ceremony_id: p.contribution.ceremony_id.clone(),
        ceremony_kind: CeremonyKind::CardCheckout,
        custody_operation_id: p.contribution.custody_operation_id.clone(),
        signer_contribution_digest: p.contribution.digest().unwrap(),
        public_binding_digest: p.contribution.review_manifest_digest.clone(),
    };
    let plaintext = recipient
        .open(
            result.encrypted_browser_result.as_ref().unwrap(),
            CUSTODY_OUTPUT_INFO,
            &aad.canonical_bytes().unwrap(),
        )
        .unwrap();
    let value: serde_json::Value = serde_json::from_slice(plaintext.expose_to_backend()).unwrap();
    assert!(value["number"] == "4242424242424242" && value["cvc"] == "123");
    assert!(s.complete(completed, NOW + 4).is_err());
    let projection = serde_json::to_string(&s.list().unwrap()).unwrap();
    assert!(
        !projection.contains("4242424242424242")
            && !projection.contains("expiry")
            && !projection.contains("cvc")
    );
}
#[test]
fn wrong_credential_missing_uv_and_tampering_never_release() {
    for case in 0..5 {
        let s = service();
        let auth = enroll(&s);
        let (p, _) = checkout(&s, 2);
        let mut c = if case == 0 {
            let other = VirtualAuthenticator::generate();
            complete(&other, &p, private(&other, false, true), 2)
        } else {
            complete(&auth, &p, private(&auth, false, true), 2)
        };
        match case {
            1 => {
                c.proof = WebAuthnCeremonyProof::Assertion {
                    assertion: auth
                        .assertion_without_uv(&p.challenges[0].canonical_bytes().unwrap(), 2),
                }
            }
            2 => {
                let envelope = c.encrypted_input.as_mut().unwrap();
                let mut bytes = envelope.ciphertext.decode();
                bytes[0] ^= 1;
                envelope.ciphertext = Base64UrlBytes::from_bytes(&bytes);
            }
            3 => {
                c.encrypted_input.as_mut().unwrap().ciphertext =
                    Base64UrlBytes::from_bytes(&vec![0; 4097])
            }
            4 => c.public_binding_digest = Digest32::from_bytes([9; 32]),
            _ => {}
        }
        assert!(s.complete(c.clone(), NOW + 3).is_err());
        assert!(s.complete(c, NOW + 4).is_err());
    }
}
#[test]
fn expired_checkout_cannot_release() {
    let s = service();
    let auth = enroll(&s);
    let (p, _) = checkout(&s, 2);
    assert!(
        s.complete(
            complete(&auth, &p, private(&auth, false, true), 2),
            NOW + 902_002
        )
        .is_err()
    );
}

#[test]
fn pending_checkout_prevents_card_deletion() {
    let s = service();
    let auth = enroll(&s);
    let (pending, _) = checkout(&s, 2);
    let err = s
        .prepare(
            request(
                3,
                CardEffect::Delete {
                    card_id: Token::new("card-one").unwrap(),
                },
            ),
            NOW + 2,
        )
        .unwrap_err();
    assert_eq!(err.code, ProtocolErrorCode::OperationIdConflict);
    assert!(
        s.complete(
            complete(&auth, &pending, private(&auth, false, true), 2),
            NOW + 4
        )
        .is_ok()
    );
}

#[test]
fn cancellation_and_restart_close_pending_approvals() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("cards.sqlite3");
    let s = service();
    s.open_storage(&path).unwrap();
    let auth = enroll(&s);
    let (p, _) = checkout(&s, 2);
    let c = complete(&auth, &p, private(&auth, false, true), 2);
    assert!(
        s.cancel(&p.contribution.custody_operation_id, NOW + 3)
            .unwrap()
            .state
            == CardOperationState::Cancelled
    );
    assert!(s.complete(c, NOW + 4).is_err());
    let (p, _) = checkout(&s, 3);
    let c = complete(&auth, &p, private(&auth, false, true), 2);
    drop(s);
    let s = service();
    s.open_storage(&path).unwrap();
    assert!(
        s.status(&p.contribution.custody_operation_id, NOW + 4)
            .unwrap()
            .state
            == CardOperationState::Failed
    );
    assert!(s.complete(c, NOW + 4).is_err());
}
#[test]
fn cancelling_a_terminal_operation_reports_its_state() {
    let s = service();
    let auth = enroll(&s);
    let state = |r: Result<CardOperationStatus, ProtocolError>| r.unwrap().state;
    let (p, _) = checkout(&s, 2);
    let id = &p.contribution.custody_operation_id;
    s.cancel(id, NOW + 3).unwrap();
    assert_eq!(state(s.cancel(id, NOW + 4)), CardOperationState::Cancelled);
    let (p, _) = checkout(&s, 3);
    let id = &p.contribution.custody_operation_id;
    assert_eq!(
        state(s.cancel(id, p.contribution.expires_at_ms.get())),
        CardOperationState::Expired
    );
    let missing = OperationId::from_bytes([40; 32]);
    assert_eq!(state(s.cancel(&missing, NOW)), CardOperationState::Missing);
    let (p, _) = checkout(&s, 4);
    s.complete(complete(&auth, &p, private(&auth, false, true), 2), NOW + 3)
        .unwrap();
    let consumed = s.cancel(&p.contribution.custody_operation_id, NOW + 4);
    assert_eq!(
        consumed.unwrap_err().code,
        ProtocolErrorCode::OperationIdConflict
    );
}
#[test]
fn failure_after_consumption_records_failed() {
    let s = service();
    let auth = enroll(&s);
    let (p, _) = checkout(&s, 2);
    let mut c = complete(&auth, &p, private(&auth, false, true), 2);
    c.public_binding_digest = Digest32::from_bytes([9; 32]);
    assert!(s.complete(c, NOW + 3).is_err());
    assert_eq!(
        s.status(&p.contribution.custody_operation_id, NOW + 4)
            .unwrap()
            .state,
        CardOperationState::Failed
    );
}
#[test]
fn invalid_luhn_expiry_and_invalid_cvc_enrollment_are_rejected() {
    for case in 0..3 {
        let s = service();
        let p = s.prepare(add(1, "card-one"), NOW).unwrap();
        let auth = VirtualAuthenticator::generate_with_user_handle(
            &p.webauthn_options
                .registration_user_handle
                .as_ref()
                .unwrap()
                .decode(),
        );
        let mut input = private(&auth, true, false);
        if case == 0 {
            input["card"]["number"] = serde_json::json!("4242424242424241");
        }
        if case == 1 {
            input["card"]["expiry_year"] = serde_json::json!(2020);
        }
        if case == 2 {
            input["card"]["cvc"] = serde_json::json!("12");
        }
        assert!(s.complete(complete(&auth, &p, input, 1), NOW + 1).is_err());
        assert!(s.list().unwrap().is_empty());
    }
}

#[test]
fn stored_cvc_releases_at_checkout_without_retyping() {
    let s = service();
    let p = s.prepare(add(1, "card-one"), NOW).unwrap();
    let auth = VirtualAuthenticator::generate_with_user_handle(
        &p.webauthn_options
            .registration_user_handle
            .as_ref()
            .unwrap()
            .decode(),
    );
    let mut input = private(&auth, true, false);
    input["card"]["cvc"] = serde_json::json!("456");
    s.complete(complete(&auth, &p, input, 1), NOW + 1).unwrap();
    let (p, recipient) = checkout(&s, 2);
    // No CVC passed at checkout time: Signer releases the stored encrypted CVC.
    let result = s
        .complete(
            complete(&auth, &p, private(&auth, false, false), 2),
            NOW + 3,
        )
        .unwrap();
    let released = open_release(&p, &result, recipient);
    assert_eq!(released["number"], "4242424242424242");
    assert_eq!(released["cvc"], "456");
}
#[test]
fn restart_preserves_cards_and_replay_consumption_and_delete_keeps_container() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("cards.sqlite3");
    let s = service();
    s.open_storage(&path).unwrap();
    let auth = enroll(&s);
    let (p, _) = checkout(&s, 2);
    let c = complete(&auth, &p, private(&auth, false, true), 2);
    s.complete(c.clone(), NOW + 3).unwrap();
    drop(s);
    let reopened = service();
    reopened.open_storage(&path).unwrap();
    assert!(reopened.list().unwrap().len() == 1);
    assert!(reopened.complete(c, NOW + 4).is_err());
    let p = reopened
        .prepare(
            request(
                3,
                CardEffect::Delete {
                    card_id: Token::new("card-one").unwrap(),
                },
            ),
            NOW + 4,
        )
        .unwrap();
    reopened
        .complete(
            complete(&auth, &p, private(&auth, false, false), 3),
            NOW + 5,
        )
        .unwrap();
    assert!(reopened.list().unwrap().is_empty());
    let p = reopened.prepare(add(4, "card-two"), NOW + 6).unwrap();
    assert!(p.webauthn_options.registration_user_handle.is_none());
    let bytes = std::fs::read(path).unwrap();
    assert!(!bytes.windows(16).any(|w| w == b"4242424242424242"));
}
#[test]
fn exactly_one_concurrent_release_succeeds() {
    let s = Arc::new(service());
    let auth = enroll(&s);
    let (p, _) = checkout(&s, 2);
    let c = complete(&auth, &p, private(&auth, false, true), 2);
    let barrier = Arc::new(std::sync::Barrier::new(8));
    let handles = (0..8)
        .map(|_| {
            let s = s.clone();
            let c = c.clone();
            let b = barrier.clone();
            std::thread::spawn(move || {
                b.wait();
                s.complete(c, NOW + 3).is_ok()
            })
        })
        .collect::<Vec<_>>();
    assert!(
        handles
            .into_iter()
            .map(|h| h.join().unwrap())
            .filter(|ok| *ok)
            .count()
            == 1
    );
}
#[test]
fn interrupted_storage_write_does_not_mutate_cards_or_reuse_approval() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("cards.sqlite3");
    let s = service();
    s.open_storage(&path).unwrap();
    let auth = enroll(&s);
    let (p, _) = checkout(&s, 2);
    let c = complete(&auth, &p, private(&auth, false, true), 2);
    let blocker = rusqlite::Connection::open(&path).unwrap();
    blocker.execute_batch("BEGIN EXCLUSIVE").unwrap();
    assert!(s.complete(c.clone(), NOW + 3).is_err());
    blocker.execute_batch("ROLLBACK").unwrap();
    assert!(s.list().unwrap().len() == 1);
    // Nothing was consumed, so status stays truthful and the same approval
    // completes once when storage recovers.
    let id = &p.contribution.custody_operation_id;
    assert_eq!(
        s.status(id, NOW + 4).unwrap().state,
        CardOperationState::Prepared
    );
    s.complete(c.clone(), NOW + 4).unwrap();
    assert!(s.complete(c, NOW + 5).is_err());
}

#[test]
fn checkout_cvc_is_returned_once_and_never_retained_across_restart() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("cards.sqlite3");
    let s = service();
    s.open_storage(&path).unwrap();
    let auth = enroll(&s);
    let (p, _) = checkout(&s, 2);
    let id = p.contribution.custody_operation_id.clone();
    let delivered = s
        .complete(complete(&auth, &p, private(&auth, false, true), 2), NOW + 3)
        .unwrap();
    drop(s);
    // The response never arrived and the caller restarted.
    let reopened = service();
    reopened.open_storage(&path).unwrap();
    let status = reopened.status(&id, NOW + 4).unwrap();
    assert_eq!(status.state, CardOperationState::Succeeded);
    let receipt = status.receipt.unwrap();
    assert!(delivered.encrypted_browser_result.is_some());
    assert!(receipt.encrypted_browser_result.is_none());
    assert_eq!(receipt.receipt_digest, delivered.receipt_digest);
    assert_ne!(receipt.signer_signature, delivered.signer_signature);
    let aad = status.output_aad.unwrap();
    assert_eq!(aad.ceremony_id, p.contribution.ceremony_id);
    let db = rusqlite::Connection::open(&path).unwrap();
    let stored: String = db
        .query_row(
            "SELECT result FROM operations WHERE id=?1",
            [id.as_str()],
            |r| r.get(0),
        )
        .unwrap();
    assert!(!stored.contains(
        &serde_json::to_string(delivered.encrypted_browser_result.as_ref().unwrap()).unwrap()
    ));
    // The ciphertext is not kept indefinitely.
    let later = reopened.status(&id, NOW + 3 + 3_600_000).unwrap();
    assert_eq!(later.state, CardOperationState::Succeeded);
    assert!(later.receipt.is_none() && later.output_aad.is_none());
    // Upgrade from a candidate that persisted the original sealed payload.
    db.execute(
        "UPDATE operations SET result=?2 WHERE id=?1",
        rusqlite::params![id.as_str(), serde_json::to_string(&delivered).unwrap()],
    )
    .unwrap();
    drop(reopened);
    let upgraded = service();
    upgraded.open_storage(&path).unwrap();
    let status = upgraded.status(&id, NOW + 5).unwrap();
    assert_eq!(status.state, CardOperationState::Succeeded);
    assert!(status.receipt.is_none() && status.output_aad.is_none());
}

#[test]
fn degraded_audit_refuses_every_card_mutation_and_healthy_ones_are_audited() {
    use bloom_signer::{
        engine::{SignerAuditKeys, SignerEngine},
        registry::BackendRegistry,
    };
    let temp = tempfile::tempdir().unwrap();
    let engine = Arc::new(
        SignerEngine::open(
            temp.path().join("signer.sqlite3"),
            Token::new("broker-app-1").unwrap(),
            SigningKey::from_bytes(&[7; 32]).verifying_key(),
            SigningKey::from_bytes(&[9; 32]).verifying_key(),
            Token::new("signer-revocation-key").unwrap(),
            SigningKey::from_bytes(&[4; 32]),
            SignerAuditKeys {
                current_key_id: Token::new("signer-audit-key").unwrap(),
                current_signing_key: SigningKey::from_bytes(&[14; 32]),
                historical_verifying_keys: Default::default(),
            },
            Arc::new(BackendRegistry::from_compiled(Vec::new()).unwrap()),
        )
        .unwrap(),
    );
    let audit = rusqlite::Connection::open(temp.path().join("signer.sqlite3")).unwrap();
    let events = || -> Vec<String> {
        let mut stmt = audit
            .prepare("SELECT event_type FROM audit_chain WHERE event_type LIKE 'card.%' ORDER BY sequence")
            .unwrap();
        stmt.query_map([], |r| r.get(0))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap()
    };
    let cards_path = temp.path().join("cards.sqlite3");
    let s = service().with_audit(engine.clone());
    s.open_storage(&cards_path).unwrap();
    let auth = enroll(&s);
    let (cancelled, _) = checkout(&s, 3);
    s.cancel(&cancelled.contribution.custody_operation_id, NOW + 3)
        .unwrap();
    let (p, _) = checkout(&s, 2);
    assert_eq!(
        events(),
        [
            "card.prepare",
            "card.consume",
            "card.prepare",
            "card.cancel",
            "card.prepare"
        ]
    );

    engine.latch_audit_degraded();
    let id = p.contribution.custody_operation_id.clone();
    let card_rows = || std::fs::read(&cards_path).unwrap();
    let before = card_rows();
    let degraded = |result: Result<(), ProtocolError>| {
        assert_eq!(
            result.unwrap_err().code,
            ProtocolErrorCode::ServiceUnavailable
        );
    };
    assert!(s.prepare(add(4, "card-two"), NOW + 4).is_err());
    degraded(
        s.complete(complete(&auth, &p, private(&auth, false, true), 2), NOW + 4)
            .map(|_| ()),
    );
    degraded(s.cancel(&id, NOW + 4).map(|_| ()));
    assert_eq!(card_rows(), before);
    assert_eq!(events().len(), 5);
    // Reads and status stay available, and the approval was not consumed.
    assert_eq!(s.list().unwrap().len(), 1);
    assert_eq!(
        s.status(&id, NOW + 4).unwrap().state,
        CardOperationState::Prepared
    );
}
#[test]
fn adding_under_an_existing_id_replaces_that_card() {
    let s = service();
    let auth = enroll(&s);
    let p = s.prepare(add(2, "card-one"), NOW + 2).unwrap();
    let mut input = private(&auth, true, false);
    input["card"]["number"] = serde_json::json!("5555555555554444");
    s.complete(complete(&auth, &p, input, 2), NOW + 3).unwrap();
    let cards = s.list().unwrap();
    assert_eq!(cards.len(), 1);
    assert_eq!(
        (cards[0].brand.as_str(), cards[0].last4.as_str()),
        ("Mastercard", "4444")
    );
}
#[test]
fn sixty_four_records_fit_and_replacing_at_the_cap_is_allowed() {
    let s = service();
    let auth = enroll(&s);
    let mut count = 1;
    let mut save = |op: u8, id: &str| {
        let p = s.prepare(save_record(op, id, id), NOW + 2).unwrap();
        count += 1;
        let result = s.complete(
            complete(&auth, &p, person_input(&auth, "Synthetic"), count),
            NOW + 3,
        );
        if result.is_err() {
            s.cancel(&p.contribution.custody_operation_id, NOW + 3)
                .unwrap();
        }
        result.is_ok()
    };
    for n in 0..64u8 {
        assert!(save(10 + n, &format!("record-{n}")), "record {n}");
    }
    assert!(!save(80, "record-64"));
    assert!(save(81, "record-0"));
    assert_eq!(s.records().unwrap().len(), 64);
}
#[test]
fn checkout_cvc_length_follows_the_saved_card_brand() {
    let s = service();
    let p = s.prepare(add(1, "card-one"), NOW).unwrap();
    let auth = VirtualAuthenticator::generate_with_user_handle(
        &p.webauthn_options
            .registration_user_handle
            .as_ref()
            .unwrap()
            .decode(),
    );
    let mut input = private(&auth, true, false);
    input["card"]["number"] = serde_json::json!("378282246310005");
    s.complete(complete(&auth, &p, input, 1), NOW + 1).unwrap();
    let (p, _) = checkout(&s, 2);
    let mut input = private(&auth, false, true);
    let refused = s
        .complete(complete(&auth, &p, input.clone(), 2), NOW + 3)
        .unwrap_err();
    assert_eq!(refused.message, "invalid CVC");
    let (p, _) = checkout(&s, 3);
    input["cvc"] = serde_json::json!("1234");
    s.complete(complete(&auth, &p, input, 3), NOW + 4).unwrap();
}

#[test]
fn checkout_bundle_releases_card_and_records_and_enforces_check_fill() {
    let cards = service();
    let auth = enroll(&cards);
    let p = cards
        .prepare(save_record(2, "self", "Me"), NOW + 2)
        .unwrap();
    cards
        .complete(
            complete(&auth, &p, person_input(&auth, "SyntheticSelf"), 2),
            NOW + 3,
        )
        .unwrap();
    let p = cards
        .prepare(save_login(3, "shop-login", "https://shop.example"), NOW + 4)
        .unwrap();
    cards
        .complete(complete(&auth, &p, login_input(&auth), 3), NOW + 5)
        .unwrap();

    let bundle_effect = |record_ids: Vec<&str>, shop_origin: &str, recipient: &HpkeRecipient| {
        CardEffect::CheckoutBundle {
            card_id: Token::new("card-one").unwrap(),
            record_ids: record_ids
                .into_iter()
                .map(|id| Token::new(id).unwrap())
                .collect(),
            shop_origin: shop_origin.into(),
            max_total_minor: Some(12_500),
            currency: Some("USD".into()),
            recipient_key: recipient.public_key().clone(),
            agent_description: "Book flight".into(),
        }
    };

    // Login refused via check_fill for another site and for its own site (agent_visible=true).
    let recipient = HpkeRecipient::generate();
    let other_site = cards
        .prepare(
            request(
                4,
                bundle_effect(vec!["shop-login"], "https://other.example", &recipient),
            ),
            NOW + 6,
        )
        .unwrap_err();
    assert_eq!(other_site.message, "record is saved for another site");

    let same_site = cards
        .prepare(
            request(
                5,
                bundle_effect(vec!["shop-login"], "https://shop.example", &recipient),
            ),
            NOW + 6,
        )
        .unwrap_err();
    assert_eq!(
        same_site.message,
        "this record cannot be shown to the agent"
    );

    // Non-https shop_origin is refused.
    assert!(
        cards
            .prepare(
                request(
                    6,
                    bundle_effect(vec!["self"], "http://shop.example", &recipient),
                ),
                NOW + 6,
            )
            .is_err()
    );

    // Happy path: person record + card released in one ceremony.
    let recipient = HpkeRecipient::generate();
    let p = cards
        .prepare(
            request(
                7,
                bundle_effect(vec!["self"], "https://shop.example", &recipient),
            ),
            NOW + 7,
        )
        .unwrap();
    let result = cards
        .complete(complete(&auth, &p, private(&auth, false, true), 4), NOW + 8)
        .unwrap();
    let released = open_release(&p, &result, recipient);
    assert_eq!(released["card"]["cvc"], "123");
    assert_eq!(released["records"]["self"]["given_name"], "SyntheticSelf");
    assert_eq!(released["records"]["self"]["postal_code"], "X1Y2Z3");
    let status = cards
        .status(&p.contribution.custody_operation_id, NOW + 9)
        .unwrap();
    assert!(status.receipt.unwrap().encrypted_browser_result.is_none());

    // Missing record is refused.
    let recipient = HpkeRecipient::generate();
    assert_eq!(
        cards
            .prepare(
                request(
                    8,
                    bundle_effect(vec!["missing"], "https://shop.example", &recipient),
                ),
                NOW + 10,
            )
            .unwrap_err()
            .code,
        ProtocolErrorCode::ApprovalNotFound
    );

    // An active checkout bundle blocks replacing a bundled record until finished or cancelled.
    let recipient = HpkeRecipient::generate();
    let p = cards
        .prepare(
            request(
                9,
                bundle_effect(vec!["self"], "https://shop.example", &recipient),
            ),
            NOW + 10,
        )
        .unwrap();
    assert_eq!(
        cards
            .prepare(save_login(10, "self", "https://shop.example"), NOW + 11)
            .unwrap_err()
            .code,
        ProtocolErrorCode::OperationIdConflict
    );
    cards
        .cancel(&p.contribution.custody_operation_id, NOW + 12)
        .unwrap();
}

#[test]
fn checkout_bundle_validates_cvc_item_record_ids_and_cap() {
    let cards = service();
    let auth = enroll(&cards);
    // Save an item record.
    let p = cards
        .prepare(
            request(
                2,
                CardEffect::SaveRecord {
                    record_id: Token::new("tax-id").unwrap(),
                    record_kind: RecordKind::Item,
                    label: "Tax ID".into(),
                    origin: None,
                },
            ),
            NOW + 2,
        )
        .unwrap();
    let mut item_in = private(&auth, false, false);
    item_in["record"] = serde_json::json!({"value": "20-30405060-7"});
    cards
        .complete(complete(&auth, &p, item_in, 2), NOW + 3)
        .unwrap();

    let make_bundle = |record_ids: Vec<&str>, max_total_minor: u64, recipient: &HpkeRecipient| {
        CardEffect::CheckoutBundle {
            card_id: Token::new("card-one").unwrap(),
            record_ids: record_ids
                .into_iter()
                .map(|id| Token::new(id).unwrap())
                .collect(),
            shop_origin: "https://shop.example".into(),
            max_total_minor: Some(max_total_minor),
            currency: Some("USD".into()),
            recipient_key: recipient.public_key().clone(),
            agent_description: "Order".into(),
        }
    };

    // Duplicate record IDs refused.
    let recipient = HpkeRecipient::generate();
    assert!(
        cards
            .prepare(
                request(3, make_bundle(vec!["tax-id", "tax-id"], 1000, &recipient)),
                NOW + 4,
            )
            .is_err()
    );

    // More than 8 records refused.
    assert!(
        cards
            .prepare(
                request(
                    4,
                    make_bundle(
                        vec!["r1", "r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9"],
                        1000,
                        &recipient,
                    ),
                ),
                NOW + 4,
            )
            .is_err()
    );

    // Zero cap refused.
    assert!(
        cards
            .prepare(
                request(5, make_bundle(vec!["tax-id"], 0, &recipient)),
                NOW + 4,
            )
            .is_err()
    );

    // Missing CVC refused at complete.
    let p = cards
        .prepare(
            request(6, make_bundle(vec!["tax-id"], 1000, &recipient)),
            NOW + 5,
        )
        .unwrap();
    let err = cards
        .complete(
            complete(&auth, &p, private(&auth, false, false), 3),
            NOW + 6,
        )
        .unwrap_err();
    assert_eq!(err.message, "CVC required");

    // Item record released with card when CVC is provided.
    let recipient = HpkeRecipient::generate();
    let p = cards
        .prepare(
            request(7, make_bundle(vec!["tax-id"], 1000, &recipient)),
            NOW + 7,
        )
        .unwrap();
    let result = cards
        .complete(complete(&auth, &p, private(&auth, false, true), 4), NOW + 8)
        .unwrap();
    let released = open_release(&p, &result, recipient);
    assert_eq!(released["card"]["cvc"], "123");
    assert_eq!(released["records"]["tax-id"]["value"], "20-30405060-7");
}
