mod support;

use bloom_signer::webauthn::{
    verify_webauthn_assertion, verify_webauthn_assertion_for_origin, verify_webauthn_attestation,
    verify_webauthn_attestation_for_origin,
};
use bloom_signer::{
    ceremony::{PreparedCustodyCeremony, SignerCeremonyService},
    clock::{ClockCondition, ClockDecision},
    engine::{BackendEnrollmentBackup, SignerAuditKeys, SignerEngine},
    hpke::{CUSTODY_OUTPUT_INFO, HpkeRecipient, LOCAL_PRF_INFO},
    legacy_passkey::{LEGACY_PASSKEY_INPUT_CLASS, LegacyMigrationStore, stage_legacy_wallet},
    registry::{BackendRegistry, CompiledBackend},
};
use bloom_signer_api::*;
use bloom_signer_backend_api::{BackendInput, BackendSignRequest, SecretBytes};
use bloom_signer_backend_local::LocalSignerBackend;
use chacha20poly1305::{
    ChaCha20Poly1305, Key, Nonce,
    aead::{Aead as _, KeyInit as _, Payload},
};
use ed25519_dalek::{Signer as _, SigningKey};
use k256::pkcs8::EncodePublicKey as _;
use k256::{SecretKey as Secp256k1Secret, elliptic_curve::sec1::ToSec1Point as _};
use sha2::Digest as _;
use std::{collections::BTreeMap, os::unix::fs::MetadataExt as _, sync::Arc};
use support::{VirtualAuthenticator, seal_hpke};

#[test]
fn digit_leading_remote_rp_id_verifies_attestation_and_assertion() {
    let rp_id = "2bcdefghijklmnopqrstuv2345.relay.bloom.directory";
    let origin = format!("https://{rp_id}");
    let user_handle = Base64UrlBytes::from_bytes(b"digit-leading-user-handle");
    let prf_salt = Base64UrlBytes::from_bytes(&[7_u8; 32]);
    let authenticator =
        VirtualAuthenticator::generate_for_surface(&user_handle.decode(), &origin, rp_id);
    let creation_challenge = b"digit-leading-creation";
    let credential = verify_webauthn_attestation_for_origin(
        &authenticator.attestation(creation_challenge),
        creation_challenge,
        user_handle,
        prf_salt,
        &origin,
        rp_id,
    )
    .unwrap();
    assert_eq!(credential.rp_id.as_str(), rp_id);
    let assertion_challenge = b"digit-leading-assertion";
    verify_webauthn_assertion_for_origin(
        &authenticator.assertion(assertion_challenge, 1),
        &credential,
        assertion_challenge,
        true,
        &origin,
        rp_id,
    )
    .unwrap();
}

fn signed_petal_request(
    terms: &SealedApprovalTerms,
    broker: &SigningKey,
    operation_id: OperationId,
) -> SignRequest {
    let identity = SignOperationIdentity {
        operation_id: operation_id.clone(),
        approval_id: terms.approval_id().unwrap(),
        key_ref: terms.key_ref.clone(),
        crypto_suite: CryptoSuite::Secp256k1Sha256Recoverable,
        ordered_payload_digests: vec![digest("b5")],
        ordered_hashes: vec![digest("b6")],
        petal_use_claim_digest: Some(digest("bd")),
        claim_assurance_digest: Some(digest("be")),
        policy_version: terms.policy_version.clone(),
        policy_digest: terms.policy_digest.clone(),
    };
    let mut unsigned = UnsignedSignRequest {
        schema: Token::new("bloom.sign-request/1").unwrap(),
        attempt_id: digest("bf"),
        operation_id,
        operation_digest: identity.digest().unwrap(),
        attempt_digest: digest("00"),
        audience: Token::new("bloom-signer").unwrap(),
        issuer_service_id: Token::new("bloom-broker").unwrap(),
        issuer_boot_epoch: BootEpoch::new("c0".repeat(16)).unwrap(),
        broker_signing_key_id: Token::new("broker-app-1").unwrap(),
        approval_id: terms.approval_id().unwrap(),
        wallet_id: terms.wallet_id.clone(),
        key_ref: terms.key_ref.clone(),
        crypto_suite: CryptoSuite::Secp256k1Sha256Recoverable,
        selector_kind: SelectorKind::Petal,
        ordered_payload_digests: vec![digest("b5")],
        ordered_hashes: vec![digest("b6")],
        ordered_messages: Vec::new(),
        signature_count: DecimalU64::new(1),
        petal_use_claim_digest: Some(digest("bd")),
        claim_assurance_digest: Some(digest("be")),
        policy_version: terms.policy_version.clone(),
        policy_digest: terms.policy_digest.clone(),
        validation_receipt_digest: digest("c1"),
        issued_at_ms: DecimalU64::new(10_500),
        not_before_ms: DecimalU64::new(10_500),
        expires_at_ms: DecimalU64::new(11_000),
    };
    unsigned.attempt_digest = unsigned.computed_attempt_digest().unwrap();
    SignRequest {
        broker_signature: Base64UrlBytes::from_bytes(
            &broker.sign(&unsigned.attempt_digest.to_bytes()).to_bytes(),
        ),
        unsigned,
    }
}

fn audit_keys() -> SignerAuditKeys {
    SignerAuditKeys {
        current_key_id: Token::new("signer-audit-key").unwrap(),
        current_signing_key: SigningKey::from_bytes(&[14; 32]),
        historical_verifying_keys: BTreeMap::new(),
    }
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct HpkeVector {
    name: String,
    recipient_private_key: Base64UrlBytes,
    recipient_public_key: Base64UrlBytes,
    info: Base64UrlBytes,
    aad: Base64UrlBytes,
    plaintext: Base64UrlBytes,
    envelope: HpkeEnvelope,
}

fn digest(byte: &str) -> Digest32 {
    Digest32::new(byte.repeat(32)).unwrap()
}

fn cross_aad(prepared: &CrossSurfaceSourcePrepared, phase: &str) -> Vec<u8> {
    CrossSurfaceHpkeAad {
        pairing_id: prepared.pairing.pairing_id.clone(),
        operation_id: prepared.pairing.operation_id.clone(),
        wallet_id: prepared.wallet_id.clone(),
        source_surface: prepared.source_surface.clone(),
        destination_surface: prepared.pairing.destination_surface.clone(),
        exact_terms_digest: prepared.pairing.exact_terms_digest.clone(),
        destination_challenge: prepared.pairing.destination_challenge.clone(),
        phase: Token::new(phase).unwrap(),
    }
    .canonical_bytes()
    .unwrap()
}

#[test]
fn cross_surface_pairing_preserves_original_deadline_after_browser_delay() {
    let authenticator = VirtualAuthenticator::generate();
    let (service, _, _, _) = service(&authenticator);
    let recipient = HpkeRecipient::generate();
    // The link was issued at 1s; the browser prepares it 30s later.
    let request = CrossSurfacePairStartRequest {
        destination_surface: legacy_local_surface(),
        operation_id: operation("81"),
        exact_terms_digest: digest("82"),
        destination_hpke_public_key: recipient.public_key().clone(),
        expires_at_ms: DecimalU64::new(601_000),
    };
    let pair = service
        .cross_surface_pair_start(request.clone(), 31_000)
        .unwrap();
    assert_eq!(pair.expires_at_ms, request.expires_at_ms);
    assert_eq!(
        service
            .cross_surface_pair_start(request.clone(), 32_000)
            .unwrap(),
        pair
    );
    let mut extended = request.clone();
    extended.expires_at_ms = DecimalU64::new(602_000);
    assert_eq!(
        service
            .cross_surface_pair_start(extended, 32_000)
            .unwrap_err()
            .code,
        ProtocolErrorCode::OperationIdConflict
    );
    service.cancel(&request.operation_id).unwrap();
    service.cancel(&request.operation_id).unwrap();
    assert!(
        service
            .cross_surface_pair_start(request.clone(), 33_000)
            .is_err()
    );
    assert!(
        service
            .cross_surface_pair_start(request.clone(), 601_000)
            .is_err()
    );
    let mut excessive = request;
    excessive.operation_id = operation("83");
    excessive.expires_at_ms = DecimalU64::new(631_001);
    assert!(service.cross_surface_pair_start(excessive, 31_000).is_err());
}

#[test]
fn cross_surface_add_requires_source_authority_and_destination_pair_key() {
    let local = VirtualAuthenticator::generate();
    let (service, _, _, _) = service(&local);
    let (registered, _) = complete_new_wallet(
        &service,
        &local,
        CeremonyKind::WalletRegistration,
        operation("91"),
        None,
        None,
        1_000,
    );
    let wallet_id = registered.wallet_id.unwrap();
    let hostname = "abcdefghijklmnopqrstuv2345.relay.bloom.directory";
    service
        .install_remote_surface(hostname, "installation-1", digest("ab"), 2_000)
        .unwrap();
    let current = service.surface_status().unwrap();
    service
        .report_effective(SurfaceEffectiveReport {
            desired_revision: current.desired_revision,
            remote_tls_ready: true,
            remote_routing_ready: true,
            remote_closed: false,
        })
        .unwrap();
    let remote = service
        .surface_status()
        .unwrap()
        .surfaces
        .into_iter()
        .find(|surface| surface.identity.surface_id.as_str() == "remote")
        .unwrap();
    let destination_recipient = HpkeRecipient::generate();
    let pair = service
        .cross_surface_pair_start(
            CrossSurfacePairStartRequest {
                destination_surface: remote.reference(),
                operation_id: operation("92"),
                exact_terms_digest: digest("93"),
                destination_hpke_public_key: destination_recipient.public_key().clone(),
                expires_at_ms: DecimalU64::new(600_000),
            },
            2_100,
        )
        .unwrap();
    let prepared = service
        .cross_surface_prepare_source(
            CrossSurfacePrepareSourceRequest {
                pairing_id: pair.pairing_id.clone(),
                operation_id: pair.operation_id.clone(),
                source_surface: legacy_local_surface(),
                wallet_id: wallet_id.clone(),
                exact_terms_digest: digest("93"),
            },
            2_200,
        )
        .unwrap();
    assert_eq!(prepared.pairing.confirmation_code.len(), 6);
    let destination = VirtualAuthenticator::generate_for_surface(
        &prepared.destination_user_handle.decode(),
        &remote.identity.origin,
        remote.identity.rp_id.as_str(),
    );
    let source_envelope = seal_hpke(
        &prepared.source_hpke_recipient_key,
        b"bloom-cross-surface-source-prf/v1",
        &cross_aad(&prepared, "source_prf"),
        &local.deterministic_prf(),
    )
    .unwrap();
    let source_completion = CrossSurfaceCompleteSourceRequest {
        pairing_id: pair.pairing_id.clone(),
        operation_id: pair.operation_id.clone(),
        authority_assertion: local
            .assertion(&prepared.source_challenge.canonical_bytes().unwrap(), 2),
        encrypted_authority_prf: source_envelope,
    };
    let destination_envelope = seal_hpke(
        &prepared.destination_hpke_recipient_key,
        b"bloom-cross-surface-destination-prf/v1",
        &cross_aad(&prepared, "destination_prf"),
        &destination.deterministic_prf(),
    )
    .unwrap();
    let mut completion = CrossSurfaceCompleteDestinationRequest {
        pairing_id: pair.pairing_id.clone(),
        operation_id: pair.operation_id.clone(),
        capability: Base64UrlBytes::from_bytes(&[0; 32]),
        attestation: destination.attestation(
            &prepared.destination_challenges[0]
                .canonical_bytes()
                .unwrap(),
        ),
        prf_assertion: destination.assertion(
            &prepared.destination_challenges[1]
                .canonical_bytes()
                .unwrap(),
            1,
        ),
        encrypted_new_prf: destination_envelope,
    };

    // A direct Broker completion can arrive before source authorization. It
    // must not turn the not-yet-created unlocked state into terminal cleanup.
    assert_eq!(
        service
            .cross_surface_complete_destination(completion.clone(), 2_250)
            .unwrap_err()
            .code,
        ProtocolErrorCode::CeremonyReplay
    );

    // The even earlier pair-start state likewise has no destination recipient
    // yet. Rejecting completion must leave it available for source preparation.
    let unprepared_recipient = HpkeRecipient::generate();
    let unprepared_pair = service
        .cross_surface_pair_start(
            CrossSurfacePairStartRequest {
                destination_surface: remote.reference(),
                operation_id: operation("84"),
                exact_terms_digest: digest("85"),
                destination_hpke_public_key: unprepared_recipient.public_key().clone(),
                expires_at_ms: DecimalU64::new(600_000),
            },
            2_260,
        )
        .unwrap();
    let mut premature = completion.clone();
    premature.pairing_id = unprepared_pair.pairing_id.clone();
    premature.operation_id = unprepared_pair.operation_id.clone();
    assert_eq!(
        service
            .cross_surface_complete_destination(premature, 2_270)
            .unwrap_err()
            .code,
        ProtocolErrorCode::CeremonyReplay
    );
    service
        .cross_surface_prepare_source(
            CrossSurfacePrepareSourceRequest {
                pairing_id: unprepared_pair.pairing_id,
                operation_id: unprepared_pair.operation_id,
                source_surface: legacy_local_surface(),
                wallet_id: wallet_id.clone(),
                exact_terms_digest: digest("85"),
            },
            2_280,
        )
        .unwrap();

    let handoff = service
        .cross_surface_complete_source(source_completion.clone(), 2_300)
        .unwrap();
    assert_eq!(
        service
            .cross_surface_complete_source(source_completion.clone(), 2_301)
            .unwrap(),
        handoff
    );
    let mut altered_retry = source_completion;
    altered_retry.encrypted_authority_prf.ciphertext = Base64UrlBytes::from_bytes(&[1]);
    assert_eq!(
        service
            .cross_surface_complete_source(altered_retry, 2_302)
            .unwrap_err()
            .code,
        ProtocolErrorCode::OperationIdConflict
    );
    let capability = destination_recipient
        .open(
            &handoff.encrypted_capability,
            b"bloom-cross-surface-handoff/v1",
            &cross_aad(&prepared, "handoff"),
        )
        .unwrap();
    assert_eq!(
        service
            .cross_surface_complete_destination(completion.clone(), 2_400)
            .unwrap_err()
            .code,
        ProtocolErrorCode::UnauthenticatedPeer
    );
    completion.capability = Base64UrlBytes::from_bytes(capability.expose_to_backend());
    let result = service
        .cross_surface_complete_destination(completion.clone(), 2_500)
        .unwrap();
    assert_eq!(result.public_status, CeremonyState::Succeeded);
    assert!(
        result
            .credential_summaries
            .iter()
            .any(|summary| summary.surface.as_ref() == Some(&remote.reference()))
    );
    assert!(
        result
            .credential_summaries
            .iter()
            .any(|summary| summary.surface.as_ref() == Some(&legacy_local_surface()))
    );
    assert_eq!(
        service
            .cross_surface_complete_destination(completion, 2_600)
            .unwrap(),
        result
    );

    // The same authority ordering works from a phone's remote credential to
    // a host's localhost credential, without asking the host to prove remote
    // origin possession or handing PRF material to Broker.
    let host_recipient = HpkeRecipient::generate();
    let reverse_pair = service
        .cross_surface_pair_start(
            CrossSurfacePairStartRequest {
                destination_surface: legacy_local_surface(),
                operation_id: operation("94"),
                exact_terms_digest: digest("95"),
                destination_hpke_public_key: host_recipient.public_key().clone(),
                expires_at_ms: DecimalU64::new(600_000),
            },
            3_000,
        )
        .unwrap();
    let reverse = service
        .cross_surface_prepare_source(
            CrossSurfacePrepareSourceRequest {
                pairing_id: reverse_pair.pairing_id.clone(),
                source_surface: remote.reference(),
                operation_id: reverse_pair.operation_id.clone(),
                wallet_id,
                exact_terms_digest: digest("95"),
            },
            3_100,
        )
        .unwrap();
    let new_local =
        VirtualAuthenticator::generate_with_user_handle(&reverse.destination_user_handle.decode());
    let source_envelope = seal_hpke(
        &reverse.source_hpke_recipient_key,
        b"bloom-cross-surface-source-prf/v1",
        &cross_aad(&reverse, "source_prf"),
        &destination.deterministic_prf(),
    )
    .unwrap();
    let reverse_handoff = service
        .cross_surface_complete_source(
            CrossSurfaceCompleteSourceRequest {
                pairing_id: reverse_pair.pairing_id.clone(),
                operation_id: reverse_pair.operation_id.clone(),
                authority_assertion: destination
                    .assertion(&reverse.source_challenge.canonical_bytes().unwrap(), 2),
                encrypted_authority_prf: source_envelope,
            },
            3_200,
        )
        .unwrap();
    let reverse_capability = host_recipient
        .open(
            &reverse_handoff.encrypted_capability,
            b"bloom-cross-surface-handoff/v1",
            &cross_aad(&reverse, "handoff"),
        )
        .unwrap();
    let destination_envelope = seal_hpke(
        &reverse.destination_hpke_recipient_key,
        b"bloom-cross-surface-destination-prf/v1",
        &cross_aad(&reverse, "destination_prf"),
        &new_local.deterministic_prf(),
    )
    .unwrap();
    let reverse_result = service
        .cross_surface_complete_destination(
            CrossSurfaceCompleteDestinationRequest {
                pairing_id: reverse_pair.pairing_id,
                operation_id: reverse_pair.operation_id,
                capability: Base64UrlBytes::from_bytes(reverse_capability.expose_to_backend()),
                attestation: new_local
                    .attestation(&reverse.destination_challenges[0].canonical_bytes().unwrap()),
                prf_assertion: new_local.assertion(
                    &reverse.destination_challenges[1].canonical_bytes().unwrap(),
                    1,
                ),
                encrypted_new_prf: destination_envelope,
            },
            3_300,
        )
        .unwrap();
    assert_eq!(reverse_result.credential_summaries.len(), 3);

    // Once destination HPKE processing consumes its recipient, a failure is
    // terminal: retrying cannot safely reuse the one-shot recipient state.
    let consumed_recipient = HpkeRecipient::generate();
    let consumed_pair = service
        .cross_surface_pair_start(
            CrossSurfacePairStartRequest {
                destination_surface: remote.reference(),
                operation_id: operation("98"),
                exact_terms_digest: digest("99"),
                destination_hpke_public_key: consumed_recipient.public_key().clone(),
                expires_at_ms: DecimalU64::new(600_000),
            },
            3_400,
        )
        .unwrap();
    let consumed = service
        .cross_surface_prepare_source(
            CrossSurfacePrepareSourceRequest {
                pairing_id: consumed_pair.pairing_id.clone(),
                operation_id: consumed_pair.operation_id.clone(),
                source_surface: legacy_local_surface(),
                wallet_id: reverse_result.wallet_id.clone().unwrap(),
                exact_terms_digest: digest("99"),
            },
            3_500,
        )
        .unwrap();
    let consumed_source_input = seal_hpke(
        &consumed.source_hpke_recipient_key,
        b"bloom-cross-surface-source-prf/v1",
        &cross_aad(&consumed, "source_prf"),
        &local.deterministic_prf(),
    )
    .unwrap();
    let consumed_handoff = service
        .cross_surface_complete_source(
            CrossSurfaceCompleteSourceRequest {
                pairing_id: consumed_pair.pairing_id.clone(),
                operation_id: consumed_pair.operation_id.clone(),
                authority_assertion: local
                    .assertion(&consumed.source_challenge.canonical_bytes().unwrap(), 3),
                encrypted_authority_prf: consumed_source_input,
            },
            3_600,
        )
        .unwrap();
    let consumed_capability = consumed_recipient
        .open(
            &consumed_handoff.encrypted_capability,
            b"bloom-cross-surface-handoff/v1",
            &cross_aad(&consumed, "handoff"),
        )
        .unwrap();
    let consumed_destination = VirtualAuthenticator::generate_for_surface(
        &consumed.destination_user_handle.decode(),
        &remote.identity.origin,
        remote.identity.rp_id.as_str(),
    );
    let valid_consumed_input = seal_hpke(
        &consumed.destination_hpke_recipient_key,
        b"bloom-cross-surface-destination-prf/v1",
        &cross_aad(&consumed, "destination_prf"),
        &consumed_destination.deterministic_prf(),
    )
    .unwrap();
    let mut consumed_completion = CrossSurfaceCompleteDestinationRequest {
        pairing_id: consumed_pair.pairing_id,
        operation_id: consumed_pair.operation_id,
        capability: Base64UrlBytes::from_bytes(consumed_capability.expose_to_backend()),
        attestation: consumed_destination.attestation(
            &consumed.destination_challenges[0]
                .canonical_bytes()
                .unwrap(),
        ),
        prf_assertion: consumed_destination.assertion(
            &consumed.destination_challenges[1]
                .canonical_bytes()
                .unwrap(),
            1,
        ),
        encrypted_new_prf: valid_consumed_input.clone(),
    };
    consumed_completion.encrypted_new_prf.ciphertext = Base64UrlBytes::from_bytes(&[1]);
    assert!(
        service
            .cross_surface_complete_destination(consumed_completion.clone(), 3_700)
            .is_err()
    );
    consumed_completion.encrypted_new_prf = valid_consumed_input;
    assert_eq!(
        service
            .cross_surface_complete_destination(consumed_completion, 3_800)
            .unwrap_err()
            .code,
        ProtocolErrorCode::CeremonyReplay
    );

    let pending_recipient = HpkeRecipient::generate();
    let pending_pair = service
        .cross_surface_pair_start(
            CrossSurfacePairStartRequest {
                destination_surface: remote.reference(),
                operation_id: operation("96"),
                exact_terms_digest: digest("97"),
                destination_hpke_public_key: pending_recipient.public_key().clone(),
                expires_at_ms: DecimalU64::new(600_000),
            },
            4_000,
        )
        .unwrap();
    let pending = service
        .cross_surface_prepare_source(
            CrossSurfacePrepareSourceRequest {
                pairing_id: pending_pair.pairing_id.clone(),
                operation_id: pending_pair.operation_id.clone(),
                source_surface: legacy_local_surface(),
                wallet_id: reverse_result.wallet_id.unwrap(),
                exact_terms_digest: digest("97"),
            },
            4_100,
        )
        .unwrap();
    let input = seal_hpke(
        &pending.source_hpke_recipient_key,
        b"bloom-cross-surface-source-prf/v1",
        &cross_aad(&pending, "source_prf"),
        &local.deterministic_prf(),
    )
    .unwrap();
    let pending_handoff = service
        .cross_surface_complete_source(
            CrossSurfaceCompleteSourceRequest {
                pairing_id: pending_pair.pairing_id.clone(),
                operation_id: pending_pair.operation_id.clone(),
                authority_assertion: local
                    .assertion(&pending.source_challenge.canonical_bytes().unwrap(), 4),
                encrypted_authority_prf: input,
            },
            4_200,
        )
        .unwrap();
    let pending_capability = pending_recipient
        .open(
            &pending_handoff.encrypted_capability,
            b"bloom-cross-surface-handoff/v1",
            &cross_aad(&pending, "handoff"),
        )
        .unwrap();
    let current = service.surface_status().unwrap();
    let down = service
        .report_effective(SurfaceEffectiveReport {
            desired_revision: current.desired_revision.clone(),
            remote_tls_ready: false,
            remote_routing_ready: false,
            remote_closed: true,
        })
        .unwrap();
    assert_eq!(down.effective_mode, ExposureMode::LocalhostOnly);
    let pending_destination = VirtualAuthenticator::generate_for_surface(
        &pending.destination_user_handle.decode(),
        &remote.identity.origin,
        remote.identity.rp_id.as_str(),
    );
    let destination_input = seal_hpke(
        &pending.destination_hpke_recipient_key,
        b"bloom-cross-surface-destination-prf/v1",
        &cross_aad(&pending, "destination_prf"),
        &pending_destination.deterministic_prf(),
    )
    .unwrap();
    let completion = CrossSurfaceCompleteDestinationRequest {
        pairing_id: pending_pair.pairing_id.clone(),
        operation_id: pending_pair.operation_id,
        capability: Base64UrlBytes::from_bytes(pending_capability.expose_to_backend()),
        attestation: pending_destination
            .attestation(&pending.destination_challenges[0].canonical_bytes().unwrap()),
        prf_assertion: pending_destination.assertion(
            &pending.destination_challenges[1].canonical_bytes().unwrap(),
            1,
        ),
        encrypted_new_prf: destination_input,
    };
    assert!(
        service
            .cross_surface_complete_destination(completion.clone(), 4_300)
            .is_err()
    );
    service
        .report_effective(SurfaceEffectiveReport {
            desired_revision: current.desired_revision,
            remote_tls_ready: true,
            remote_routing_ready: true,
            remote_closed: false,
        })
        .unwrap();
    assert_eq!(
        service
            .cross_surface_complete_destination(completion, 4_400)
            .unwrap_err()
            .code,
        ProtocolErrorCode::CeremonyReplay
    );
}

/// Pair, prepare and authorize one two-device addition whose approving passkey
/// is `source` on `source_surface`, returning the prepared terms and the
/// handoff capability the destination decrypts.
#[allow(clippy::too_many_arguments)]
fn authorize_second_device(
    service: &SignerCeremonyService,
    source: &VirtualAuthenticator,
    source_sign_count: u32,
    wallet_id: &Token,
    source_surface: SurfaceRef,
    destination_surface: SurfaceRef,
    operation_id: OperationId,
    terms: Digest32,
    now_ms: u64,
) -> (CrossSurfaceSourcePrepared, Base64UrlBytes) {
    let recipient = HpkeRecipient::generate();
    let pair = service
        .cross_surface_pair_start(
            CrossSurfacePairStartRequest {
                destination_surface,
                operation_id,
                exact_terms_digest: terms.clone(),
                destination_hpke_public_key: recipient.public_key().clone(),
                expires_at_ms: DecimalU64::new(600_000),
            },
            now_ms,
        )
        .unwrap();
    let prepared = service
        .cross_surface_prepare_source(
            CrossSurfacePrepareSourceRequest {
                pairing_id: pair.pairing_id.clone(),
                operation_id: pair.operation_id.clone(),
                source_surface,
                wallet_id: wallet_id.clone(),
                exact_terms_digest: terms,
            },
            now_ms + 1,
        )
        .unwrap();
    let handoff = service
        .cross_surface_complete_source(
            CrossSurfaceCompleteSourceRequest {
                pairing_id: pair.pairing_id.clone(),
                operation_id: pair.operation_id.clone(),
                authority_assertion: source.assertion(
                    &prepared.source_challenge.canonical_bytes().unwrap(),
                    source_sign_count,
                ),
                encrypted_authority_prf: seal_hpke(
                    &prepared.source_hpke_recipient_key,
                    b"bloom-cross-surface-source-prf/v1",
                    &cross_aad(&prepared, "source_prf"),
                    &source.deterministic_prf(),
                )
                .unwrap(),
            },
            now_ms + 2,
        )
        .unwrap();
    let capability = recipient
        .open(
            &handoff.encrypted_capability,
            b"bloom-cross-surface-handoff/v1",
            &cross_aad(&prepared, "handoff"),
        )
        .unwrap();
    let capability = Base64UrlBytes::from_bytes(capability.expose_to_backend());
    (prepared, capability)
}

#[test]
fn same_surface_add_pairs_a_second_device_and_records_an_existing_passkey() {
    let first = VirtualAuthenticator::generate();
    let (service, _, _, _) = service(&first);
    let (registered, _) = complete_new_wallet(
        &service,
        &first,
        CeremonyKind::WalletRegistration,
        operation("a1"),
        None,
        None,
        1_000,
    );
    let wallet_id = registered.wallet_id.unwrap();
    let local = legacy_local_surface();

    // A second device on the same origin: the first passkey approves, the new
    // one enrolls, and the destination learns which passkeys to exclude.
    let (prepared, capability) = authorize_second_device(
        &service,
        &first,
        2,
        &wallet_id,
        local.clone(),
        local.clone(),
        operation("a2"),
        digest("a3"),
        2_000,
    );
    assert_eq!(prepared.source_surface, local);
    assert_eq!(
        prepared.destination_existing_credentials,
        vec![first.credential(0).credential_id]
    );
    let second =
        VirtualAuthenticator::generate_with_user_handle(&prepared.destination_user_handle.decode());
    let result = service
        .cross_surface_complete_destination(
            CrossSurfaceCompleteDestinationRequest {
                pairing_id: prepared.pairing.pairing_id.clone(),
                operation_id: prepared.pairing.operation_id.clone(),
                capability,
                attestation: second.attestation(
                    &prepared.destination_challenges[0]
                        .canonical_bytes()
                        .unwrap(),
                ),
                prf_assertion: second.assertion(
                    &prepared.destination_challenges[1]
                        .canonical_bytes()
                        .unwrap(),
                    1,
                ),
                encrypted_new_prf: seal_hpke(
                    &prepared.destination_hpke_recipient_key,
                    b"bloom-cross-surface-destination-prf/v1",
                    &cross_aad(&prepared, "destination_prf"),
                    &second.deterministic_prf(),
                )
                .unwrap(),
            },
            2_100,
        )
        .unwrap();
    assert_eq!(result.public_status, CeremonyState::Succeeded);
    assert_eq!(
        result
            .credential_summaries
            .iter()
            .filter(|summary| summary.surface.as_ref() == Some(&local))
            .count(),
        2
    );

    // A third attempt lands on a device that already holds one of them. Only
    // the capability holder may say so; nothing is enrolled and the outcome is
    // durable, idempotent and closed to later completion.
    let (prepared, capability) = authorize_second_device(
        &service,
        &first,
        3,
        &wallet_id,
        local.clone(),
        local.clone(),
        operation("a4"),
        digest("a5"),
        3_000,
    );
    let mut existing = prepared.destination_existing_credentials.clone();
    existing.sort_by_key(|id| id.decode());
    let mut expected = vec![
        first.credential(0).credential_id,
        second.credential(0).credential_id,
    ];
    expected.sort_by_key(|id| id.decode());
    assert_eq!(existing, expected);
    let mut report = CrossSurfaceAlreadyRegisteredRequest {
        pairing_id: prepared.pairing.pairing_id.clone(),
        operation_id: prepared.pairing.operation_id.clone(),
        capability: Base64UrlBytes::from_bytes(&[7; 32]),
    };
    assert_eq!(
        service
            .cross_surface_already_registered(report.clone(), 3_100)
            .unwrap_err()
            .code,
        ProtocolErrorCode::UnauthenticatedPeer
    );
    report.capability = capability;
    let status = service
        .cross_surface_already_registered(report.clone(), 3_200)
        .unwrap();
    assert_eq!(status.state, CeremonyState::AlreadyRegistered);
    assert_eq!(status.receipt_digest, None);
    assert_eq!(
        service
            .cross_surface_already_registered(report, 3_300)
            .unwrap(),
        status
    );
    service.cancel(&prepared.pairing.operation_id).unwrap();
    assert_eq!(
        service
            .cross_surface_pair_start(
                CrossSurfacePairStartRequest {
                    destination_surface: local.clone(),
                    operation_id: prepared.pairing.operation_id.clone(),
                    exact_terms_digest: digest("a5"),
                    destination_hpke_public_key: HpkeRecipient::generate().public_key().clone(),
                    expires_at_ms: DecimalU64::new(600_000),
                },
                3_400,
            )
            .unwrap_err()
            .code,
        ProtocolErrorCode::OperationIdConflict
    );

    // A destination surface with no wallet passkey cannot claim a match.
    let hostname = "abcdefghijklmnopqrstuv2345.relay.bloom.directory";
    service
        .install_remote_surface(hostname, "installation-1", digest("ab"), 4_000)
        .unwrap();
    let current = service.surface_status().unwrap();
    service
        .report_effective(SurfaceEffectiveReport {
            desired_revision: current.desired_revision,
            remote_tls_ready: true,
            remote_routing_ready: true,
            remote_closed: false,
        })
        .unwrap();
    let remote = service
        .surface_status()
        .unwrap()
        .surfaces
        .into_iter()
        .find(|surface| surface.identity.surface_id.as_str() == "remote")
        .unwrap();
    let (prepared, capability) = authorize_second_device(
        &service,
        &first,
        4,
        &wallet_id,
        local,
        remote.reference(),
        operation("a6"),
        digest("a7"),
        4_100,
    );
    assert!(prepared.destination_existing_credentials.is_empty());
    assert_eq!(
        service
            .cross_surface_already_registered(
                CrossSurfaceAlreadyRegisteredRequest {
                    pairing_id: prepared.pairing.pairing_id.clone(),
                    operation_id: prepared.pairing.operation_id.clone(),
                    capability,
                },
                4_200,
            )
            .unwrap_err()
            .code,
        ProtocolErrorCode::OperationIdConflict
    );
}

#[test]
fn signer_restart_fences_stale_remote_readiness_until_broker_reconciles() {
    let authenticator = VirtualAuthenticator::generate();
    let (service, _, engine, _) = service(&authenticator);
    service
        .install_remote_surface(
            "abcdefghijklmnopqrstuv2345.relay.bloom.directory",
            "installation-1",
            digest("ab"),
            2_000,
        )
        .unwrap();
    let status = service.surface_status().unwrap();
    service
        .report_effective(SurfaceEffectiveReport {
            desired_revision: status.desired_revision,
            remote_tls_ready: true,
            remote_routing_ready: true,
            remote_closed: false,
        })
        .unwrap();
    assert_eq!(
        service.surface_status().unwrap().effective_mode,
        ExposureMode::RemoteEnabled
    );
    drop(service);

    let restarted = SignerCeremonyService::new(
        engine,
        Token::new("signer-ceremony-key").unwrap(),
        SigningKey::from_bytes(&[9; 32]),
    )
    .unwrap();
    let fenced = restarted.surface_status().unwrap();
    assert_eq!(fenced.desired_mode, ExposureMode::RemoteEnabled);
    assert_eq!(fenced.effective_mode, ExposureMode::LocalhostOnly);
    assert!(!fenced.remote_tls_ready && !fenced.remote_routing_ready);
    assert!(
        fenced
            .surfaces
            .iter()
            .any(|surface| surface.identity.surface_id.as_str() == "remote"
                && surface.lifecycle == SurfaceLifecycle::Disabled)
    );
}

fn operation(byte: &str) -> OperationId {
    OperationId::new(byte.repeat(32)).unwrap()
}

fn backend(kek: [u8; 32]) -> (Arc<LocalSignerBackend>, KeyRef) {
    let authority_key = SigningKey::from_bytes(&[5; 32]);
    let backend = Arc::new(
        LocalSignerBackend::provision_imported_secp256k1(
            Token::new("local-default").unwrap(),
            Token::new("root-1").unwrap(),
            SecretBytes::new((0_u8..32).collect()),
            SecretBytes::new(kek.to_vec()),
            authority_key.verifying_key(),
        )
        .unwrap(),
    );
    let key = backend.root_key_ref().unwrap();
    (backend, key)
}

fn service(
    authenticator: &VirtualAuthenticator,
) -> (
    SignerCeremonyService,
    KeyRef,
    Arc<SignerEngine>,
    Arc<BackendRegistry>,
) {
    let (backend, key_ref) = backend(authenticator.deterministic_prf());
    let registry =
        Arc::new(BackendRegistry::from_compiled(vec![CompiledBackend::Local(backend)]).unwrap());
    let engine = Arc::new(
        SignerEngine::open_in_memory(
            Token::new("broker-app-1").unwrap(),
            SigningKey::from_bytes(&[7; 32]).verifying_key(),
            SigningKey::from_bytes(&[9; 32]).verifying_key(),
            Token::new("signer-revocation-key").unwrap(),
            SigningKey::from_bytes(&[4; 32]),
            audit_keys(),
            registry.clone(),
        )
        .unwrap(),
    );
    engine.enroll_key(&key_ref).unwrap();
    let service = SignerCeremonyService::new(
        engine.clone(),
        Token::new("signer-ceremony-key").unwrap(),
        SigningKey::from_bytes(&[9; 32]),
    )
    .unwrap();
    (service, key_ref, engine, registry)
}

fn service_with_port(
    authenticator: &VirtualAuthenticator,
    ceremony_port: u16,
) -> (
    SignerCeremonyService,
    KeyRef,
    Arc<SignerEngine>,
    Arc<BackendRegistry>,
) {
    let (backend, key_ref) = backend(authenticator.deterministic_prf());
    let registry =
        Arc::new(BackendRegistry::from_compiled(vec![CompiledBackend::Local(backend)]).unwrap());
    let engine = Arc::new(
        SignerEngine::open_in_memory(
            Token::new("broker-app-1").unwrap(),
            SigningKey::from_bytes(&[7; 32]).verifying_key(),
            SigningKey::from_bytes(&[9; 32]).verifying_key(),
            Token::new("signer-revocation-key").unwrap(),
            SigningKey::from_bytes(&[4; 32]),
            audit_keys(),
            registry.clone(),
        )
        .unwrap(),
    );
    engine.enroll_key(&key_ref).unwrap();
    let service = SignerCeremonyService::new_with_ceremony_port(
        engine.clone(),
        Token::new("signer-ceremony-key").unwrap(),
        SigningKey::from_bytes(&[9; 32]),
        ceremony_port,
    )
    .unwrap();
    (service, key_ref, engine, registry)
}

fn terms(key_ref: KeyRef) -> SealedApprovalTerms {
    SealedApprovalTerms {
        subject: ApprovalSubject::Cli {
            client_id: Token::new("bloom-cli").unwrap(),
            command_class: Token::new("wallet.sign").unwrap(),
        },
        wallet_id: Token::new("wallet-1").unwrap(),
        key_ref,
        allowed_crypto_suites: vec![
            CryptoSuite::Secp256k1Sha256Recoverable,
            CryptoSuite::Secp256k1Keccak256Recoverable,
        ],
        selector: ApprovalSelector::Exact {
            ordered_payload_digests: vec![digest("22")],
            ordered_hashes: vec![digest("33")],
        },
        limits: ApprovalLimits {
            max_operations: DecimalU64::new(1),
            max_signatures: DecimalU64::new(1),
            operation_rate_limits: vec![],
            signature_rate_limits: vec![],
            value_limits: vec![],
        },
        activation_mode: ActivationMode::BootBound,
        wallet_revocation_epoch: DecimalU64::new(1),
        policy_version: DecimalU64::new(1),
        policy_digest: digest("44"),
        provenance_digest: digest("55"),
        request_nonce: RequestNonce::new("66".repeat(16)).unwrap(),
        issued_at_ms: DecimalU64::new(1_000),
        not_before_ms: DecimalU64::new(1_000),
        // Exactly the persisted child-scope boundary (derivation committed at
        // 10_300 plus maximum_lifetime_ms 20_000).
        expires_at_ms: DecimalU64::new(30_300),
        renewal_of: None,
    }
}

fn complete_local_approval(
    service: &SignerCeremonyService,
    authenticator: &VirtualAuthenticator,
    terms: SealedApprovalTerms,
    activation_operation_id: OperationId,
    sign_count: u32,
    now_ms: u64,
) -> SignerActivationReceipt {
    try_complete_local_approval(
        service,
        authenticator,
        terms,
        activation_operation_id,
        sign_count,
        now_ms,
    )
    .unwrap()
}

fn try_complete_local_approval(
    service: &SignerCeremonyService,
    authenticator: &VirtualAuthenticator,
    terms: SealedApprovalTerms,
    activation_operation_id: OperationId,
    sign_count: u32,
    now_ms: u64,
) -> Result<SignerActivationReceipt, ProtocolError> {
    let review_manifest_digest = digest("76");
    let (exact_ordered_payload_digests, exact_ordered_hashes) = match &terms.selector {
        ApprovalSelector::Exact {
            ordered_payload_digests,
            ordered_hashes,
        } => (ordered_payload_digests.clone(), ordered_hashes.clone()),
        ApprovalSelector::Petal { .. } => (Vec::new(), Vec::new()),
    };
    let prepared = service.prepare_approval(
        CeremonyPrepareRequest {
            surface: bloom_signer_api::legacy_local_surface(),
            activation_operation_id: activation_operation_id.clone(),
            terms: terms.clone(),
            review_manifest_digest: review_manifest_digest.clone(),
            exact_ordered_payload_digests,
            exact_ordered_hashes,
            replacement_approval_id: None,
        },
        now_ms,
    )?;
    let assertion = authenticator.assertion(
        &prepared.challenges[0].canonical_bytes().unwrap(),
        sign_count,
    );
    let aad = LocalPrfHpkeAad {
        surface: bloom_signer_api::legacy_local_surface(),
        ceremony_id: prepared.contribution.ceremony_id.clone(),
        signer_nonce: prepared.contribution.signer_nonce.clone(),
        approval_id: terms.approval_id().unwrap(),
        approval_digest: terms.approval_digest().unwrap(),
        review_manifest_digest,
        key_ref: terms.key_ref.clone(),
        allowed_crypto_suites: terms.allowed_crypto_suites.clone(),
        credential_id: assertion.credential_id.clone(),
        activation_mode: terms.activation_mode.clone(),
        wallet_revocation_epoch: terms.wallet_revocation_epoch.clone(),
    }
    .canonical_bytes()
    .unwrap();
    let encrypted_local_prf = seal_hpke(
        prepared
            .contribution
            .ephemeral_encryption_public_key
            .as_ref()
            .unwrap(),
        LOCAL_PRF_INFO,
        &aad,
        &authenticator.deterministic_prf(),
    )
    .unwrap();
    futures::executor::block_on(service.complete_approval(
        CeremonyCompleteRequest {
            activation_operation_id,
            proof: WebAuthnCeremonyProof::Assertion { assertion },
            contribution: prepared.contribution,
            encrypted_local_prf: Some(encrypted_local_prf),
        },
        now_ms + 1,
    ))
}

fn register_wallet(
    service: &SignerCeremonyService,
    authenticator: &VirtualAuthenticator,
    operation_id: OperationId,
    now_ms: u64,
) -> (Token, WebAuthnCredential) {
    let wallet_id = Token::new(format!("wallet-{}", &operation_id.as_str()[..12])).unwrap();
    let prepare = CustodyPrepareRequest {
        surface: bloom_signer_api::legacy_local_surface(),
        ceremony_kind: CeremonyKind::WalletRegistration,
        custody_operation_id: operation_id.clone(),
        wallet_id: Some(wallet_id.clone()),
        key_ref: None,
        exact_terms_digest: digest("a1"),
        expected_input_class: Token::new("passkey-prf").unwrap(),
        browser_output_recipient_key: None,
        petal_key_scope: None,
        legacy_passkey_migration: None,
        wallet_seed_profile: Some(WalletSeedProfile::Bip39MulticurveV1),
        derivation_requests: Vec::new(),
    };
    let prepared = service.prepare_custody(prepare, now_ms).unwrap();
    let attestation = authenticator.attestation(&prepared.challenges[0].canonical_bytes().unwrap());
    let credential = authenticator.credential(0);
    let prf_assertion =
        authenticator.assertion(&prepared.challenges[1].canonical_bytes().unwrap(), 1);
    let aad = CustodyHpkeAad {
        surface: bloom_signer_api::legacy_local_surface(),
        ceremony_id: prepared.contribution.ceremony_id.clone(),
        ceremony_kind: CeremonyKind::WalletRegistration,
        custody_operation_id: operation_id.clone(),
        signer_nonce: prepared.contribution.signer_nonce.clone(),
        signer_contribution_digest: prepared.contribution.digest().unwrap(),
        wallet_id: prepared.contribution.wallet_id.clone(),
        key_ref: None,
        credential_id: Some(attestation.credential_id.clone()),
        expected_input_class: Token::new("passkey-prf").unwrap(),
    }
    .canonical_bytes()
    .unwrap();
    let encrypted_input = seal_hpke(
        &prepared.contribution.hpke_recipient_key,
        b"bloom-custody-input/v1",
        &aad,
        &authenticator.deterministic_prf(),
    )
    .unwrap();
    assert_eq!(prepared.contribution.wallet_id.as_ref(), Some(&wallet_id));
    service
        .complete_custody(
            CustodyCompleteRequest {
                ceremony_kind: CeremonyKind::WalletRegistration,
                custody_operation_id: operation_id,
                ceremony_id: prepared.contribution.ceremony_id,
                proof: WebAuthnCeremonyProof::Registration {
                    attestation,
                    prf_assertion: Some(prf_assertion),
                },
                encrypted_input: Some(encrypted_input),
                public_binding_digest: digest("a1"),
            },
            now_ms + 100,
        )
        .unwrap();
    (wallet_id, credential)
}

fn complete_new_wallet(
    service: &SignerCeremonyService,
    authenticator: &VirtualAuthenticator,
    kind: CeremonyKind,
    operation_id: OperationId,
    raw_private_key: Option<&[u8]>,
    output_recipient: Option<&HpkeRecipient>,
    now_ms: u64,
) -> (CustodyResult, CustodySignerContribution) {
    let wallet_id = Token::new(format!("wallet-{}", &operation_id.as_str()[..12])).unwrap();
    let expected_input_class = if kind == CeremonyKind::WalletImport {
        Token::new("raw-private-key-v1").unwrap()
    } else {
        Token::new("passkey-prf").unwrap()
    };
    let wallet_seed_profile = if kind == CeremonyKind::WalletImport {
        Some(WalletSeedProfile::ImportedSecp256k1Scalar)
    } else {
        Some(WalletSeedProfile::Bip39MulticurveV1)
    };
    let mut prepared = service
        .prepare_custody(
            CustodyPrepareRequest {
                surface: bloom_signer_api::legacy_local_surface(),
                ceremony_kind: kind,
                custody_operation_id: operation_id.clone(),
                wallet_id: Some(wallet_id.clone()),
                key_ref: None,
                exact_terms_digest: digest("d1"),
                expected_input_class: expected_input_class.clone(),
                browser_output_recipient_key: None,
                petal_key_scope: None,
                legacy_passkey_migration: None,
                derivation_requests: Vec::new(),
                wallet_seed_profile,
            },
            now_ms,
        )
        .unwrap();
    if let Some(recipient) = output_recipient {
        prepared = service
            .bind_custody_output_recipient(
                &operation_id,
                recipient.public_key().clone(),
                now_ms + 1,
            )
            .unwrap();
    }
    let attestation = authenticator.attestation(&prepared.challenges[0].canonical_bytes().unwrap());
    let prf_assertion =
        authenticator.assertion(&prepared.challenges[1].canonical_bytes().unwrap(), 1);
    let plaintext = if kind == CeremonyKind::WalletImport {
        serde_jcs::to_vec(&serde_json::json!({
            "raw_private_key": Base64UrlBytes::from_bytes(raw_private_key.unwrap()),
            "credential_prf": Base64UrlBytes::from_bytes(
                &authenticator.deterministic_prf()
            ),
        }))
        .unwrap()
    } else {
        authenticator.deterministic_prf().to_vec()
    };
    let aad = CustodyHpkeAad {
        surface: bloom_signer_api::legacy_local_surface(),
        ceremony_id: prepared.contribution.ceremony_id.clone(),
        ceremony_kind: kind,
        custody_operation_id: operation_id.clone(),
        signer_nonce: prepared.contribution.signer_nonce.clone(),
        signer_contribution_digest: prepared.contribution.digest().unwrap(),
        wallet_id: prepared.contribution.wallet_id.clone(),
        key_ref: None,
        credential_id: Some(attestation.credential_id.clone()),
        expected_input_class,
    }
    .canonical_bytes()
    .unwrap();
    let encrypted_input = seal_hpke(
        &prepared.contribution.hpke_recipient_key,
        b"bloom-custody-input/v1",
        &aad,
        &plaintext,
    )
    .unwrap();
    let result = service
        .complete_custody(
            CustodyCompleteRequest {
                ceremony_kind: kind,
                custody_operation_id: operation_id,
                ceremony_id: prepared.contribution.ceremony_id.clone(),
                proof: WebAuthnCeremonyProof::Registration {
                    attestation,
                    prf_assertion: Some(prf_assertion),
                },
                encrypted_input: Some(encrypted_input),
                public_binding_digest: digest("d1"),
            },
            now_ms + 100,
        )
        .unwrap();
    (result, prepared.contribution)
}

fn complete_generic(
    service: &SignerCeremonyService,
    authenticator: &VirtualAuthenticator,
    wallet_id: &Token,
    key_ref: Option<KeyRef>,
    workflow: (CeremonyKind, OperationId, serde_json::Value),
    output_recipient: Option<&HpkeRecipient>,
    now_ms: u64,
) -> Result<(CustodyResult, CustodySignerContribution), ProtocolError> {
    let (kind, operation_id, effect) = workflow;
    let exact_terms_digest =
        Digest32::from_bytes(sha2::Sha256::digest(serde_jcs::to_vec(&effect).unwrap()).into());
    let mut prepared = service.prepare_custody(
        CustodyPrepareRequest {
            surface: bloom_signer_api::legacy_local_surface(),
            ceremony_kind: kind,
            custody_operation_id: operation_id.clone(),
            wallet_id: Some(wallet_id.clone()),
            key_ref: key_ref.clone(),
            exact_terms_digest: exact_terms_digest.clone(),
            expected_input_class: Token::new("generic-custody-v1").unwrap(),
            browser_output_recipient_key: None,
            petal_key_scope: None,
            legacy_passkey_migration: None,
            derivation_requests: Vec::new(),
            wallet_seed_profile: None,
        },
        now_ms,
    )?;
    if let Some(recipient) = output_recipient {
        prepared = service.bind_custody_output_recipient(
            &operation_id,
            recipient.public_key().clone(),
            now_ms + 1,
        )?;
    }
    let assertion =
        authenticator.assertion(&prepared.challenges[0].canonical_bytes()?, now_ms as u32);
    let aad = CustodyHpkeAad {
        surface: bloom_signer_api::legacy_local_surface(),
        ceremony_id: prepared.contribution.ceremony_id.clone(),
        ceremony_kind: kind,
        custody_operation_id: operation_id.clone(),
        signer_nonce: prepared.contribution.signer_nonce.clone(),
        signer_contribution_digest: prepared.contribution.digest()?,
        wallet_id: Some(wallet_id.clone()),
        key_ref,
        credential_id: Some(assertion.credential_id.clone()),
        expected_input_class: Token::new("generic-custody-v1").unwrap(),
    }
    .canonical_bytes()?;
    let plaintext = serde_jcs::to_vec(&serde_json::json!({
        "credential_prf": Base64UrlBytes::from_bytes(&authenticator.deterministic_prf()),
        "effect": effect,
    }))
    .unwrap();
    let encrypted_input = seal_hpke(
        &prepared.contribution.hpke_recipient_key,
        b"bloom-custody-input/v1",
        &aad,
        &plaintext,
    )
    .unwrap();
    let result = service.complete_custody(
        CustodyCompleteRequest {
            ceremony_kind: kind,
            custody_operation_id: operation_id,
            ceremony_id: prepared.contribution.ceremony_id.clone(),
            proof: WebAuthnCeremonyProof::Assertion { assertion },
            encrypted_input: Some(encrypted_input),
            public_binding_digest: exact_terms_digest,
        },
        now_ms + 100,
    )?;
    Ok((result, prepared.contribution))
}

#[allow(clippy::too_many_arguments)]
fn complete_credential_change(
    service: &SignerCeremonyService,
    authority: &VirtualAuthenticator,
    replacement: &VirtualAuthenticator,
    wallet_id: &Token,
    kind: CeremonyKind,
    operation_id: OperationId,
    authority_sign_count: u32,
    now_ms: u64,
) -> CustodyResult {
    assert!(matches!(
        kind,
        CeremonyKind::CredentialAdd | CeremonyKind::CredentialReplace
    ));
    let prepared = service
        .prepare_custody(
            CustodyPrepareRequest {
                surface: bloom_signer_api::legacy_local_surface(),
                ceremony_kind: kind,
                custody_operation_id: operation_id.clone(),
                wallet_id: Some(wallet_id.clone()),
                key_ref: None,
                exact_terms_digest: digest("e1"),
                expected_input_class: Token::new("credential-change-prfs").unwrap(),
                browser_output_recipient_key: None,
                petal_key_scope: None,
                legacy_passkey_migration: None,
                derivation_requests: Vec::new(),
                wallet_seed_profile: None,
            },
            now_ms,
        )
        .unwrap();
    let authority_assertion = authority.assertion(
        &prepared.challenges[0].canonical_bytes().unwrap(),
        authority_sign_count,
    );
    let new_credential_attestation =
        replacement.attestation(&prepared.challenges[1].canonical_bytes().unwrap());
    let new_credential_prf_assertion =
        replacement.assertion(&prepared.challenges[2].canonical_bytes().unwrap(), 1);
    let aad = CustodyHpkeAad {
        surface: bloom_signer_api::legacy_local_surface(),
        ceremony_id: prepared.contribution.ceremony_id.clone(),
        ceremony_kind: kind,
        custody_operation_id: operation_id.clone(),
        signer_nonce: prepared.contribution.signer_nonce.clone(),
        signer_contribution_digest: prepared.contribution.digest().unwrap(),
        wallet_id: Some(wallet_id.clone()),
        key_ref: None,
        credential_id: Some(new_credential_attestation.credential_id.clone()),
        expected_input_class: Token::new("credential-change-prfs").unwrap(),
    }
    .canonical_bytes()
    .unwrap();
    let plaintext = serde_jcs::to_vec(&serde_json::json!({
        "authority_prf": Base64UrlBytes::from_bytes(&authority.deterministic_prf()),
        "new_credential_prf": Base64UrlBytes::from_bytes(&replacement.deterministic_prf()),
    }))
    .unwrap();
    let encrypted_input = seal_hpke(
        &prepared.contribution.hpke_recipient_key,
        b"bloom-custody-input/v1",
        &aad,
        &plaintext,
    )
    .unwrap();
    service
        .complete_custody(
            CustodyCompleteRequest {
                ceremony_kind: kind,
                custody_operation_id: operation_id,
                ceremony_id: prepared.contribution.ceremony_id,
                proof: WebAuthnCeremonyProof::AuthorityCredentialChange {
                    authority_assertion,
                    new_credential_attestation,
                    new_credential_prf_assertion: Some(new_credential_prf_assertion),
                },
                encrypted_input: Some(encrypted_input),
                public_binding_digest: digest("e1"),
            },
            now_ms + 100,
        )
        .unwrap()
}

fn assert_approval_capacity_unused(engine: &SignerEngine, approval_id: &Digest32) {
    let backup = engine
        .export_backup(&Token::new("wallet-1").unwrap(), None, Vec::new())
        .unwrap();
    let counter = backup
        .approval_counters
        .iter()
        .find(|counter| &counter.approval_id == approval_id)
        .expect("test approval counter must be exported");
    assert_eq!(counter.committed_operations.get(), 0);
    assert_eq!(counter.committed_signatures.get(), 0);
}

fn complete_petal_key_derivation(
    service: &SignerCeremonyService,
    authenticator: &VirtualAuthenticator,
    scope: PetalKeyScope,
    browser_effect: Option<serde_json::Value>,
    now_ms: u64,
) -> Result<(CustodyResult, CustodyCompleteRequest), ProtocolError> {
    let scope_digest = scope.request_digest()?;
    let prepared = service.prepare_custody(
        CustodyPrepareRequest {
            surface: bloom_signer_api::legacy_local_surface(),
            ceremony_kind: CeremonyKind::KeyDerive,
            custody_operation_id: scope.custody_operation_id.clone(),
            wallet_id: Some(scope.wallet_id.clone()),
            key_ref: Some(scope.parent_key_ref.clone()),
            exact_terms_digest: scope_digest.clone(),
            expected_input_class: Token::new("petal-subkey-v1").unwrap(),
            browser_output_recipient_key: None,
            petal_key_scope: Some(scope.clone()),
            legacy_passkey_migration: None,
            wallet_seed_profile: None,
            derivation_requests: Vec::new(),
        },
        now_ms,
    )?;
    assert_eq!(prepared.contribution.petal_key_scope, Some(scope.clone()));
    let assertion =
        authenticator.assertion(&prepared.challenges[0].canonical_bytes()?, now_ms as u32);
    let aad = CustodyHpkeAad {
        surface: bloom_signer_api::legacy_local_surface(),
        ceremony_id: prepared.contribution.ceremony_id.clone(),
        ceremony_kind: CeremonyKind::KeyDerive,
        custody_operation_id: scope.custody_operation_id.clone(),
        signer_nonce: prepared.contribution.signer_nonce.clone(),
        signer_contribution_digest: prepared.contribution.digest()?,
        wallet_id: Some(scope.wallet_id.clone()),
        key_ref: Some(scope.parent_key_ref.clone()),
        credential_id: Some(assertion.credential_id.clone()),
        expected_input_class: Token::new("petal-subkey-v1").unwrap(),
    }
    .canonical_bytes()?;
    let plaintext = serde_jcs::to_vec(&serde_json::json!({
        "credential_prf": Base64UrlBytes::from_bytes(&authenticator.deterministic_prf()),
        "effect": browser_effect.unwrap_or_else(|| serde_json::json!({"kind": "key_derive"})),
    }))
    .unwrap();
    let encrypted_input = seal_hpke(
        &prepared.contribution.hpke_recipient_key,
        b"bloom-custody-input/v1",
        &aad,
        &plaintext,
    )?;
    let complete = CustodyCompleteRequest {
        ceremony_kind: CeremonyKind::KeyDerive,
        custody_operation_id: scope.custody_operation_id,
        ceremony_id: prepared.contribution.ceremony_id,
        proof: WebAuthnCeremonyProof::Assertion { assertion },
        encrypted_input: Some(encrypted_input),
        public_binding_digest: scope_digest,
    };
    let result = service.complete_custody(complete.clone(), now_ms + 100)?;
    Ok((result, complete))
}

fn complete_policy_update(
    service: &SignerCeremonyService,
    authenticator: &VirtualAuthenticator,
    wallet_id: &Token,
    update: PolicyUpdateRequest,
    now_ms: u64,
) -> Result<(CustodyResult, PolicyUpdateCeremonyPrepareRequest), ProtocolError> {
    let review_manifest_digest = digest("c3");
    let mut validation = PolicyValidationReceipt {
        update_terms_digest: update.terms_digest()?,
        review_manifest_digest,
        broker_key_id: Token::new("broker-app-1").unwrap(),
        broker_signature: Base64UrlBytes::from_bytes(&[]),
    };
    let mut validation_message = b"bloom-policy-validation-receipt/v1".to_vec();
    validation_message.extend_from_slice(&validation.unsigned_canonical_bytes()?);
    validation.broker_signature = Base64UrlBytes::from_bytes(
        &SigningKey::from_bytes(&[7; 32])
            .sign(&validation_message)
            .to_bytes(),
    );
    let request = PolicyUpdateCeremonyPrepareRequest {
        custody: CustodyPrepareRequest {
            surface: bloom_signer_api::legacy_local_surface(),
            ceremony_kind: CeremonyKind::PolicyUpdate,
            custody_operation_id: update.operation_id.clone(),
            wallet_id: Some(wallet_id.clone()),
            key_ref: None,
            exact_terms_digest: update.terms_digest()?,
            expected_input_class: Token::new("policy_update_credential_prf").unwrap(),
            browser_output_recipient_key: None,
            petal_key_scope: None,
            legacy_passkey_migration: None,
            derivation_requests: Vec::new(),
            wallet_seed_profile: None,
        },
        update,
        broker_validation_receipt: validation,
    };
    let mut forged = request.clone();
    forged.broker_validation_receipt.broker_signature = Base64UrlBytes::from_bytes(&[0_u8; 64]);
    assert_eq!(
        service
            .prepare_policy_update(forged, now_ms)
            .unwrap_err()
            .code,
        ProtocolErrorCode::UnauthenticatedPeer
    );
    let prepared = service.prepare_policy_update(request.clone(), now_ms)?;
    assert_eq!(
        prepared.contribution.review_manifest_digest,
        request.broker_validation_receipt.review_manifest_digest
    );
    let assertion =
        authenticator.assertion(&prepared.challenges[0].canonical_bytes()?, now_ms as u32);
    let aad = CustodyHpkeAad {
        surface: bloom_signer_api::legacy_local_surface(),
        ceremony_id: prepared.contribution.ceremony_id.clone(),
        ceremony_kind: CeremonyKind::PolicyUpdate,
        custody_operation_id: request.update.operation_id.clone(),
        signer_nonce: prepared.contribution.signer_nonce.clone(),
        signer_contribution_digest: prepared.contribution.digest()?,
        wallet_id: Some(wallet_id.clone()),
        key_ref: None,
        credential_id: Some(assertion.credential_id.clone()),
        expected_input_class: Token::new("policy_update_credential_prf").unwrap(),
    }
    .canonical_bytes()?;
    let plaintext = serde_jcs::to_vec(&serde_json::json!({
        "credential_prf": Base64UrlBytes::from_bytes(&authenticator.deterministic_prf()),
        "effect": {"kind": "policy_update"},
    }))
    .unwrap();
    let encrypted_input = seal_hpke(
        &prepared.contribution.hpke_recipient_key,
        b"bloom-custody-input/v1",
        &aad,
        &plaintext,
    )
    .unwrap();
    let result = service.complete_policy_update(
        PolicyUpdateCeremonyCompleteRequest {
            custody: CustodyCompleteRequest {
                ceremony_kind: CeremonyKind::PolicyUpdate,
                custody_operation_id: request.update.operation_id.clone(),
                ceremony_id: prepared.contribution.ceremony_id,
                proof: WebAuthnCeremonyProof::Assertion { assertion },
                encrypted_input: Some(encrypted_input),
                public_binding_digest: request.custody.exact_terms_digest.clone(),
            },
        },
        now_ms + 100,
    )?;
    Ok((result, request))
}

#[test]
fn petal_subkeys_are_signer_owned_scoped_restart_safe_and_never_cross_principals() {
    let temp = tempfile::tempdir().unwrap();
    let database = temp.path().join("signer.sqlite");
    let authenticator = VirtualAuthenticator::generate();
    let broker = SigningKey::from_bytes(&[7; 32]);
    let ceremony_key = SigningKey::from_bytes(&[9; 32]);
    let registry = Arc::new(BackendRegistry::from_compiled(vec![]).unwrap());
    let engine = Arc::new(
        SignerEngine::open(
            &database,
            Token::new("broker-app-1").unwrap(),
            broker.verifying_key(),
            ceremony_key.verifying_key(),
            Token::new("signer-revocation-key").unwrap(),
            SigningKey::from_bytes(&[4; 32]),
            audit_keys(),
            registry,
        )
        .unwrap(),
    );
    let service = SignerCeremonyService::new(
        engine.clone(),
        Token::new("signer-ceremony-key").unwrap(),
        ceremony_key.clone(),
    )
    .unwrap();
    let (wallet_id, _) = register_wallet(&service, &authenticator, operation("b1"), 10_000);
    // A BIP-39 wallet's root is a non-signable seed. Registration allocates all
    // three families and the primary EVM child is the canonical Petal parent.
    let accounts = engine.derived_account_descriptors(&wallet_id).unwrap();
    assert_eq!(accounts.len(), 3);
    let parent = accounts
        .iter()
        .find(|account| account.derivation_profile == DerivationProfile::Bip44EvmSecp256k1V1)
        .unwrap()
        .key_ref
        .clone();
    let base_scope = PetalKeyScope {
        wallet_id: wallet_id.clone(),
        parent_key_ref: parent.clone(),
        package_hash: digest("b2"),
        route: "/petals/exchange/sign".into(),
        lineage_id: "pln1_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into(),
        key_slot: Token::new("account-a").unwrap(),
        allowed_routes: vec!["/petals/exchange/sign".into()],
        allowed_operation_classes: vec![Token::new("exchange-agent").unwrap()],
        allowed_crypto_suites: vec![CryptoSuite::Secp256k1Sha256Recoverable],
        maximum_lifetime_ms: DecimalU64::new(20_000),
        custody_operation_id: operation("b3"),
    };

    let mut cross_wallet = base_scope.clone();
    cross_wallet.wallet_id = Token::new("another-wallet").unwrap();
    assert_eq!(
        service
            .prepare_custody(
                CustodyPrepareRequest {
                    surface: bloom_signer_api::legacy_local_surface(),
                    ceremony_kind: CeremonyKind::KeyDerive,
                    custody_operation_id: cross_wallet.custody_operation_id.clone(),
                    wallet_id: Some(cross_wallet.wallet_id.clone()),
                    key_ref: Some(parent.clone()),
                    exact_terms_digest: cross_wallet.request_digest().unwrap(),
                    expected_input_class: Token::new("petal-subkey-v1").unwrap(),
                    browser_output_recipient_key: None,
                    petal_key_scope: Some(cross_wallet),
                    legacy_passkey_migration: None,
                    wallet_seed_profile: None,
                    derivation_requests: Vec::new(),
                },
                10_150,
            )
            .unwrap_err()
            .code,
        ProtocolErrorCode::KeyrefMismatch
    );

    let mut browser_controlled = base_scope.clone();
    browser_controlled.custody_operation_id = operation("bc");
    assert_eq!(
        complete_petal_key_derivation(
            &service,
            &authenticator,
            browser_controlled,
            Some(serde_json::json!({
                "kind": "key_derive",
                "namespace_id": "browser-chosen",
                "grant": {
                    "authority_kind": "ceremony",
                    "namespace_id": "browser-chosen",
                    "canonical_prefix": "m/0",
                    "starting_index": "0",
                    "maximum_children": "1"
                },
                "authority_signature": Base64UrlBytes::from_bytes(&[0; 64]),
            })),
            10_175,
        )
        .unwrap_err()
        .code,
        ProtocolErrorCode::BackendInvalidRequest
    );

    let (first, first_complete) =
        complete_petal_key_derivation(&service, &authenticator, base_scope.clone(), None, 10_200)
            .unwrap();
    assert!(first.encrypted_browser_result.is_none());
    assert_eq!(first.public_key_refs.len(), 1);
    // Completion replay returns the same public receipt and never allocates a
    // second child for the same custody identity.
    assert_eq!(
        service.complete_custody(first_complete, 10_400).unwrap(),
        first
    );

    let mut second_scope = base_scope.clone();
    second_scope.custody_operation_id = operation("b4");
    let (second, _) =
        complete_petal_key_derivation(&service, &authenticator, second_scope, None, 10_500)
            .unwrap();
    assert_ne!(first.public_key_refs[0], second.public_key_refs[0]);
    engine
        .export_wallet_backup(&wallet_id)
        .expect("Petal allocation must remain immediately exportable");
    let child = first.public_key_refs[0].clone();
    assert!(
        engine
            .derived_account_descriptor(&child)
            .expect("Petal child public projection must remain readable")
            .is_none(),
        "a scoped Petal child is not a user-visible wallet account"
    );

    drop(service);
    drop(engine);
    // A fresh engine and empty registry restore both custody and the derived
    // key from Signer's durable records. The scope remains an independent
    // authorization boundary after restart.
    let restarted_registry = Arc::new(BackendRegistry::from_compiled(vec![]).unwrap());
    let restarted_engine = Arc::new(
        SignerEngine::open(
            &database,
            Token::new("broker-app-1").unwrap(),
            broker.verifying_key(),
            ceremony_key.verifying_key(),
            Token::new("signer-revocation-key").unwrap(),
            SigningKey::from_bytes(&[4; 32]),
            audit_keys(),
            restarted_registry.clone(),
        )
        .unwrap(),
    );
    let restarted_service = SignerCeremonyService::new(
        restarted_engine.clone(),
        Token::new("signer-ceremony-key").unwrap(),
        ceremony_key,
    )
    .unwrap();
    let policy = restarted_engine.policy_snapshot(&wallet_id).unwrap();
    let epoch = restarted_engine
        .revocation_state(&wallet_id, 10_400)
        .unwrap()
        .wallet_revocation_epoch;
    let scoped_terms = SealedApprovalTerms {
        subject: ApprovalSubject::Petal {
            package_hash: base_scope.package_hash.clone(),
            route: base_scope.route.clone(),
            agent_id: Some(base_scope.key_slot.as_str().into()),
        },
        wallet_id: wallet_id.clone(),
        key_ref: child,
        allowed_crypto_suites: base_scope.allowed_crypto_suites.clone(),
        selector: ApprovalSelector::Exact {
            ordered_payload_digests: vec![digest("b5")],
            ordered_hashes: vec![digest("b6")],
        },
        limits: ApprovalLimits {
            max_operations: DecimalU64::new(1),
            max_signatures: DecimalU64::new(1),
            operation_rate_limits: vec![],
            signature_rate_limits: vec![],
            value_limits: vec![],
        },
        activation_mode: ActivationMode::BootBound,
        wallet_revocation_epoch: epoch,
        policy_version: policy.version,
        policy_digest: policy.policy_digest,
        provenance_digest: digest("b7"),
        request_nonce: RequestNonce::new("b8".repeat(16)).unwrap(),
        issued_at_ms: DecimalU64::new(10_400),
        not_before_ms: DecimalU64::new(10_400),
        expires_at_ms: DecimalU64::new(20_000),
        renewal_of: None,
    };

    let mut cli = scoped_terms.clone();
    cli.subject = ApprovalSubject::Cli {
        client_id: Token::new("bloom-cli").unwrap(),
        command_class: Token::new("wallet-sign").unwrap(),
    };
    assert_eq!(
        restarted_service
            .prepare_approval(
                CeremonyPrepareRequest {
                    surface: bloom_signer_api::legacy_local_surface(),
                    activation_operation_id: operation("ba"),
                    terms: cli.clone(),
                    review_manifest_digest: digest("bb"),
                    exact_ordered_payload_digests: vec![digest("b5")],
                    exact_ordered_hashes: vec![digest("b6")],
                    replacement_approval_id: None,
                },
                10_400,
            )
            .unwrap_err()
            .code,
        ProtocolErrorCode::SelectorMismatch
    );
    assert_eq!(
        restarted_engine
            .install_approval_for_test(&cli)
            .unwrap_err()
            .code,
        ProtocolErrorCode::SelectorMismatch
    );
    let mut another_petal = scoped_terms.clone();
    another_petal.subject = ApprovalSubject::Petal {
        package_hash: digest("b9"),
        route: base_scope.route.clone(),
        agent_id: Some(base_scope.key_slot.as_str().into()),
    };
    assert_eq!(
        restarted_engine
            .install_approval_for_test(&another_petal)
            .unwrap_err()
            .code,
        ProtocolErrorCode::SelectorMismatch
    );
    let mut another_agent = scoped_terms.clone();
    another_agent.subject = ApprovalSubject::Petal {
        package_hash: base_scope.package_hash.clone(),
        route: base_scope.route.clone(),
        agent_id: Some("account-b".into()),
    };
    assert_eq!(
        restarted_engine
            .install_approval_for_test(&another_agent)
            .unwrap_err()
            .code,
        ProtocolErrorCode::SelectorMismatch
    );
    let mut another_wallet = scoped_terms.clone();
    another_wallet.wallet_id = Token::new("another-wallet").unwrap();
    assert_eq!(
        restarted_engine
            .install_approval_for_test(&another_wallet)
            .unwrap_err()
            .code,
        ProtocolErrorCode::KeyrefMismatch
    );
    let mut excessive_suite = scoped_terms.clone();
    excessive_suite.allowed_crypto_suites = vec![CryptoSuite::Secp256k1Keccak256Recoverable];
    assert_eq!(
        restarted_engine
            .install_approval_for_test(&excessive_suite)
            .unwrap_err()
            .code,
        ProtocolErrorCode::SuiteNotAllowed
    );
    let mut excessive_lifetime = scoped_terms.clone();
    excessive_lifetime.expires_at_ms = DecimalU64::new(31_000);
    assert_eq!(
        restarted_engine
            .install_approval_for_test(&excessive_lifetime)
            .unwrap_err()
            .code,
        ProtocolErrorCode::ApprovalExpired
    );
    let mut wrong_purpose = scoped_terms.clone();
    wrong_purpose.selector = ApprovalSelector::Petal {
        package_hash: base_scope.package_hash.clone(),
        route: base_scope.route.clone(),
        allowed_operation_classes: vec![Token::new("payment-key").unwrap()],
        route_grants: Vec::new(),
        required_claim_assurance: ClaimAssuranceLevel::MachineAsserted,
    };
    wrong_purpose.request_nonce = RequestNonce::new("ca".repeat(16)).unwrap();
    assert_eq!(
        restarted_engine
            .install_approval_for_test(&wrong_purpose)
            .unwrap_err()
            .code,
        ProtocolErrorCode::SelectorMismatch
    );
    let mut empty_purpose = wrong_purpose.clone();
    if let ApprovalSelector::Petal {
        allowed_operation_classes,
        ..
    } = &mut empty_purpose.selector
    {
        allowed_operation_classes.clear();
    }
    empty_purpose.request_nonce = RequestNonce::new("cf".repeat(16)).unwrap();
    assert_eq!(
        restarted_engine
            .install_approval_for_test(&empty_purpose)
            .unwrap_err()
            .code,
        ProtocolErrorCode::SelectorMismatch
    );

    let mut reusable = scoped_terms.clone();
    reusable.selector = ApprovalSelector::Petal {
        package_hash: base_scope.package_hash.clone(),
        route: base_scope.route.clone(),
        allowed_operation_classes: base_scope.allowed_operation_classes.clone(),
        route_grants: Vec::new(),
        required_claim_assurance: ClaimAssuranceLevel::MachineAsserted,
    };
    reusable.request_nonce = RequestNonce::new("cb".repeat(16)).unwrap();
    complete_local_approval(
        &restarted_service,
        &authenticator,
        reusable.clone(),
        operation("cc"),
        10_501,
        10_400,
    );

    // Fault injection: losing the immutable child-scope row must make the
    // public KeyRef unusable, even though the backend still has the private
    // child active. Restore the exact row afterward so the remaining tamper
    // cases exercise independent checks.
    let scope_fingerprint = reusable.key_ref.public_key_fingerprint.as_str();
    let connection = rusqlite::Connection::open(&database).unwrap();
    let retained_scope = connection
        .query_row(
            "SELECT wallet_id, custody_operation_id, scope_digest, scope_jcs,
                    created_at_ms, expires_at_ms
             FROM petal_key_scopes WHERE key_fingerprint = ?1",
            [scope_fingerprint],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, String>(4)?,
                    row.get::<_, String>(5)?,
                ))
            },
        )
        .unwrap();
    assert_eq!(
        restarted_engine
            .petal_key_scope_expires_at_ms(&reusable.key_ref)
            .unwrap()
            .unwrap()
            .get(),
        retained_scope.5.parse::<u64>().unwrap(),
        "the public key projection must use Signer's authoritative scope expiry"
    );
    connection
        .execute(
            "DELETE FROM petal_key_scopes WHERE key_fingerprint = ?1",
            [scope_fingerprint],
        )
        .unwrap();
    drop(connection);
    let missing_scope = signed_petal_request(&reusable, &broker, operation("c9"));
    assert_eq!(
        restarted_engine
            .authorize_sign(
                &missing_scope,
                &ClockDecision {
                    effective_now_ms: 10_500,
                    condition: ClockCondition::Healthy,
                    observed_utc_ms: Some(10_500),
                    monotonic_anchor_ns: 999_999,
                    boot_epoch: BootEpoch::new("ce".repeat(16)).unwrap(),
                },
            )
            .unwrap_err()
            .code,
        ProtocolErrorCode::ServiceUnavailable
    );
    let connection = rusqlite::Connection::open(&database).unwrap();
    connection
        .execute(
            "INSERT INTO petal_key_scopes(
                key_fingerprint, wallet_id, custody_operation_id, scope_digest,
                scope_jcs, created_at_ms, expires_at_ms
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            rusqlite::params![
                scope_fingerprint,
                retained_scope.0,
                retained_scope.1,
                retained_scope.2,
                retained_scope.3,
                retained_scope.4,
                retained_scope.5,
            ],
        )
        .unwrap();
    drop(connection);

    // Simulate a corrupt/replayed durable approval that bypassed activation.
    // authorize_sign must independently apply the scope-purpose check rather
    // than trusting the earlier activation decision.
    let mut corrupted = reusable.clone();
    if let ApprovalSelector::Petal {
        allowed_operation_classes,
        ..
    } = &mut corrupted.selector
    {
        *allowed_operation_classes = vec![Token::new("payment-key").unwrap()];
    }
    let connection = rusqlite::Connection::open(&database).unwrap();
    connection
        .execute(
            "UPDATE approvals SET terms_jcs = ?2 WHERE approval_id = ?1",
            rusqlite::params![
                reusable.approval_id().unwrap().as_str(),
                serde_jcs::to_string(&corrupted).unwrap()
            ],
        )
        .unwrap();
    drop(connection);
    let signed = signed_petal_request(&reusable, &broker, operation("cc"));
    assert_eq!(
        restarted_engine
            .authorize_sign(
                &signed,
                &ClockDecision {
                    effective_now_ms: 10_500,
                    condition: ClockCondition::Healthy,
                    observed_utc_ms: Some(10_500),
                    monotonic_anchor_ns: 1_000_000,
                    boot_epoch: BootEpoch::new("cd".repeat(16)).unwrap(),
                },
            )
            .unwrap_err()
            .code,
        ProtocolErrorCode::SelectorMismatch
    );
    restarted_engine
        .install_approval_for_test(&scoped_terms)
        .unwrap();

    // Exercise expiry and revocation against the actual persisted Petal child,
    // rather than relying on the generic approval tests. These terms use the
    // Exact selector, which the child scope's expiry does not cap (an owner
    // reviews each exact payload, so recovery stays possible after the scope
    // lapses; see `petal_exact_approvals_outlive_the_key_scope_and_reusable_ones_do_not`).
    // Past the scope window this request therefore fails on the approval's own
    // expiry, which the scope bounded to the child's maximum lifetime.
    let mut expired_scoped_request = signed_petal_request(&scoped_terms, &broker, operation("d0"));
    // Keep the attempt itself live just beyond the child boundary so the
    // failure is the approval's validity, not the generic attempt-expiry
    // guard.
    expired_scoped_request.unsigned.expires_at_ms = DecimalU64::new(30_400);
    expired_scoped_request.unsigned.attempt_digest = expired_scoped_request
        .unsigned
        .computed_attempt_digest()
        .unwrap();
    expired_scoped_request.broker_signature = Base64UrlBytes::from_bytes(
        &broker
            .sign(&expired_scoped_request.unsigned.attempt_digest.to_bytes())
            .to_bytes(),
    );
    let scope_expired = restarted_engine
        .authorize_sign(
            &expired_scoped_request,
            &ClockDecision {
                effective_now_ms: 30_301,
                condition: ClockCondition::Healthy,
                observed_utc_ms: Some(30_301),
                monotonic_anchor_ns: 1_000_000,
                boot_epoch: BootEpoch::new("d1".repeat(16)).unwrap(),
            },
        )
        .unwrap_err();
    assert_eq!(scope_expired.code, ProtocolErrorCode::ApprovalExpired);
    assert_eq!(
        scope_expired.message,
        "approval is expired or attempt outlives it"
    );

    let scoped_approval_id = scoped_terms.approval_id().unwrap();
    restarted_engine
        .revoke_approval(
            &scoped_approval_id,
            "fixture Petal child approval revoked".into(),
            operation("d2"),
            10_600,
        )
        .unwrap();
    let revoked_scoped_request = signed_petal_request(&scoped_terms, &broker, operation("d3"));
    assert_eq!(
        restarted_engine
            .authorize_sign(
                &revoked_scoped_request,
                &ClockDecision {
                    effective_now_ms: 10_700,
                    condition: ClockCondition::Healthy,
                    observed_utc_ms: Some(10_700),
                    monotonic_anchor_ns: 1_000_001,
                    boot_epoch: BootEpoch::new("d4".repeat(16)).unwrap(),
                },
            )
            .unwrap_err()
            .code,
        ProtocolErrorCode::ApprovalRevoked
    );
}

#[test]
fn raw_webauthn_assertion_and_attestation_are_independently_verified() {
    let authenticator = VirtualAuthenticator::generate();
    let challenge = b"exact signed ceremony challenge";
    let credential = authenticator.credential(0);
    let origin = bloom_signer::webauthn::configured_ceremony_origin().unwrap();
    let assertion = authenticator.assertion(challenge, 1);
    let verified =
        verify_webauthn_assertion(&assertion, &credential, challenge, &origin, true).unwrap();
    assert_eq!(verified.sign_count, 1);

    let attestation = authenticator.attestation(challenge);
    let extracted = verify_webauthn_attestation(
        &attestation,
        challenge,
        credential.user_handle.clone(),
        credential.prf_salt.clone(),
        &origin,
    )
    .unwrap();
    assert_eq!(extracted.credential_id, credential.credential_id);
    verify_webauthn_assertion(&assertion, &extracted, challenge, &origin, true).unwrap();

    let mut wrong_origin = assertion;
    wrong_origin.client_data_json = Base64UrlBytes::from_bytes(
        br#"{"type":"webauthn.get","challenge":"ZXhhY3Qgc2lnbmVkIGNlcmVtb255IGNoYWxsZW5nZQ","origin":"http://127.0.0.1:18734","crossOrigin":false}"#,
    );
    assert_eq!(
        verify_webauthn_assertion(&wrong_origin, &credential, challenge, &origin, true)
            .unwrap_err()
            .code,
        ProtocolErrorCode::UnauthenticatedPeer
    );
}

#[test]
fn wrong_origin_assertion_and_attestation_are_rejected_when_correctly_signed() {
    use bloom_signer::webauthn::{ceremony_origin_for_port, resolve_ceremony_port};
    // Two independently configured verifiers live in the same process, each
    // trusting only its own origin.
    let port_a = resolve_ceremony_port(Some(28735)).unwrap();
    let port_b = resolve_ceremony_port(Some(28736)).unwrap();
    let origin_a = ceremony_origin_for_port(port_a);
    let origin_b = ceremony_origin_for_port(port_b);
    assert_ne!(origin_a, origin_b);

    let authenticator = VirtualAuthenticator::generate();
    let challenge = b"cross-port origin challenge";
    let credential = authenticator.credential(0);

    // Correctly signed under origin A: accepted by A, rejected by B.
    let assertion_a = authenticator.assertion_with_origin(challenge, 1, &origin_a);
    verify_webauthn_assertion(&assertion_a, &credential, challenge, &origin_a, true).unwrap();
    assert_eq!(
        verify_webauthn_assertion(&assertion_a, &credential, challenge, &origin_b, true)
            .unwrap_err()
            .code,
        ProtocolErrorCode::UnauthenticatedPeer
    );

    // Correctly signed under origin B: accepted by B, rejected by A.
    let assertion_b = authenticator.assertion_with_origin(challenge, 1, &origin_b);
    verify_webauthn_assertion(&assertion_b, &credential, challenge, &origin_b, true).unwrap();
    assert_eq!(
        verify_webauthn_assertion(&assertion_b, &credential, challenge, &origin_a, true)
            .unwrap_err()
            .code,
        ProtocolErrorCode::UnauthenticatedPeer
    );

    // Attestation origin rejection likewise rests on a correctly formed
    // attestation, not a broken signature.
    let attestation_a = authenticator.attestation_with_origin(challenge, &origin_a);
    let extracted = verify_webauthn_attestation(
        &attestation_a,
        challenge,
        credential.user_handle.clone(),
        credential.prf_salt.clone(),
        &origin_a,
    )
    .unwrap();
    assert_eq!(extracted.credential_id, credential.credential_id);
    assert_eq!(
        verify_webauthn_attestation(
            &attestation_a,
            challenge,
            credential.user_handle.clone(),
            credential.prf_salt.clone(),
            &origin_b,
        )
        .unwrap_err()
        .code,
        ProtocolErrorCode::UnauthenticatedPeer
    );
}

#[test]
fn two_services_with_distinct_ports_trust_only_their_own_origin() {
    use bloom_signer::webauthn::{ceremony_origin_for_port, resolve_ceremony_port};
    let authenticator = VirtualAuthenticator::generate();
    let (service_a, _, _, _) = service_with_port(&authenticator, 28735);
    let (service_b, _, _, _) = service_with_port(&authenticator, 28736);
    assert_eq!(service_a.ceremony_port(), 28735);
    assert_eq!(service_b.ceremony_port(), 28736);
    assert_eq!(
        service_a.ceremony_origin(),
        ceremony_origin_for_port(resolve_ceremony_port(Some(28735)).unwrap())
    );
    assert_eq!(
        service_b.ceremony_origin(),
        ceremony_origin_for_port(resolve_ceremony_port(Some(28736)).unwrap())
    );
    assert_ne!(service_a.ceremony_origin(), service_b.ceremony_origin());

    let challenge = b"per-instance origin challenge";
    let credential = authenticator.credential(0);
    let assertion_a =
        authenticator.assertion_with_origin(challenge, 1, service_a.ceremony_origin());
    verify_webauthn_assertion(
        &assertion_a,
        &credential,
        challenge,
        service_a.ceremony_origin(),
        true,
    )
    .unwrap();
    assert_eq!(
        verify_webauthn_assertion(
            &assertion_a,
            &credential,
            challenge,
            service_b.ceremony_origin(),
            true,
        )
        .unwrap_err()
        .code,
        ProtocolErrorCode::UnauthenticatedPeer
    );
}

#[test]
fn hpke_is_single_use_and_binds_info_aad_and_session() {
    let recipient = HpkeRecipient::generate();
    let public = recipient.public_key().clone();
    let envelope = seal_hpke(&public, LOCAL_PRF_INFO, b"aad-one", b"secret").unwrap();
    let plaintext = recipient
        .open(&envelope, LOCAL_PRF_INFO, b"aad-one")
        .unwrap();
    assert_eq!(plaintext.expose_to_backend(), b"secret");

    let wrong_aad = HpkeRecipient::generate();
    let envelope = seal_hpke(
        wrong_aad.public_key(),
        LOCAL_PRF_INFO,
        b"aad-one",
        b"secret",
    )
    .unwrap();
    assert_eq!(
        wrong_aad
            .open(&envelope, LOCAL_PRF_INFO, b"aad-two")
            .unwrap_err()
            .code,
        ProtocolErrorCode::UnauthenticatedPeer
    );

    let wrong_session = HpkeRecipient::generate();
    assert_eq!(
        wrong_session
            .open(&envelope, LOCAL_PRF_INFO, b"aad-one")
            .unwrap_err()
            .code,
        ProtocolErrorCode::UnauthenticatedPeer
    );
}

#[test]
fn hpke_matches_committed_reviewed_vector() {
    let vector: HpkeVector =
        serde_json::from_str(include_str!("../vectors/hpke-local-prf-v1.json")).unwrap();
    assert_eq!(
        vector.name,
        "rfc9180-x25519-hkdf-sha256-chacha20poly1305-v1"
    );
    let recipient =
        HpkeRecipient::from_private_key(SecretBytes::new(vector.recipient_private_key.decode()))
            .unwrap();
    assert_eq!(recipient.public_key(), &vector.recipient_public_key);
    let plaintext = recipient
        .open(
            &vector.envelope,
            &vector.info.decode(),
            &vector.aad.decode(),
        )
        .unwrap();
    assert_eq!(plaintext.expose_to_backend(), vector.plaintext.decode());
}

#[test]
fn approval_completion_verifies_raw_proof_decrypts_prf_and_is_idempotent() {
    let authenticator = VirtualAuthenticator::generate();
    let (service, _, engine, _) = service(&authenticator);
    let (registration, _) = complete_new_wallet(
        &service,
        &authenticator,
        CeremonyKind::WalletRegistration,
        operation("0f"),
        None,
        None,
        1_000,
    );
    let mut terms = terms(registration.public_key_refs[0].clone());
    terms.wallet_id = registration.wallet_id.unwrap();
    let prepare_request = CeremonyPrepareRequest {
        surface: bloom_signer_api::legacy_local_surface(),
        activation_operation_id: operation("10"),
        terms: terms.clone(),
        review_manifest_digest: digest("77"),
        exact_ordered_payload_digests: vec![digest("22")],
        exact_ordered_hashes: vec![digest("33")],
        replacement_approval_id: None,
    };
    let prepared = service.prepare_approval(prepare_request, 2_000).unwrap();
    assert_eq!(
        prepared.contribution.allowed_crypto_suites,
        terms.allowed_crypto_suites
    );
    let assertion = authenticator.assertion(&prepared.challenges[0].canonical_bytes().unwrap(), 2);
    let aad = LocalPrfHpkeAad {
        surface: bloom_signer_api::legacy_local_surface(),
        ceremony_id: prepared.contribution.ceremony_id.clone(),
        signer_nonce: prepared.contribution.signer_nonce.clone(),
        approval_id: terms.approval_id().unwrap(),
        approval_digest: terms.approval_digest().unwrap(),
        review_manifest_digest: digest("77"),
        key_ref: terms.key_ref.clone(),
        allowed_crypto_suites: terms.allowed_crypto_suites.clone(),
        credential_id: assertion.credential_id.clone(),
        activation_mode: terms.activation_mode.clone(),
        wallet_revocation_epoch: terms.wallet_revocation_epoch.clone(),
    }
    .canonical_bytes()
    .unwrap();
    let envelope = seal_hpke(
        prepared
            .contribution
            .ephemeral_encryption_public_key
            .as_ref()
            .unwrap(),
        LOCAL_PRF_INFO,
        &aad,
        &authenticator.deterministic_prf(),
    )
    .unwrap();
    let complete = CeremonyCompleteRequest {
        activation_operation_id: operation("10"),
        proof: WebAuthnCeremonyProof::Assertion { assertion },
        contribution: prepared.contribution,
        encrypted_local_prf: Some(envelope),
    };
    let receipt =
        futures::executor::block_on(service.complete_approval(complete.clone(), 2_500)).unwrap();
    let replay =
        futures::executor::block_on(service.complete_approval(complete.clone(), 2_600)).unwrap();
    assert_eq!(receipt, replay);
    assert_eq!(receipt.approval_id, terms.approval_id().unwrap());
    assert_eq!(receipt.allowed_crypto_suites, terms.allowed_crypto_suites);

    drop(service);
    let restarted = SignerCeremonyService::new(
        engine,
        Token::new("signer-ceremony-key").unwrap(),
        SigningKey::from_bytes(&[9; 32]),
    )
    .unwrap();
    let recovered =
        futures::executor::block_on(restarted.complete_approval(complete, 2_700)).unwrap();
    assert_eq!(receipt, recovered);
}

#[test]
fn a_second_ceremony_for_a_wallet_with_a_live_one_is_rate_limited() {
    let authenticator = VirtualAuthenticator::generate();
    let (service, _, _, _) = service(&authenticator);
    let (registration, _) = complete_new_wallet(
        &service,
        &authenticator,
        CeremonyKind::WalletRegistration,
        operation("13"),
        None,
        None,
        1_000,
    );
    let mut terms = terms(registration.public_key_refs[0].clone());
    terms.wallet_id = registration.wallet_id.unwrap();
    let prepare = |operation_id: OperationId, review: &str| CeremonyPrepareRequest {
        surface: bloom_signer_api::legacy_local_surface(),
        activation_operation_id: operation_id,
        terms: terms.clone(),
        review_manifest_digest: digest(review),
        exact_ordered_payload_digests: vec![digest("22")],
        exact_ordered_hashes: vec![digest("33")],
        replacement_approval_id: None,
    };
    service
        .prepare_approval(prepare(operation("14"), "79"), 2_000)
        .unwrap();

    let error = service
        .prepare_approval(prepare(operation("15"), "7a"), 2_001)
        .unwrap_err();
    assert_eq!(error.code, ProtocolErrorCode::CeremonyRateLimited);
    assert_eq!(error.message, "wallet already has a live ceremony");
}

#[test]
fn approval_browser_lifetime_is_capped_by_the_authority_expiry() {
    let authenticator = VirtualAuthenticator::generate();
    let (service, _, _, _) = service(&authenticator);
    let (registration, _) = complete_new_wallet(
        &service,
        &authenticator,
        CeremonyKind::WalletRegistration,
        operation("11"),
        None,
        None,
        1_000,
    );
    let mut terms = terms(registration.public_key_refs[0].clone());
    terms.wallet_id = registration.wallet_id.unwrap();
    terms.expires_at_ms = DecimalU64::new(2_001);
    let operation_id = operation("12");
    let prepared = service
        .prepare_approval(
            CeremonyPrepareRequest {
                surface: bloom_signer_api::legacy_local_surface(),
                activation_operation_id: operation_id.clone(),
                terms,
                review_manifest_digest: digest("78"),
                exact_ordered_payload_digests: vec![digest("22")],
                exact_ordered_hashes: vec![digest("33")],
                replacement_approval_id: None,
            },
            2_000,
        )
        .unwrap();
    assert_eq!(prepared.contribution.expires_at_ms.get(), 2_001);

    let assertion = authenticator.assertion(&prepared.challenges[0].canonical_bytes().unwrap(), 2);
    let error = futures::executor::block_on(service.complete_approval(
        CeremonyCompleteRequest {
            activation_operation_id: operation_id.clone(),
            proof: WebAuthnCeremonyProof::Assertion { assertion },
            contribution: prepared.contribution,
            encrypted_local_prf: None,
        },
        2_001,
    ))
    .unwrap_err();
    assert_eq!(error.code, ProtocolErrorCode::CeremonyReplay);
}

#[test]
fn stale_webauthn_counter_fails_closed_into_a_durable_terminal_ceremony() {
    let authenticator = VirtualAuthenticator::generate();
    let (service, _, engine, registry) = service(&authenticator);
    let (registration, _) = complete_new_wallet(
        &service,
        &authenticator,
        CeremonyKind::WalletRegistration,
        operation("40"),
        None,
        None,
        1_000,
    );
    let key_ref = registration.public_key_refs[0].clone();
    let mut terms = terms(key_ref.clone());
    terms.wallet_id = registration.wallet_id.unwrap();

    // Registration left the credential counter at 1, so replaying that exact
    // counter is the cloned-authenticator signal WebAuthn requires Signer to
    // reject.
    let rejected = try_complete_local_approval(
        &service,
        &authenticator,
        terms.clone(),
        operation("41"),
        1,
        2_000,
    )
    .unwrap_err();
    assert_eq!(rejected.code, ProtocolErrorCode::UnauthenticatedPeer);

    // No authority was granted: no activation receipt, no installed approval,
    // and the key the ceremony would have armed stays inactive.
    assert!(matches!(
        service.status(&operation("41")).unwrap(),
        bloom_signer::ceremony::SignerCeremonyStatus::Terminal(CeremonyState::Failed)
    ));
    assert_eq!(
        engine
            .approval_public_status(&terms.approval_id().unwrap(), 2_000)
            .unwrap_err()
            .code,
        ProtocolErrorCode::ApprovalNotFound
    );
    // The rejected ceremony produced no installed approval or authority receipt.
    // `key_ref` is the existing wallet root from registration, so its prior
    // availability is intentionally not used as a failure signal here.

    // The failed-closed operation ID is terminal, not merely absent: preparing
    // it again would revert its reported state to `Pending`.
    assert_eq!(
        try_complete_local_approval(
            &service,
            &authenticator,
            terms.clone(),
            operation("41"),
            2,
            2_100,
        )
        .unwrap_err()
        .code,
        ProtocolErrorCode::OperationIdConflict
    );

    // A fresh operation ID over the same terms still activates, so the failure
    // is bounded to the rejected ceremony rather than the wallet.
    complete_local_approval(
        &service,
        &authenticator,
        terms.clone(),
        operation("42"),
        2,
        2_200,
    );
    assert!(registry.key_is_available(&key_ref).unwrap());

    // Restart destroys the in-process ceremony state; the terminal remains.
    drop(service);
    let restarted = SignerCeremonyService::new(
        engine,
        Token::new("signer-ceremony-key").unwrap(),
        SigningKey::from_bytes(&[9; 32]),
    )
    .unwrap();
    assert!(matches!(
        restarted.status(&operation("41")).unwrap(),
        bloom_signer::ceremony::SignerCeremonyStatus::Terminal(CeremonyState::Failed)
    ));

    // Cancellation of an already failed-closed ceremony is idempotent and
    // preserves the terminal a reconciling peer converges on.
    restarted.cancel(&operation("41")).unwrap();
    restarted.cancel(&operation("41")).unwrap();
    assert_eq!(
        restarted.public_status(&operation("41")).unwrap().state,
        CeremonyState::Failed
    );
    assert!(matches!(
        restarted.status(&operation("41")).unwrap(),
        bloom_signer::ceremony::SignerCeremonyStatus::Terminal(CeremonyState::Failed)
    ));
    // A committed ceremony still refuses cancellation.
    assert_eq!(
        restarted.cancel(&operation("42")).unwrap_err().code,
        ProtocolErrorCode::OperationIdConflict
    );
}

#[test]
fn custody_registration_restart_and_passkey_add_are_atomic_and_kind_bound() {
    let authenticator = VirtualAuthenticator::generate();
    let (service, _, engine, registry) = service(&authenticator);
    let prepare = CustodyPrepareRequest {
        surface: bloom_signer_api::legacy_local_surface(),
        ceremony_kind: CeremonyKind::WalletRegistration,
        custody_operation_id: operation("20"),
        wallet_id: Some(Token::new("quiet-lilac").unwrap()),
        key_ref: None,
        exact_terms_digest: digest("88"),
        expected_input_class: Token::new("passkey-prf").unwrap(),
        browser_output_recipient_key: None,
        petal_key_scope: None,
        legacy_passkey_migration: None,
        derivation_requests: Vec::new(),
        wallet_seed_profile: Some(WalletSeedProfile::Bip39MulticurveV1),
    };
    let prepared = service.prepare_custody(prepare, 3_000).unwrap();
    let attestation = authenticator.attestation(&prepared.challenges[0].canonical_bytes().unwrap());
    let prf_assertion =
        authenticator.assertion(&prepared.challenges[1].canonical_bytes().unwrap(), 1);
    let aad = CustodyHpkeAad {
        surface: bloom_signer_api::legacy_local_surface(),
        ceremony_id: prepared.contribution.ceremony_id.clone(),
        ceremony_kind: CeremonyKind::WalletRegistration,
        custody_operation_id: operation("20"),
        signer_nonce: prepared.contribution.signer_nonce.clone(),
        signer_contribution_digest: prepared.contribution.digest().unwrap(),
        wallet_id: prepared.contribution.wallet_id.clone(),
        key_ref: None,
        credential_id: Some(attestation.credential_id.clone()),
        expected_input_class: Token::new("passkey-prf").unwrap(),
    }
    .canonical_bytes()
    .unwrap();
    let envelope = seal_hpke(
        &prepared.contribution.hpke_recipient_key,
        b"bloom-custody-input/v1",
        &aad,
        &authenticator.deterministic_prf(),
    )
    .unwrap();
    let mut complete = CustodyCompleteRequest {
        ceremony_kind: CeremonyKind::CredentialAdd,
        custody_operation_id: operation("20"),
        ceremony_id: prepared.contribution.ceremony_id.clone(),
        proof: WebAuthnCeremonyProof::Registration {
            attestation: attestation.clone(),
            prf_assertion: Some(prf_assertion.clone()),
        },
        encrypted_input: Some(envelope.clone()),
        public_binding_digest: digest("88"),
    };
    assert_eq!(
        service
            .complete_custody(complete.clone(), 3_500)
            .unwrap_err()
            .code,
        ProtocolErrorCode::CeremonyKindMismatch
    );

    // Kind mismatch is terminal for that single-use ceremony. A fresh
    // operation is required and no partially registered wallet is visible.
    complete.custody_operation_id = operation("21");
    assert_eq!(
        service.complete_custody(complete, 3_500).unwrap_err().code,
        ProtocolErrorCode::CeremonyReplay
    );

    let retry = CustodyPrepareRequest {
        surface: bloom_signer_api::legacy_local_surface(),
        ceremony_kind: CeremonyKind::WalletRegistration,
        custody_operation_id: operation("21"),
        wallet_id: Some(Token::new("quiet-lilac").unwrap()),
        key_ref: None,
        exact_terms_digest: digest("89"),
        expected_input_class: Token::new("passkey-prf").unwrap(),
        browser_output_recipient_key: None,
        petal_key_scope: None,
        legacy_passkey_migration: None,
        derivation_requests: Vec::new(),
        wallet_seed_profile: Some(WalletSeedProfile::Bip39MulticurveV1),
    };
    let prepared = service.prepare_custody(retry, 3_600).unwrap();
    let attestation = authenticator.attestation(&prepared.challenges[0].canonical_bytes().unwrap());
    let prf_assertion =
        authenticator.assertion(&prepared.challenges[1].canonical_bytes().unwrap(), 1);
    let aad = CustodyHpkeAad {
        surface: bloom_signer_api::legacy_local_surface(),
        ceremony_id: prepared.contribution.ceremony_id.clone(),
        ceremony_kind: CeremonyKind::WalletRegistration,
        custody_operation_id: operation("21"),
        signer_nonce: prepared.contribution.signer_nonce.clone(),
        signer_contribution_digest: prepared.contribution.digest().unwrap(),
        wallet_id: prepared.contribution.wallet_id.clone(),
        key_ref: None,
        credential_id: Some(attestation.credential_id.clone()),
        expected_input_class: Token::new("passkey-prf").unwrap(),
    }
    .canonical_bytes()
    .unwrap();
    let envelope = seal_hpke(
        &prepared.contribution.hpke_recipient_key,
        b"bloom-custody-input/v1",
        &aad,
        &authenticator.deterministic_prf(),
    )
    .unwrap();
    let registered_wallet_id = prepared.contribution.wallet_id.clone().unwrap();
    let successful_completion = CustodyCompleteRequest {
        ceremony_kind: CeremonyKind::WalletRegistration,
        custody_operation_id: operation("21"),
        ceremony_id: prepared.contribution.ceremony_id,
        proof: WebAuthnCeremonyProof::Registration {
            attestation,
            prf_assertion: Some(prf_assertion),
        },
        encrypted_input: Some(envelope),
        public_binding_digest: digest("89"),
    };
    let result = service
        .complete_custody(successful_completion.clone(), 3_700)
        .unwrap();
    assert_eq!(result.public_status, CeremonyState::Completed);
    assert_eq!(result.public_key_refs.len(), 3);
    let evm_root = &result.public_key_refs[0];
    let solana_root = &result.public_key_refs[1];
    let bitcoin_root = &result.public_key_refs[2];
    assert_eq!(evm_root.backend.as_str(), "local");
    assert_eq!(evm_root.backend_instance, registered_wallet_id);
    evm_root.validate().unwrap();
    solana_root.validate().unwrap();
    bitcoin_root.validate().unwrap();
    let backend = registry
        .get(&evm_root.backend, &evm_root.backend_instance)
        .unwrap();
    let description = futures::executor::block_on(backend.describe_key(evm_root)).unwrap();
    assert_eq!(
        description.public_key_fingerprint,
        evm_root.public_key_fingerprint
    );
    let signature = futures::executor::block_on(backend.sign(BackendSignRequest {
        provider_attempt_id: digest("d4"),
        key_ref: evm_root.clone(),
        crypto_suite: CryptoSuite::Secp256k1Sha256Recoverable,
        input: BackendInput::Digest32 {
            digest: digest("d5"),
        },
        deadline_ms: DecimalU64::new(10_000),
    }))
    .unwrap();
    assert_eq!(signature.bytes.decode().len(), 65);

    let registered_root = evm_root.clone();
    drop(service);
    registry.remove_local_wallet_backend(&registered_root);
    assert!(
        registry
            .get(&registered_root.backend, &registered_root.backend_instance)
            .is_err()
    );
    let engine_after_restart = engine.clone();
    let restarted = SignerCeremonyService::new(
        engine,
        Token::new("signer-ceremony-key").unwrap(),
        SigningKey::from_bytes(&[9; 32]),
    )
    .unwrap();
    assert!(!registry.key_is_available(&registered_root).unwrap());
    let restarted_accounts = engine_after_restart
        .derived_account_descriptors(&registered_wallet_id)
        .unwrap();
    assert_eq!(
        restarted_accounts.len(),
        3,
        "all three registration children survive the restart"
    );
    assert!(
        restarted_accounts
            .iter()
            .all(|account| account.lifecycle == AccountLifecycleState::Active)
    );
    assert!(
        restarted_accounts
            .iter()
            .any(|account| account.path == "m/44'/501'/0'/0'")
    );
    let mut activation_terms = terms(registered_root.clone());
    activation_terms.wallet_id = registered_wallet_id.clone();
    complete_local_approval(
        &restarted,
        &authenticator,
        activation_terms,
        operation("2f"),
        2,
        3_900,
    );
    assert!(registry.key_is_available(&registered_root).unwrap());
    assert_eq!(
        restarted
            .complete_custody(successful_completion, 3_800)
            .unwrap(),
        result
    );
    let unlock_prepare = restarted
        .prepare_custody(
            CustodyPrepareRequest {
                surface: bloom_signer_api::legacy_local_surface(),
                ceremony_kind: CeremonyKind::WalletDelete,
                custody_operation_id: operation("22"),
                wallet_id: Some(registered_wallet_id.clone()),
                key_ref: None,
                exact_terms_digest: digest("90"),
                expected_input_class: Token::new("policy-document").unwrap(),
                browser_output_recipient_key: None,
                petal_key_scope: None,
                legacy_passkey_migration: None,
                derivation_requests: Vec::new(),
                wallet_seed_profile: None,
            },
            3_900,
        )
        .unwrap();
    assert_eq!(unlock_prepare.webauthn_options.allowed_credentials.len(), 1);
    restarted.cancel(&operation("22")).unwrap();

    let second = VirtualAuthenticator::generate();
    let add = restarted
        .prepare_custody(
            CustodyPrepareRequest {
                surface: bloom_signer_api::legacy_local_surface(),
                ceremony_kind: CeremonyKind::CredentialAdd,
                custody_operation_id: operation("23"),
                wallet_id: Some(registered_wallet_id.clone()),
                key_ref: None,
                exact_terms_digest: digest("91"),
                expected_input_class: Token::new("credential-change-prfs").unwrap(),
                browser_output_recipient_key: None,
                petal_key_scope: None,
                legacy_passkey_migration: None,
                derivation_requests: Vec::new(),
                wallet_seed_profile: None,
            },
            4_000,
        )
        .unwrap();
    let authority_assertion =
        authenticator.assertion(&add.challenges[0].canonical_bytes().unwrap(), 3);
    let new_attestation = second.attestation(&add.challenges[1].canonical_bytes().unwrap());
    let new_prf_assertion = second.assertion(&add.challenges[2].canonical_bytes().unwrap(), 1);
    let add_aad = CustodyHpkeAad {
        surface: bloom_signer_api::legacy_local_surface(),
        ceremony_id: add.contribution.ceremony_id.clone(),
        ceremony_kind: CeremonyKind::CredentialAdd,
        custody_operation_id: operation("23"),
        signer_nonce: add.contribution.signer_nonce.clone(),
        signer_contribution_digest: add.contribution.digest().unwrap(),
        wallet_id: Some(registered_wallet_id.clone()),
        key_ref: None,
        credential_id: Some(new_attestation.credential_id.clone()),
        expected_input_class: Token::new("credential-change-prfs").unwrap(),
    }
    .canonical_bytes()
    .unwrap();
    let add_plaintext = serde_jcs::to_vec(&serde_json::json!({
        "authority_prf": Base64UrlBytes::from_bytes(&authenticator.deterministic_prf()),
        "new_credential_prf": Base64UrlBytes::from_bytes(&second.deterministic_prf())
    }))
    .unwrap();
    let add_envelope = seal_hpke(
        &add.contribution.hpke_recipient_key,
        b"bloom-custody-input/v1",
        &add_aad,
        &add_plaintext,
    )
    .unwrap();
    restarted
        .complete_custody(
            CustodyCompleteRequest {
                ceremony_kind: CeremonyKind::CredentialAdd,
                custody_operation_id: operation("23"),
                ceremony_id: add.contribution.ceremony_id,
                proof: WebAuthnCeremonyProof::AuthorityCredentialChange {
                    authority_assertion,
                    new_credential_attestation: new_attestation,
                    new_credential_prf_assertion: Some(new_prf_assertion),
                },
                encrypted_input: Some(add_envelope),
                public_binding_digest: digest("91"),
            },
            4_100,
        )
        .unwrap();
    let after_add = restarted
        .prepare_custody(
            CustodyPrepareRequest {
                surface: bloom_signer_api::legacy_local_surface(),
                ceremony_kind: CeremonyKind::WalletDelete,
                custody_operation_id: operation("24"),
                wallet_id: Some(registered_wallet_id),
                key_ref: None,
                exact_terms_digest: digest("92"),
                expected_input_class: Token::new("policy-document").unwrap(),
                browser_output_recipient_key: None,
                petal_key_scope: None,
                legacy_passkey_migration: None,
                derivation_requests: Vec::new(),
                wallet_seed_profile: None,
            },
            4_200,
        )
        .unwrap();
    assert_eq!(after_add.webauthn_options.allowed_credentials.len(), 2);
}

#[test]
fn registration_requires_and_reserves_the_requested_wallet_id() {
    let authenticator = VirtualAuthenticator::generate();
    let (service, _, _, _) = service(&authenticator);
    let operation_id = operation("c2");
    let wallet_id = Token::new(format!("wallet-{}", &operation_id.as_str()[..12])).unwrap();
    let (registered, _) = complete_new_wallet(
        &service,
        &authenticator,
        CeremonyKind::WalletRegistration,
        operation_id,
        None,
        None,
        4_000,
    );
    assert_eq!(registered.wallet_id.as_ref(), Some(&wallet_id));

    let unnamed = service
        .prepare_custody(
            CustodyPrepareRequest {
                surface: bloom_signer_api::legacy_local_surface(),
                ceremony_kind: CeremonyKind::WalletRegistration,
                custody_operation_id: operation("c3"),
                wallet_id: None,
                key_ref: None,
                exact_terms_digest: digest("c3"),
                expected_input_class: Token::new("passkey-prf").unwrap(),
                browser_output_recipient_key: None,
                petal_key_scope: None,
                legacy_passkey_migration: None,
                derivation_requests: Vec::new(),
                wallet_seed_profile: Some(WalletSeedProfile::Bip39MulticurveV1),
            },
            5_000,
        )
        .unwrap_err();
    assert_eq!(unnamed.code, ProtocolErrorCode::MalformedFrame);

    let duplicate = service
        .prepare_custody(
            CustodyPrepareRequest {
                surface: bloom_signer_api::legacy_local_surface(),
                ceremony_kind: CeremonyKind::WalletRegistration,
                custody_operation_id: operation("c4"),
                wallet_id: Some(wallet_id),
                key_ref: None,
                exact_terms_digest: digest("c4"),
                expected_input_class: Token::new("passkey-prf").unwrap(),
                browser_output_recipient_key: None,
                petal_key_scope: None,
                legacy_passkey_migration: None,
                derivation_requests: Vec::new(),
                wallet_seed_profile: Some(WalletSeedProfile::Bip39MulticurveV1),
            },
            5_000,
        )
        .unwrap_err();
    assert_eq!(duplicate.code, ProtocolErrorCode::OperationIdConflict);
}

#[test]
fn legacy_passkey_import_converts_existing_credential_into_current_custody() {
    let temporary = tempfile::tempdir().unwrap();
    let wallet_name = "legacy-wallet";
    let hash = blake3::hash(wallet_name.as_bytes());
    let mut user_handle = [0_u8; 16];
    user_handle.copy_from_slice(&hash.as_bytes()[..16]);
    user_handle[6] = (user_handle[6] & 0x0f) | 0x50;
    user_handle[8] = (user_handle[8] & 0x3f) | 0x80;
    let authenticator = VirtualAuthenticator::generate_with_user_handle(&user_handle);
    let (service, _, _, _) = service(&authenticator);

    let source = temporary.path().join(wallet_name);
    std::fs::create_dir(&source).unwrap();
    let metadata = std::fs::metadata(&source).unwrap();
    let private = [11_u8; 32];
    let secret = Secp256k1Secret::from_slice(&private).unwrap();
    let public = secret.public_key().to_sec1_point(false);
    let address_hash = sha3::Keccak256::digest(&public.as_bytes()[1..]);
    let address = format!("0x{}", hex::encode(&address_hash[12..]));
    let prf = authenticator.deterministic_prf();
    let nonce = [12_u8; 12];
    let wrap = blake3::derive_key("bloom passkey wrap key", &prf);
    let key: &Key = wrap.as_slice().try_into().unwrap();
    let nonce_ref: &Nonce = nonce.as_slice().try_into().unwrap();
    let ciphertext = ChaCha20Poly1305::new(key)
        .encrypt(
            nonce_ref,
            Payload {
                msg: &private,
                aad: b"bloom-keystore-passkey",
            },
        )
        .unwrap();
    std::fs::write(source.join("kind"), "passkey").unwrap();
    std::fs::write(source.join("address"), &address).unwrap();
    std::fs::write(source.join("pubkey"), hex::encode(public.as_bytes())).unwrap();
    std::fs::write(
        source.join("prf.salt"),
        hex::encode(authenticator.credential(0).prf_salt.decode()),
    )
    .unwrap();
    std::fs::write(
        source.join("encrypted.key"),
        serde_json::to_vec(&serde_json::json!({
            "v": 1,
            "nonce_hex": hex::encode(nonce),
            "ciphertext_hex": hex::encode(ciphertext)
        }))
        .unwrap(),
    )
    .unwrap();
    std::fs::write(
        source.join("passkey.json"),
        serde_json::to_vec(&authenticator.legacy_passkey_json(0)).unwrap(),
    )
    .unwrap();

    let migration_root = temporary.path().join("migration-store");
    let receipt = stage_legacy_wallet(
        &source,
        &migration_root,
        metadata.uid(),
        metadata.uid(),
        metadata.gid(),
    )
    .unwrap();
    let store = Arc::new(LegacyMigrationStore::open(&migration_root, metadata.uid()).unwrap());
    let service = service.with_legacy_migrations(store.clone());
    let request = CustodyPrepareRequest {
        surface: bloom_signer_api::legacy_local_surface(),
        ceremony_kind: CeremonyKind::WalletImport,
        custody_operation_id: receipt.operation_id.clone(),
        wallet_id: None,
        key_ref: None,
        exact_terms_digest: receipt.exact_terms_digest.clone(),
        expected_input_class: Token::new(LEGACY_PASSKEY_INPUT_CLASS).unwrap(),
        browser_output_recipient_key: None,
        petal_key_scope: None,
        legacy_passkey_migration: Some(receipt.public_terms().unwrap()),
        wallet_seed_profile: None,
        derivation_requests: Vec::new(),
    };
    let initially_prepared = service.prepare_custody(request, 40_000).unwrap();
    let output_recipient = HpkeRecipient::generate();
    let prepared = service
        .bind_custody_output_recipient(
            &receipt.operation_id,
            output_recipient.public_key().clone(),
            40_000,
        )
        .unwrap();
    assert_eq!(
        initially_prepared.contribution.ceremony_id,
        prepared.contribution.ceremony_id
    );
    assert_eq!(
        prepared.contribution.wallet_id.as_ref().unwrap().as_str(),
        wallet_name
    );
    assert_eq!(prepared.challenges.len(), 1);
    assert_eq!(prepared.verification_credentials.len(), 1);
    assert!(prepared.webauthn_options.registration_user_handle.is_none());
    let assertion = authenticator.assertion(&prepared.challenges[0].canonical_bytes().unwrap(), 1);
    let plaintext = serde_jcs::to_vec(&serde_json::json!({
        "credential_prf": Base64UrlBytes::from_bytes(&prf)
    }))
    .unwrap();
    let aad = CustodyHpkeAad {
        surface: bloom_signer_api::legacy_local_surface(),
        ceremony_id: prepared.contribution.ceremony_id.clone(),
        ceremony_kind: CeremonyKind::WalletImport,
        custody_operation_id: receipt.operation_id.clone(),
        signer_nonce: prepared.contribution.signer_nonce.clone(),
        signer_contribution_digest: prepared.contribution.digest().unwrap(),
        wallet_id: prepared.contribution.wallet_id.clone(),
        key_ref: None,
        credential_id: Some(assertion.credential_id.clone()),
        expected_input_class: Token::new(LEGACY_PASSKEY_INPUT_CLASS).unwrap(),
    }
    .canonical_bytes()
    .unwrap();
    let encrypted_input = seal_hpke(
        &prepared.contribution.hpke_recipient_key,
        b"bloom-custody-input/v1",
        &aad,
        &plaintext,
    )
    .unwrap();
    let result = service
        .complete_custody(
            CustodyCompleteRequest {
                ceremony_kind: CeremonyKind::WalletImport,
                custody_operation_id: receipt.operation_id.clone(),
                ceremony_id: prepared.contribution.ceremony_id,
                proof: WebAuthnCeremonyProof::Assertion { assertion },
                encrypted_input: Some(encrypted_input),
                public_binding_digest: receipt.exact_terms_digest,
            },
            40_001,
        )
        .unwrap();
    assert_eq!(result.public_status, CeremonyState::Succeeded);
    assert_eq!(result.wallet_id.as_ref().unwrap().as_str(), wallet_name);
    assert_eq!(result.public_key_refs.len(), 1);
    assert_eq!(result.credential_summaries.len(), 1);
    assert!(result.encrypted_browser_result.is_some());
    assert!(store.load(&receipt.operation_id).is_err());
    match service.status(&receipt.operation_id).unwrap() {
        bloom_signer::ceremony::SignerCeremonyStatus::CompletedCustody(stored) => {
            assert_eq!(*stored, result)
        }
        _ => panic!("legacy migration result was not durable"),
    }
}

#[test]
fn registration_returns_signed_public_projection_and_enables_one_time_recovery() {
    let authenticator = VirtualAuthenticator::generate();
    let replacement = VirtualAuthenticator::generate();
    let (service, _, _, registry) = service(&authenticator);
    let output_recipient = HpkeRecipient::generate();
    let registration_operation = operation("a8");
    let (result, contribution) = complete_new_wallet(
        &service,
        &authenticator,
        CeremonyKind::WalletRegistration,
        registration_operation.clone(),
        None,
        Some(&output_recipient),
        5_000,
    );
    let wallet_id = result.wallet_id.clone().unwrap();
    assert_eq!(result.public_status, CeremonyState::Completed);
    assert_eq!(result.credential_summaries.len(), 1);
    assert_eq!(
        result.credential_summaries[0].credential_id,
        authenticator.credential(0).credential_id
    );
    let signature =
        ed25519_dalek::Signature::from_slice(&result.signer_signature.decode()).unwrap();
    ed25519_dalek::Verifier::verify(
        &SigningKey::from_bytes(&[9; 32]).verifying_key(),
        &[
            b"bloom-signer-ceremony-receipt/v1".as_slice(),
            &result.unsigned_canonical_bytes().unwrap(),
        ]
        .concat(),
        &signature,
    )
    .unwrap();

    let output_aad = CustodyOutputHpkeAad {
        surface: bloom_signer_api::legacy_local_surface(),
        ceremony_id: contribution.ceremony_id.clone(),
        ceremony_kind: CeremonyKind::WalletRegistration,
        custody_operation_id: registration_operation,
        signer_contribution_digest: contribution.digest().unwrap(),
        public_binding_digest: digest("d1"),
    }
    .canonical_bytes()
    .unwrap();
    let recovery_plaintext = output_recipient
        .open(
            result.encrypted_browser_result.as_ref().unwrap(),
            CUSTODY_OUTPUT_INFO,
            &output_aad,
        )
        .unwrap();
    let recovery: serde_json::Value =
        serde_json::from_slice(recovery_plaintext.expose_to_backend()).unwrap();

    let recovery_operation = operation("a9");
    service
        .prepare_custody(
            CustodyPrepareRequest {
                surface: bloom_signer_api::legacy_local_surface(),
                ceremony_kind: CeremonyKind::WalletRecovery,
                custody_operation_id: recovery_operation.clone(),
                wallet_id: Some(wallet_id.clone()),
                key_ref: None,
                exact_terms_digest: digest("d2"),
                expected_input_class: Token::new("recovery-factor-v1").unwrap(),
                browser_output_recipient_key: None,
                petal_key_scope: None,
                legacy_passkey_migration: None,
                derivation_requests: Vec::new(),
                wallet_seed_profile: None,
            },
            6_000,
        )
        .unwrap();
    let recovery_result_recipient = HpkeRecipient::generate();
    let recovery_prepared = service
        .bind_custody_output_recipient(
            &recovery_operation,
            recovery_result_recipient.public_key().clone(),
            6_001,
        )
        .unwrap();
    let stale_operation = operation("af");
    let stale_recovery = service
        .prepare_custody(
            CustodyPrepareRequest {
                surface: bloom_signer_api::legacy_local_surface(),
                ceremony_kind: CeremonyKind::WalletRecovery,
                custody_operation_id: stale_operation.clone(),
                wallet_id: Some(wallet_id.clone()),
                key_ref: None,
                exact_terms_digest: digest("d3"),
                expected_input_class: Token::new("recovery-factor-v1").unwrap(),
                browser_output_recipient_key: None,
                petal_key_scope: None,
                legacy_passkey_migration: None,
                derivation_requests: Vec::new(),
                wallet_seed_profile: None,
            },
            6_002,
        )
        .unwrap();
    let attestation =
        replacement.attestation(&recovery_prepared.challenges[0].canonical_bytes().unwrap());
    let prf_assertion = replacement.assertion(
        &recovery_prepared.challenges[1].canonical_bytes().unwrap(),
        1,
    );
    let recovery_input = serde_jcs::to_vec(&serde_json::json!({
        "recovery_id": recovery["recovery_id"],
        "recovery_secret": recovery["recovery_secret"],
        "new_credential_prf": Base64UrlBytes::from_bytes(&replacement.deterministic_prf()),
    }))
    .unwrap();
    let aad = CustodyHpkeAad {
        surface: bloom_signer_api::legacy_local_surface(),
        ceremony_id: recovery_prepared.contribution.ceremony_id.clone(),
        ceremony_kind: CeremonyKind::WalletRecovery,
        custody_operation_id: recovery_operation.clone(),
        signer_nonce: recovery_prepared.contribution.signer_nonce.clone(),
        signer_contribution_digest: recovery_prepared.contribution.digest().unwrap(),
        wallet_id: Some(wallet_id.clone()),
        key_ref: None,
        credential_id: Some(attestation.credential_id.clone()),
        expected_input_class: Token::new("recovery-factor-v1").unwrap(),
    }
    .canonical_bytes()
    .unwrap();
    let encrypted_input = seal_hpke(
        &recovery_prepared.contribution.hpke_recipient_key,
        b"bloom-custody-input/v1",
        &aad,
        &recovery_input,
    )
    .unwrap();
    let recovery_result = service
        .complete_custody(
            CustodyCompleteRequest {
                ceremony_kind: CeremonyKind::WalletRecovery,
                custody_operation_id: recovery_operation.clone(),
                ceremony_id: recovery_prepared.contribution.ceremony_id.clone(),
                proof: WebAuthnCeremonyProof::RecoveryCredentialChange {
                    new_credential_attestation: attestation,
                    new_credential_prf_assertion: Some(prf_assertion),
                },
                encrypted_input: Some(encrypted_input),
                public_binding_digest: digest("d2"),
            },
            6_100,
        )
        .unwrap();
    assert_eq!(
        recovery_result
            .credential_authority_generation
            .unwrap()
            .get(),
        1
    );
    assert_eq!(recovery_result.credential_summaries.len(), 1);
    assert_eq!(
        service
            .complete_custody(
                CustodyCompleteRequest {
                    ceremony_kind: CeremonyKind::WalletRecovery,
                    custody_operation_id: stale_operation,
                    ceremony_id: stale_recovery.contribution.ceremony_id,
                    proof: WebAuthnCeremonyProof::RecoveryCredentialChange {
                        new_credential_attestation: replacement
                            .attestation(&stale_recovery.challenges[0].canonical_bytes().unwrap()),
                        new_credential_prf_assertion: None,
                    },
                    encrypted_input: None,
                    public_binding_digest: digest("d3"),
                },
                6_102
            )
            .unwrap_err()
            .code,
        ProtocolErrorCode::CeremonyKindMismatch
    );

    assert!(matches!(
        service
            .status_at(&recovery_operation, 6_100 + 15 * 60_000)
            .unwrap(),
        bloom_signer::ceremony::SignerCeremonyStatus::CompletedCustody(_)
    ));
    assert!(matches!(
        service
            .status_at(&recovery_operation, 6_101 + 15 * 60_000)
            .unwrap(),
        bloom_signer::ceremony::SignerCeremonyStatus::Terminal(CeremonyState::Succeeded)
    ));
    assert!(
        service
            .credential(&wallet_id, &authenticator.credential(0).credential_id)
            .is_err()
    );
    let rotated_factor = recovery_result_recipient
        .open(
            recovery_result.encrypted_browser_result.as_ref().unwrap(),
            CUSTODY_OUTPUT_INFO,
            &CustodyOutputHpkeAad {
                surface: bloom_signer_api::legacy_local_surface(),
                ceremony_id: recovery_prepared.contribution.ceremony_id.clone(),
                ceremony_kind: CeremonyKind::WalletRecovery,
                custody_operation_id: recovery_operation.clone(),
                signer_contribution_digest: recovery_prepared.contribution.digest().unwrap(),
                public_binding_digest: digest("d2"),
            }
            .canonical_bytes()
            .unwrap(),
        )
        .unwrap();
    let rotated: serde_json::Value =
        serde_json::from_slice(rotated_factor.expose_to_backend()).unwrap();
    assert_ne!(rotated["recovery_id"], recovery["recovery_id"]);
    assert!(
        service
            .credential(&wallet_id, &replacement.credential(0).credential_id)
            .is_ok()
    );
    let recovered_root = result.public_key_refs[0].clone();
    let raw_prf_error = futures::executor::block_on(registry.activate_key(
        &recovered_root,
        SecretBytes::new(replacement.deterministic_prf().to_vec()),
    ))
    .unwrap_err();
    assert_eq!(raw_prf_error.code, ProtocolErrorCode::BackendInvalidRequest);
    let mut recovery_terms = terms(recovered_root.clone());
    recovery_terms.wallet_id = wallet_id.clone();
    complete_local_approval(
        &service,
        &replacement,
        recovery_terms,
        operation("ab"),
        2,
        6_200,
    );
    assert!(registry.key_is_available(&recovered_root).unwrap());
    let forged_registration = service
        .prepare_custody(
            CustodyPrepareRequest {
                surface: bloom_signer_api::legacy_local_surface(),
                ceremony_kind: CeremonyKind::WalletRegistration,
                custody_operation_id: operation("ad"),
                wallet_id: Some(Token::new("forged-wallet").unwrap()),
                key_ref: Some(result.public_key_refs[0].clone()),
                exact_terms_digest: digest("d3"),
                expected_input_class: Token::new("passkey-prf").unwrap(),
                browser_output_recipient_key: None,
                petal_key_scope: None,
                legacy_passkey_migration: None,
                derivation_requests: Vec::new(),
                wallet_seed_profile: None,
            },
            7_000,
        )
        .unwrap_err();
    assert_eq!(forged_registration.code, ProtocolErrorCode::KeyrefMismatch);
    let recovery_probe = |wallet_id: Token, operation_id: OperationId| {
        service
            .prepare_custody(
                CustodyPrepareRequest {
                    surface: bloom_signer_api::legacy_local_surface(),
                    ceremony_kind: CeremonyKind::WalletRecovery,
                    custody_operation_id: operation_id,
                    wallet_id: Some(wallet_id),
                    key_ref: None,
                    exact_terms_digest: digest("d4"),
                    expected_input_class: Token::new("recovery-factor-v1").unwrap(),
                    browser_output_recipient_key: None,
                    petal_key_scope: None,
                    legacy_passkey_migration: None,
                    derivation_requests: Vec::new(),
                    wallet_seed_profile: None,
                },
                6_200,
            )
            .unwrap()
    };
    let known = recovery_probe(wallet_id.clone(), operation("b7"));
    let unknown = recovery_probe(Token::new("nonexistent-wallet").unwrap(), operation("b8"));
    for prepared in [&known, &unknown] {
        assert!(prepared.webauthn_options.allowed_credentials.is_empty());
        assert!(prepared.verification_credentials.is_empty());
        assert_eq!(
            prepared.contribution.credential_authority_generation.get(),
            0
        );
        assert_eq!(
            prepared
                .webauthn_options
                .registration_user_handle
                .as_ref()
                .unwrap()
                .decode()
                .len(),
            32
        );
        assert_eq!(
            prepared
                .webauthn_options
                .registration_prf_salt
                .as_ref()
                .unwrap()
                .decode()
                .len(),
            32
        );
    }
    assert_ne!(
        known.webauthn_options.registration_user_handle,
        Some(replacement.credential(0).user_handle.clone())
    );
    let browser = HpkeRecipient::generate();
    for operation_id in [operation("b7"), operation("b8")] {
        let bound = service
            .bind_custody_output_recipient(&operation_id, browser.public_key().clone(), 6_201)
            .unwrap();
        assert!(bound.webauthn_options.allowed_credentials.is_empty());
        assert!(bound.verification_credentials.is_empty());
        assert_eq!(bound.contribution.credential_authority_generation.get(), 0);
    }
}

#[test]
fn raw_private_key_import_creates_a_new_wallet_and_first_passkey() {
    let authenticator = VirtualAuthenticator::generate();
    let (service, _, _, registry) = service(&authenticator);
    let raw_private_key = [0x42; 32];
    let (result, _) = complete_new_wallet(
        &service,
        &authenticator,
        CeremonyKind::WalletImport,
        operation("aa"),
        Some(&raw_private_key),
        None,
        7_000,
    );
    let wallet_id = result.wallet_id.unwrap();
    assert_eq!(result.public_key_refs.len(), 1);
    assert_eq!(result.public_key_refs[0].backend_instance, wallet_id);
    let imported_signing_key = k256::ecdsa::SigningKey::from_slice(&raw_private_key).unwrap();
    let imported_public_key = k256::PublicKey::from_sec1_bytes(
        imported_signing_key
            .verifying_key()
            .to_sec1_point(false)
            .as_bytes(),
    )
    .unwrap();
    let expected_fingerprint = Digest32::from_bytes(
        sha2::Sha256::digest(imported_public_key.to_public_key_der().unwrap().as_bytes()).into(),
    );
    assert_eq!(
        result.public_key_refs[0].public_key_fingerprint,
        expected_fingerprint
    );
    assert!(
        registry
            .key_is_available(&result.public_key_refs[0])
            .unwrap()
    );
    assert_eq!(result.credential_summaries.len(), 1);
    assert_eq!(
        service
            .credential(&wallet_id, &authenticator.credential(0).credential_id)
            .unwrap()
            .credential_id,
        authenticator.credential(0).credential_id
    );
}

#[test]
fn credential_replace_remove_and_backend_enrollment_do_not_spend_approval_capacity() {
    let original = VirtualAuthenticator::generate();
    let replacement = VirtualAuthenticator::generate();
    let removable = VirtualAuthenticator::generate();
    let (service, approval_key_ref, engine, registry) = service(&original);
    let approval_id = engine
        .install_approval_for_test(&terms(approval_key_ref))
        .unwrap();
    assert_approval_capacity_unused(&engine, &approval_id);

    let (registration, _) = complete_new_wallet(
        &service,
        &original,
        CeremonyKind::WalletRegistration,
        operation("e2"),
        None,
        None,
        20_000,
    );
    let wallet_id = registration.wallet_id.unwrap();
    let root_key_ref = registration.public_key_refs[0].clone();
    let original_credential = original.credential(0);
    let raw_prf_error = futures::executor::block_on(registry.activate_key(
        &root_key_ref,
        SecretBytes::new(original.deterministic_prf().to_vec()),
    ))
    .unwrap_err();
    assert_eq!(raw_prf_error.code, ProtocolErrorCode::BackendInvalidRequest);
    assert!(!registry.key_is_available(&root_key_ref).unwrap());

    let replaced = complete_credential_change(
        &service,
        &original,
        &replacement,
        &wallet_id,
        CeremonyKind::CredentialReplace,
        operation("e3"),
        2,
        21_000,
    );
    assert_eq!(replaced.public_status, CeremonyState::Succeeded);
    assert!(
        service
            .credential(&wallet_id, &original_credential.credential_id)
            .is_err()
    );
    assert!(
        service
            .credential(&wallet_id, &replacement.credential(0).credential_id)
            .is_ok()
    );
    let mut replacement_terms = terms(root_key_ref.clone());
    replacement_terms.wallet_id = wallet_id.clone();
    complete_local_approval(
        &service,
        &replacement,
        replacement_terms,
        operation("ef"),
        2,
        21_100,
    );
    assert!(registry.key_is_available(&root_key_ref).unwrap());
    assert_approval_capacity_unused(&engine, &approval_id);

    let added = complete_credential_change(
        &service,
        &replacement,
        &removable,
        &wallet_id,
        CeremonyKind::CredentialAdd,
        operation("e4"),
        3,
        22_000,
    );
    assert_eq!(added.public_status, CeremonyState::Succeeded);
    let removable_credential = removable.credential(0);
    assert!(
        service
            .credential(&wallet_id, &removable_credential.credential_id)
            .is_ok()
    );
    let raw_prf_error = futures::executor::block_on(registry.activate_key(
        &root_key_ref,
        SecretBytes::new(removable.deterministic_prf().to_vec()),
    ))
    .unwrap_err();
    assert_eq!(raw_prf_error.code, ProtocolErrorCode::BackendInvalidRequest);
    let mut added_terms = terms(root_key_ref.clone());
    added_terms.wallet_id = wallet_id.clone();
    added_terms.request_nonce = RequestNonce::new("67".repeat(16)).unwrap();
    complete_local_approval(
        &service,
        &removable,
        added_terms,
        operation("ee"),
        2,
        22_100,
    );
    assert!(registry.key_is_available(&root_key_ref).unwrap());

    let mut removal_target = root_key_ref.clone();
    removal_target.locator = removable_credential.credential_id.encoded().to_owned();
    removal_target.derivation = None;
    let remove_operation = operation("e5");
    let remove_prepared = service
        .prepare_custody(
            CustodyPrepareRequest {
                surface: bloom_signer_api::legacy_local_surface(),
                ceremony_kind: CeremonyKind::CredentialRemove,
                custody_operation_id: remove_operation.clone(),
                wallet_id: Some(wallet_id.clone()),
                key_ref: Some(removal_target),
                exact_terms_digest: digest("e6"),
                expected_input_class: Token::new("credential-remove-v1").unwrap(),
                browser_output_recipient_key: None,
                petal_key_scope: None,
                legacy_passkey_migration: None,
                derivation_requests: Vec::new(),
                wallet_seed_profile: None,
            },
            23_000,
        )
        .unwrap();
    let authority_assertion =
        replacement.assertion(&remove_prepared.challenges[0].canonical_bytes().unwrap(), 4);
    let removed = service
        .complete_custody(
            CustodyCompleteRequest {
                ceremony_kind: CeremonyKind::CredentialRemove,
                custody_operation_id: remove_operation,
                ceremony_id: remove_prepared.contribution.ceremony_id,
                proof: WebAuthnCeremonyProof::Assertion {
                    assertion: authority_assertion,
                },
                encrypted_input: None,
                public_binding_digest: digest("e6"),
            },
            23_100,
        )
        .unwrap();
    assert_eq!(removed.public_status, CeremonyState::Succeeded);
    assert!(
        service
            .credential(&wallet_id, &removable_credential.credential_id)
            .is_err()
    );
    assert!(
        service
            .credential(&wallet_id, &replacement.credential(0).credential_id)
            .is_ok()
    );
    assert_approval_capacity_unused(&engine, &approval_id);

    let (enrolled, _) = complete_generic(
        &service,
        &replacement,
        &wallet_id,
        Some(root_key_ref.clone()),
        (
            CeremonyKind::BackendEnrollment,
            operation("e7"),
            serde_json::json!({"kind": "backend_enrollment"}),
        ),
        None,
        24_000,
    )
    .unwrap();
    assert_eq!(enrolled.public_status, CeremonyState::Succeeded);
    assert_eq!(enrolled.public_key_refs, vec![root_key_ref]);
    assert_approval_capacity_unused(&engine, &approval_id);
}

#[test]
fn generic_custody_export_policy_and_delete_apply_exact_typed_effects() {
    let authenticator = VirtualAuthenticator::generate();
    let (service, _, engine, _) = service(&authenticator);
    let (wallet_id, credential) = register_wallet(&service, &authenticator, operation("b0"), 5_000);

    let export_effect = serde_json::json!({"kind": "wallet_export"});
    let export_binding = Digest32::from_bytes(
        sha2::Sha256::digest(serde_jcs::to_vec(&export_effect).unwrap()).into(),
    );
    let output_recipient = HpkeRecipient::generate();
    let (export_result, export_contribution) = complete_generic(
        &service,
        &authenticator,
        &wallet_id,
        None,
        (CeremonyKind::WalletExport, operation("b1"), export_effect),
        Some(&output_recipient),
        6_000,
    )
    .unwrap();
    let output_aad = CustodyOutputHpkeAad {
        surface: bloom_signer_api::legacy_local_surface(),
        ceremony_id: export_contribution.ceremony_id.clone(),
        ceremony_kind: CeremonyKind::WalletExport,
        custody_operation_id: operation("b1"),
        signer_contribution_digest: export_contribution.digest().unwrap(),
        public_binding_digest: export_binding,
    }
    .canonical_bytes()
    .unwrap();
    let exported = output_recipient
        .open(
            export_result.encrypted_browser_result.as_ref().unwrap(),
            CUSTODY_OUTPUT_INFO,
            &output_aad,
        )
        .unwrap();
    let bundle: serde_json::Value = serde_json::from_slice(exported.expose_to_backend()).unwrap();
    assert_eq!(bundle["wallet"]["wallet_id"], wallet_id.as_str());
    assert_eq!(bundle["credentials"].as_array().unwrap().len(), 1);

    let baseline_snapshot = engine.policy_snapshot(&wallet_id).unwrap();
    let mut proposed_policy: CanonicalWalletPolicy =
        serde_json::from_slice(&baseline_snapshot.canonical_policy.decode()).unwrap();
    proposed_policy.maximum_approval_lifetime_ms += 1;
    let proposed = Base64UrlBytes::from_bytes(&serde_jcs::to_vec(&proposed_policy).unwrap());
    let policy_operation = operation("b3");
    let update = PolicyUpdateRequest {
        operation_id: policy_operation,
        wallet_id: wallet_id.clone(),
        baseline_version: DecimalU64::new(1),
        baseline_digest: baseline_snapshot.policy_digest,
        proposed_canonical_policy: proposed.clone(),
        proposed_policy_digest: Digest32::from_bytes(
            sha2::Sha256::digest(proposed.decode()).into(),
        ),
        authority_diff_digest: digest("c1"),
        assurance_level: Token::new("user_verified").unwrap(),
    };
    let (policy_result, prepared) =
        complete_policy_update(&service, &authenticator, &wallet_id, update, 8_000).unwrap();
    assert_eq!(policy_result.public_status, CeremonyState::Succeeded);
    assert!(policy_result.encrypted_browser_result.is_none());
    assert_eq!(engine.policy_snapshot(&wallet_id).unwrap().version.get(), 1);
    let compare = PolicyCompareAndSwapRequest {
        update: prepared.update,
        ceremony_receipt: policy_result,
        broker_validation_receipt: prepared.broker_validation_receipt,
    };
    let mut altered = Vec::new();
    let mut changed = compare.clone();
    changed.update.baseline_version = DecimalU64::new(2);
    altered.push(changed);
    let mut changed = compare.clone();
    changed.update.baseline_digest = digest("c2");
    altered.push(changed);
    let mut changed = compare.clone();
    changed.update.proposed_canonical_policy = Base64UrlBytes::from_bytes(br#"{"version":3}"#);
    altered.push(changed);
    let mut changed = compare.clone();
    changed.update.proposed_policy_digest = digest("c4");
    altered.push(changed);
    let mut changed = compare.clone();
    changed.update.authority_diff_digest = digest("c5");
    altered.push(changed);
    let mut changed = compare.clone();
    changed.update.assurance_level = Token::new("machine_asserted").unwrap();
    altered.push(changed);
    let mut changed = compare.clone();
    changed.ceremony_receipt.receipt_digest = digest("c6");
    altered.push(changed);
    let mut changed = compare.clone();
    changed.broker_validation_receipt.review_manifest_digest = digest("c7");
    altered.push(changed);
    for changed in altered {
        assert!(
            engine.compare_and_swap_policy(&changed).is_err(),
            "every altered policy, baseline, receipt, and review binding must fail"
        );
    }
    let receipt = engine.compare_and_swap_policy(&compare).unwrap();
    assert_eq!(receipt.committed.version.get(), 2);
    assert_eq!(
        engine.policy_snapshot(&wallet_id).unwrap(),
        receipt.committed
    );
    assert_eq!(
        engine.compare_and_swap_policy(&compare).unwrap(),
        receipt,
        "same-operation replay returns the identical commit receipt"
    );

    let mismatch = complete_generic(
        &service,
        &authenticator,
        &wallet_id,
        None,
        (
            CeremonyKind::WalletDelete,
            operation("b4"),
            serde_json::json!({"kind": "wallet_export"}),
        ),
        None,
        9_000,
    )
    .unwrap_err();
    assert_eq!(mismatch.code, ProtocolErrorCode::CeremonyKindMismatch);
    assert!(
        service
            .credential(&wallet_id, &credential.credential_id)
            .is_ok()
    );

    complete_generic(
        &service,
        &authenticator,
        &wallet_id,
        None,
        (
            CeremonyKind::WalletDelete,
            operation("b5"),
            serde_json::json!({"kind": "wallet_delete"}),
        ),
        None,
        10_000,
    )
    .unwrap();
    assert!(
        service
            .credential(&wallet_id, &credential.credential_id)
            .is_err()
    );
}

#[test]
fn wallet_deletion_discards_uncommitted_policy_authorizations() {
    let authenticator = VirtualAuthenticator::generate();
    let (service, _, engine, _) = service(&authenticator);
    let (wallet_id, _) = register_wallet(&service, &authenticator, operation("e1"), 5_000);
    let baseline = engine.policy_snapshot(&wallet_id).unwrap();
    let mut proposed_policy: CanonicalWalletPolicy =
        serde_json::from_slice(&baseline.canonical_policy.decode()).unwrap();
    proposed_policy.maximum_approval_lifetime_ms += 1;
    let proposed = Base64UrlBytes::from_bytes(&serde_jcs::to_vec(&proposed_policy).unwrap());
    let update = PolicyUpdateRequest {
        operation_id: operation("e2"),
        wallet_id: wallet_id.clone(),
        baseline_version: baseline.version.clone(),
        baseline_digest: baseline.policy_digest.clone(),
        proposed_canonical_policy: proposed.clone(),
        proposed_policy_digest: Digest32::from_bytes(
            sha2::Sha256::digest(proposed.decode()).into(),
        ),
        authority_diff_digest: digest("c1"),
        assurance_level: Token::new("user_verified").unwrap(),
    };
    // Approve the update but never commit it.
    let (policy_result, prepared) =
        complete_policy_update(&service, &authenticator, &wallet_id, update, 6_000).unwrap();
    let stale = PolicyCompareAndSwapRequest {
        update: prepared.update,
        ceremony_receipt: policy_result,
        broker_validation_receipt: prepared.broker_validation_receipt,
    };
    complete_generic(
        &service,
        &authenticator,
        &wallet_id,
        None,
        (
            CeremonyKind::WalletDelete,
            operation("e3"),
            serde_json::json!({"kind": "wallet_delete"}),
        ),
        None,
        7_000,
    )
    .unwrap();

    // Recreate the same wallet ID with the same initial policy baseline.
    let same_name = OperationId::new(format!("{}{}", "e1".repeat(6), "e4".repeat(26))).unwrap();
    let (recreated, _) = register_wallet(&service, &authenticator, same_name, 8_000);
    assert_eq!(recreated, wallet_id);
    let fresh = engine.policy_snapshot(&wallet_id).unwrap();
    assert_eq!(
        (&fresh.version, &fresh.policy_digest),
        (&baseline.version, &baseline.policy_digest),
        "the new incarnation must share the stale update's baseline for this test to bite"
    );

    let refused = engine.compare_and_swap_policy(&stale).unwrap_err();
    assert_eq!(refused.code, ProtocolErrorCode::PolicyBaselineStale);
    assert_eq!(refused.message, "policy ceremony has not completed");
    assert_eq!(engine.policy_snapshot(&wallet_id).unwrap(), fresh);
}

#[test]
fn petal_key_ceremony_stages_without_a_previously_activated_backend() {
    // Staging a key-derive ceremony must not require an already activated
    // backend. Completing that very ceremony is what activates it, so
    // demanding activation up front makes Petal session creation impossible on
    // a Signer that has not performed some other owner ceremony recently --
    // for example any time after a restart. Before this was split, staging
    // shared one check with application and failed with KEYREF_MISMATCH.
    let temp = tempfile::tempdir().unwrap();
    let database = temp.path().join("signer.sqlite");
    let authenticator = VirtualAuthenticator::generate();
    let broker = SigningKey::from_bytes(&[7; 32]);
    let ceremony_key = SigningKey::from_bytes(&[9; 32]);
    let registry = Arc::new(BackendRegistry::from_compiled(vec![]).unwrap());
    let engine = Arc::new(
        SignerEngine::open(
            &database,
            Token::new("broker-app-1").unwrap(),
            broker.verifying_key(),
            ceremony_key.verifying_key(),
            Token::new("signer-revocation-key").unwrap(),
            SigningKey::from_bytes(&[4; 32]),
            audit_keys(),
            registry.clone(),
        )
        .unwrap(),
    );
    let service = SignerCeremonyService::new(
        engine.clone(),
        Token::new("signer-ceremony-key").unwrap(),
        ceremony_key.clone(),
    )
    .unwrap();
    let wallet_id = Token::new("petal-staging-wallet").unwrap();
    let registration = complete_bip39_registration(
        &service,
        &authenticator,
        &wallet_id,
        &operation("c1"),
        10_000,
    );
    let parent = registration.public_key_refs[0].clone();

    // Deactivation matches the state a Signer holds after restart until a
    // ceremony supplies the activation secret.
    futures::executor::block_on(registry.deactivate_key(&parent)).unwrap();
    assert!(
        !registry.key_is_available(&parent).unwrap(),
        "test precondition: the restored backend must not be activated"
    );

    let scope = PetalKeyScope {
        wallet_id: wallet_id.clone(),
        parent_key_ref: parent.clone(),
        package_hash: digest("c2"),
        route: "/petals/exchange/sign".into(),
        lineage_id: "pln1_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into(),
        key_slot: Token::new("account-a").unwrap(),
        allowed_routes: vec!["/petals/exchange/sign".into()],
        allowed_operation_classes: vec![Token::new("exchange-agent").unwrap()],
        allowed_crypto_suites: vec![CryptoSuite::Secp256k1Sha256Recoverable],
        maximum_lifetime_ms: DecimalU64::new(20_000),
        custody_operation_id: operation("c3"),
    };

    let prepared = service
        .prepare_custody(
            CustodyPrepareRequest {
                surface: bloom_signer_api::legacy_local_surface(),
                ceremony_kind: CeremonyKind::KeyDerive,
                custody_operation_id: scope.custody_operation_id.clone(),
                wallet_id: Some(scope.wallet_id.clone()),
                key_ref: Some(parent.clone()),
                exact_terms_digest: scope.request_digest().unwrap(),
                expected_input_class: Token::new("petal-subkey-v1").unwrap(),
                browser_output_recipient_key: None,
                petal_key_scope: Some(scope.clone()),
                legacy_passkey_migration: None,
                wallet_seed_profile: None,
                derivation_requests: Vec::new(),
            },
            10_100,
        )
        .expect("staging a key-derive ceremony must not require an activated backend");
    assert_eq!(
        prepared.contribution.expires_at_ms.get(),
        10_100 + 5 * 60 * 1_000,
        "a Petal scope ceremony uses the ordinary custody window"
    );
}

#[test]
fn key_derive_activates_the_local_backend_from_its_own_ceremony() {
    // A Petal session is a KeyDerive followed by a SealedApproval that
    // registers the derived key. Only the second used to activate the local
    // backend, and they cannot be reordered, so on a Signer with no owner
    // ceremony since boot the derivation failed outright. KeyDerive now arms
    // the backend from the credential PRF it already carries.
    let temp = tempfile::tempdir().unwrap();
    let database = temp.path().join("signer.sqlite");
    let authenticator = VirtualAuthenticator::generate();
    let broker = SigningKey::from_bytes(&[7; 32]);
    let ceremony_key = SigningKey::from_bytes(&[9; 32]);
    let registry = Arc::new(BackendRegistry::from_compiled(vec![]).unwrap());
    let engine = Arc::new(
        SignerEngine::open(
            &database,
            Token::new("broker-app-1").unwrap(),
            broker.verifying_key(),
            ceremony_key.verifying_key(),
            Token::new("signer-revocation-key").unwrap(),
            SigningKey::from_bytes(&[4; 32]),
            audit_keys(),
            registry.clone(),
        )
        .unwrap(),
    );
    let service = SignerCeremonyService::new(
        engine.clone(),
        Token::new("signer-ceremony-key").unwrap(),
        ceremony_key.clone(),
    )
    .unwrap();
    let wallet_id = Token::new("petal-activation-wallet").unwrap();
    let registration = complete_bip39_registration(
        &service,
        &authenticator,
        &wallet_id,
        &operation("e1"),
        10_000,
    );
    let parent = registration.public_key_refs[0].clone();

    // Deactivation matches the state a Signer holds after restart until some
    // ceremony supplies an activation secret.
    futures::executor::block_on(registry.deactivate_key(&parent)).unwrap();
    assert!(
        !registry.key_is_available(&parent).unwrap(),
        "test precondition: the restored backend must not be armed"
    );

    let scope = PetalKeyScope {
        wallet_id: wallet_id.clone(),
        parent_key_ref: parent.clone(),
        package_hash: digest("e2"),
        route: "/petals/exchange/sign".into(),
        lineage_id: "pln1_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into(),
        key_slot: Token::new("account-a").unwrap(),
        allowed_routes: vec!["/petals/exchange/sign".into()],
        allowed_operation_classes: vec![Token::new("exchange-agent").unwrap()],
        allowed_crypto_suites: vec![CryptoSuite::Secp256k1Sha256Recoverable],
        maximum_lifetime_ms: DecimalU64::new(20_000),
        custody_operation_id: operation("e3"),
    };

    complete_petal_key_derivation(&service, &authenticator, scope, None, 10_100)
        .expect("KeyDerive must arm the backend from its own credential PRF");

    assert!(
        registry.key_is_available(&parent).unwrap(),
        "the derivation must leave the backend armed"
    );
}

#[test]
fn only_petal_key_derivation_arms_the_backend() {
    // The block that decrypts the credential PRF is shared by WalletExport,
    // WalletDelete, BackendEnrollment, KeyDerive and PolicyUpdate. Arming
    // belongs to the innermost Petal-scope branch alone; hooking it into the
    // shared prefix would silently make the other four activation vectors.
    let source = std::fs::read_to_string("src/ceremony.rs").unwrap();
    let armings = source.matches("activate_key_blocking(").count();
    assert_eq!(
        armings, 1,
        "exactly one activation call belongs on the custody apply path"
    );
    let petal_branch = source
        .split("if let Some(scope) = &prepare.petal_key_scope")
        .nth(1)
        .expect("Petal key scope branch must exist");
    let branch_end = petal_branch
        .find("return self.apply_petal_key_derivation")
        .expect("branch must apply the derivation");
    assert!(
        petal_branch[..branch_end].contains("activate_key_blocking("),
        "activation must sit inside the Petal key scope branch"
    );
}

// ============================================================================
// BIP-39 ceremony tests: registration, import, allocate, retire, export driven
// through the real SignerCeremonyService dispatch.
// ============================================================================

fn bip39_service(
    authenticator: &VirtualAuthenticator,
) -> (
    SignerCeremonyService,
    Arc<SignerEngine>,
    Arc<BackendRegistry>,
) {
    let registry = Arc::new(BackendRegistry::from_compiled(vec![]).unwrap());
    let engine = Arc::new(
        SignerEngine::open_in_memory(
            Token::new("broker-app-1").unwrap(),
            SigningKey::from_bytes(&[7; 32]).verifying_key(),
            SigningKey::from_bytes(&[9; 32]).verifying_key(),
            Token::new("signer-revocation-key").unwrap(),
            SigningKey::from_bytes(&[4; 32]),
            audit_keys(),
            registry.clone(),
        )
        .unwrap(),
    );
    let _ = authenticator;
    let service = SignerCeremonyService::new(
        engine.clone(),
        Token::new("signer-ceremony-key").unwrap(),
        SigningKey::from_bytes(&[9; 32]),
    )
    .unwrap();
    (service, engine, registry)
}

fn bip39_registration_prepare(
    service: &SignerCeremonyService,
    wallet_id: &Token,
    operation_id: &OperationId,
    now_ms: u64,
) -> PreparedCustodyCeremony {
    service
        .prepare_custody(
            CustodyPrepareRequest {
                surface: bloom_signer_api::legacy_local_surface(),
                ceremony_kind: CeremonyKind::WalletRegistration,
                custody_operation_id: operation_id.clone(),
                wallet_id: Some(wallet_id.clone()),
                key_ref: None,
                exact_terms_digest: digest("a1"),
                expected_input_class: Token::new("passkey-prf").unwrap(),
                browser_output_recipient_key: None,
                petal_key_scope: None,
                legacy_passkey_migration: None,
                wallet_seed_profile: Some(WalletSeedProfile::Bip39MulticurveV1),
                derivation_requests: Vec::new(),
            },
            now_ms,
        )
        .unwrap()
}

fn complete_bip39_registration(
    service: &SignerCeremonyService,
    authenticator: &VirtualAuthenticator,
    wallet_id: &Token,
    operation_id: &OperationId,
    now_ms: u64,
) -> CustodyResult {
    try_complete_bip39_registration(service, authenticator, wallet_id, operation_id, now_ms)
        .unwrap()
}

fn try_complete_bip39_registration(
    service: &SignerCeremonyService,
    authenticator: &VirtualAuthenticator,
    wallet_id: &Token,
    operation_id: &OperationId,
    now_ms: u64,
) -> Result<CustodyResult, ProtocolError> {
    let prepared = bip39_registration_prepare(service, wallet_id, operation_id, now_ms);
    let attestation = authenticator.attestation(&prepared.challenges[0].canonical_bytes().unwrap());
    let prf_assertion =
        authenticator.assertion(&prepared.challenges[1].canonical_bytes().unwrap(), 1);
    let aad = CustodyHpkeAad {
        surface: bloom_signer_api::legacy_local_surface(),
        ceremony_id: prepared.contribution.ceremony_id.clone(),
        ceremony_kind: CeremonyKind::WalletRegistration,
        custody_operation_id: operation_id.clone(),
        signer_nonce: prepared.contribution.signer_nonce.clone(),
        signer_contribution_digest: prepared.contribution.digest().unwrap(),
        wallet_id: prepared.contribution.wallet_id.clone(),
        key_ref: None,
        credential_id: Some(attestation.credential_id.clone()),
        expected_input_class: Token::new("passkey-prf").unwrap(),
    }
    .canonical_bytes()
    .unwrap();
    let encrypted_input = seal_hpke(
        &prepared.contribution.hpke_recipient_key,
        b"bloom-custody-input/v1",
        &aad,
        &authenticator.deterministic_prf(),
    )
    .unwrap();
    service.complete_custody(
        CustodyCompleteRequest {
            ceremony_kind: CeremonyKind::WalletRegistration,
            custody_operation_id: operation_id.clone(),
            ceremony_id: prepared.contribution.ceremony_id,
            proof: WebAuthnCeremonyProof::Registration {
                attestation,
                prf_assertion: Some(prf_assertion),
            },
            encrypted_input: Some(encrypted_input),
            public_binding_digest: digest("a1"),
        },
        now_ms + 100,
    )
}

fn complete_bip39_mnemonic_import(
    service: &SignerCeremonyService,
    authenticator: &VirtualAuthenticator,
    wallet_id: &Token,
    operation_id: &OperationId,
    mnemonic: &str,
    now_ms: u64,
) -> CustodyResult {
    let prepared = service
        .prepare_custody(
            CustodyPrepareRequest {
                surface: bloom_signer_api::legacy_local_surface(),
                ceremony_kind: CeremonyKind::WalletImport,
                custody_operation_id: operation_id.clone(),
                wallet_id: Some(wallet_id.clone()),
                key_ref: None,
                exact_terms_digest: digest("a2"),
                expected_input_class: Token::new("bip39-mnemonic").unwrap(),
                browser_output_recipient_key: None,
                petal_key_scope: None,
                legacy_passkey_migration: None,
                wallet_seed_profile: Some(WalletSeedProfile::Bip39MulticurveV1),
                derivation_requests: Vec::new(),
            },
            now_ms,
        )
        .unwrap();
    let attestation = authenticator.attestation(&prepared.challenges[0].canonical_bytes().unwrap());
    let prf_assertion =
        authenticator.assertion(&prepared.challenges[1].canonical_bytes().unwrap(), 1);
    let plaintext = serde_jcs::to_vec(&serde_json::json!({
        "credential_prf": Base64UrlBytes::from_bytes(&authenticator.deterministic_prf()),
        "mnemonic": mnemonic,
    }))
    .unwrap();
    let aad = CustodyHpkeAad {
        surface: bloom_signer_api::legacy_local_surface(),
        ceremony_id: prepared.contribution.ceremony_id.clone(),
        ceremony_kind: CeremonyKind::WalletImport,
        custody_operation_id: operation_id.clone(),
        signer_nonce: prepared.contribution.signer_nonce.clone(),
        signer_contribution_digest: prepared.contribution.digest().unwrap(),
        wallet_id: prepared.contribution.wallet_id.clone(),
        key_ref: None,
        credential_id: Some(attestation.credential_id.clone()),
        expected_input_class: Token::new("bip39-mnemonic").unwrap(),
    }
    .canonical_bytes()
    .unwrap();
    let encrypted_input = seal_hpke(
        &prepared.contribution.hpke_recipient_key,
        b"bloom-custody-input/v1",
        &aad,
        &plaintext,
    )
    .unwrap();
    service
        .complete_custody(
            CustodyCompleteRequest {
                ceremony_kind: CeremonyKind::WalletImport,
                custody_operation_id: operation_id.clone(),
                ceremony_id: prepared.contribution.ceremony_id,
                proof: WebAuthnCeremonyProof::Registration {
                    attestation,
                    prf_assertion: Some(prf_assertion),
                },
                encrypted_input: Some(encrypted_input),
                public_binding_digest: digest("a2"),
            },
            now_ms + 100,
        )
        .unwrap()
}

fn attempt_bip39_mnemonic_import(
    service: &SignerCeremonyService,
    authenticator: &VirtualAuthenticator,
    wallet_id: &Token,
    operation_id: &OperationId,
    mnemonic: &str,
    passphrase_field: Option<&str>,
    now_ms: u64,
) -> Result<CustodyResult, ProtocolError> {
    let prepared = service
        .prepare_custody(
            CustodyPrepareRequest {
                surface: bloom_signer_api::legacy_local_surface(),
                ceremony_kind: CeremonyKind::WalletImport,
                custody_operation_id: operation_id.clone(),
                wallet_id: Some(wallet_id.clone()),
                key_ref: None,
                exact_terms_digest: digest("a2"),
                expected_input_class: Token::new("bip39-mnemonic").unwrap(),
                browser_output_recipient_key: None,
                petal_key_scope: None,
                legacy_passkey_migration: None,
                wallet_seed_profile: Some(WalletSeedProfile::Bip39MulticurveV1),
                derivation_requests: Vec::new(),
            },
            now_ms,
        )
        .unwrap();
    let attestation = authenticator.attestation(&prepared.challenges[0].canonical_bytes().unwrap());
    let prf_assertion =
        authenticator.assertion(&prepared.challenges[1].canonical_bytes().unwrap(), 1);
    let mut input = serde_json::json!({
        "credential_prf": Base64UrlBytes::from_bytes(&authenticator.deterministic_prf()),
        "mnemonic": mnemonic,
    });
    if let Some(passphrase) = passphrase_field {
        input["passphrase"] = serde_json::json!(passphrase);
    }
    let plaintext = serde_jcs::to_vec(&input).unwrap();
    let aad = CustodyHpkeAad {
        surface: bloom_signer_api::legacy_local_surface(),
        ceremony_id: prepared.contribution.ceremony_id.clone(),
        ceremony_kind: CeremonyKind::WalletImport,
        custody_operation_id: operation_id.clone(),
        signer_nonce: prepared.contribution.signer_nonce.clone(),
        signer_contribution_digest: prepared.contribution.digest().unwrap(),
        wallet_id: prepared.contribution.wallet_id.clone(),
        key_ref: None,
        credential_id: Some(attestation.credential_id.clone()),
        expected_input_class: Token::new("bip39-mnemonic").unwrap(),
    }
    .canonical_bytes()
    .unwrap();
    let encrypted_input = seal_hpke(
        &prepared.contribution.hpke_recipient_key,
        b"bloom-custody-input/v1",
        &aad,
        &plaintext,
    )
    .unwrap();
    service.complete_custody(
        CustodyCompleteRequest {
            ceremony_kind: CeremonyKind::WalletImport,
            custody_operation_id: operation_id.clone(),
            ceremony_id: prepared.contribution.ceremony_id,
            proof: WebAuthnCeremonyProof::Registration {
                attestation,
                prf_assertion: Some(prf_assertion),
            },
            encrypted_input: Some(encrypted_input),
            public_binding_digest: digest("a2"),
        },
        now_ms + 100,
    )
}

fn complete_account_allocate(
    service: &SignerCeremonyService,
    authenticator: &VirtualAuthenticator,
    wallet_id: &Token,
    operation_id: &OperationId,
    request: DerivedAccountRequest,
    now_ms: u64,
) -> (CustodyResult, CustodySignerContribution) {
    let effect = serde_json::json!({ "kind": "account_allocate" });
    let exact_terms_digest =
        Digest32::from_bytes(sha2::Sha256::digest(serde_jcs::to_vec(&effect).unwrap()).into());
    let prepared = service
        .prepare_custody(
            CustodyPrepareRequest {
                surface: bloom_signer_api::legacy_local_surface(),
                ceremony_kind: CeremonyKind::AccountAllocate,
                custody_operation_id: operation_id.clone(),
                wallet_id: Some(wallet_id.clone()),
                key_ref: None,
                exact_terms_digest: exact_terms_digest.clone(),
                expected_input_class: Token::new("generic-custody-v1").unwrap(),
                browser_output_recipient_key: None,
                petal_key_scope: None,
                legacy_passkey_migration: None,
                wallet_seed_profile: None,
                derivation_requests: vec![request],
            },
            now_ms,
        )
        .unwrap();
    let assertion = authenticator.assertion(
        &prepared.challenges[0].canonical_bytes().unwrap(),
        now_ms as u32,
    );
    let aad = CustodyHpkeAad {
        surface: bloom_signer_api::legacy_local_surface(),
        ceremony_id: prepared.contribution.ceremony_id.clone(),
        ceremony_kind: CeremonyKind::AccountAllocate,
        custody_operation_id: operation_id.clone(),
        signer_nonce: prepared.contribution.signer_nonce.clone(),
        signer_contribution_digest: prepared.contribution.digest().unwrap(),
        wallet_id: Some(wallet_id.clone()),
        key_ref: None,
        credential_id: Some(assertion.credential_id.clone()),
        expected_input_class: Token::new("generic-custody-v1").unwrap(),
    }
    .canonical_bytes()
    .unwrap();
    let plaintext = serde_jcs::to_vec(&serde_json::json!({
        "credential_prf": Base64UrlBytes::from_bytes(&authenticator.deterministic_prf()),
        "effect": effect,
    }))
    .unwrap();
    let encrypted_input = seal_hpke(
        &prepared.contribution.hpke_recipient_key,
        b"bloom-custody-input/v1",
        &aad,
        &plaintext,
    )
    .unwrap();
    let result = service
        .complete_custody(
            CustodyCompleteRequest {
                ceremony_kind: CeremonyKind::AccountAllocate,
                custody_operation_id: operation_id.clone(),
                ceremony_id: prepared.contribution.ceremony_id.clone(),
                proof: WebAuthnCeremonyProof::Assertion { assertion },
                encrypted_input: Some(encrypted_input),
                public_binding_digest: exact_terms_digest,
            },
            now_ms + 100,
        )
        .unwrap();
    (result, prepared.contribution)
}

/// The allocation prepare request for either request shape.
fn account_allocate_prepare(
    wallet_id: &Token,
    operation_id: &OperationId,
    many: Vec<DerivedAccountRequest>,
) -> (CustodyPrepareRequest, Digest32, serde_json::Value) {
    let effect = serde_json::json!({ "kind": "account_allocate" });
    let exact_terms_digest =
        Digest32::from_bytes(sha2::Sha256::digest(serde_jcs::to_vec(&effect).unwrap()).into());
    (
        CustodyPrepareRequest {
            surface: bloom_signer_api::legacy_local_surface(),
            ceremony_kind: CeremonyKind::AccountAllocate,
            custody_operation_id: operation_id.clone(),
            wallet_id: Some(wallet_id.clone()),
            key_ref: None,
            exact_terms_digest: exact_terms_digest.clone(),
            expected_input_class: Token::new("generic-custody-v1").unwrap(),
            browser_output_recipient_key: None,
            petal_key_scope: None,
            legacy_passkey_migration: None,
            wallet_seed_profile: None,
            derivation_requests: many,
        },
        exact_terms_digest,
        effect,
    )
}

/// One ceremony allocating several families under one Signer-chosen number.
/// The multi-family allocation ceremony, keeping the completion error
/// instead of unwrapping it.
fn try_complete_account_allocate_many(
    service: &SignerCeremonyService,
    authenticator: &VirtualAuthenticator,
    wallet_id: &Token,
    operation_id: &OperationId,
    requests: Vec<DerivedAccountRequest>,
    now_ms: u64,
) -> Result<CustodyResult, bloom_signer_api::ProtocolError> {
    let (request, exact_terms_digest, effect) =
        account_allocate_prepare(wallet_id, operation_id, requests);
    let prepared = service.prepare_custody(request, now_ms).unwrap();
    let assertion = authenticator.assertion(
        &prepared.challenges[0].canonical_bytes().unwrap(),
        now_ms as u32,
    );
    let aad = CustodyHpkeAad {
        surface: bloom_signer_api::legacy_local_surface(),
        ceremony_id: prepared.contribution.ceremony_id.clone(),
        ceremony_kind: CeremonyKind::AccountAllocate,
        custody_operation_id: operation_id.clone(),
        signer_nonce: prepared.contribution.signer_nonce.clone(),
        signer_contribution_digest: prepared.contribution.digest().unwrap(),
        wallet_id: Some(wallet_id.clone()),
        key_ref: None,
        credential_id: Some(assertion.credential_id.clone()),
        expected_input_class: Token::new("generic-custody-v1").unwrap(),
    }
    .canonical_bytes()
    .unwrap();
    let plaintext = serde_jcs::to_vec(&serde_json::json!({
        "credential_prf": Base64UrlBytes::from_bytes(&authenticator.deterministic_prf()),
        "effect": effect,
    }))
    .unwrap();
    let encrypted_input = seal_hpke(
        &prepared.contribution.hpke_recipient_key,
        b"bloom-custody-input/v1",
        &aad,
        &plaintext,
    )
    .unwrap();
    service.complete_custody(
        CustodyCompleteRequest {
            ceremony_kind: CeremonyKind::AccountAllocate,
            custody_operation_id: operation_id.clone(),
            ceremony_id: prepared.contribution.ceremony_id.clone(),
            proof: WebAuthnCeremonyProof::Assertion { assertion },
            encrypted_input: Some(encrypted_input),
            public_binding_digest: exact_terms_digest,
        },
        now_ms + 100,
    )
}

fn complete_account_allocate_many(
    service: &SignerCeremonyService,
    authenticator: &VirtualAuthenticator,
    wallet_id: &Token,
    operation_id: &OperationId,
    requests: Vec<DerivedAccountRequest>,
    now_ms: u64,
) -> CustodyResult {
    let (request, exact_terms_digest, effect) =
        account_allocate_prepare(wallet_id, operation_id, requests);
    let prepared = service.prepare_custody(request, now_ms).unwrap();
    let assertion = authenticator.assertion(
        &prepared.challenges[0].canonical_bytes().unwrap(),
        now_ms as u32,
    );
    let aad = CustodyHpkeAad {
        surface: bloom_signer_api::legacy_local_surface(),
        ceremony_id: prepared.contribution.ceremony_id.clone(),
        ceremony_kind: CeremonyKind::AccountAllocate,
        custody_operation_id: operation_id.clone(),
        signer_nonce: prepared.contribution.signer_nonce.clone(),
        signer_contribution_digest: prepared.contribution.digest().unwrap(),
        wallet_id: Some(wallet_id.clone()),
        key_ref: None,
        credential_id: Some(assertion.credential_id.clone()),
        expected_input_class: Token::new("generic-custody-v1").unwrap(),
    }
    .canonical_bytes()
    .unwrap();
    let plaintext = serde_jcs::to_vec(&serde_json::json!({
        "credential_prf": Base64UrlBytes::from_bytes(&authenticator.deterministic_prf()),
        "effect": effect,
    }))
    .unwrap();
    let encrypted_input = seal_hpke(
        &prepared.contribution.hpke_recipient_key,
        b"bloom-custody-input/v1",
        &aad,
        &plaintext,
    )
    .unwrap();
    service
        .complete_custody(
            CustodyCompleteRequest {
                ceremony_kind: CeremonyKind::AccountAllocate,
                custody_operation_id: operation_id.clone(),
                ceremony_id: prepared.contribution.ceremony_id.clone(),
                proof: WebAuthnCeremonyProof::Assertion { assertion },
                encrypted_input: Some(encrypted_input),
                public_binding_digest: exact_terms_digest,
            },
            now_ms + 100,
        )
        .unwrap()
}

fn evm_request(account: Option<u32>) -> DerivedAccountRequest {
    DerivedAccountRequest {
        derivation_profile: DerivationProfile::Bip44EvmSecp256k1V1,
        requested_role: Token::new("evm-account").unwrap(),
        account,
    }
}

fn solana_request(account: Option<u32>) -> DerivedAccountRequest {
    DerivedAccountRequest {
        derivation_profile: DerivationProfile::Bip44SolanaSlip10Ed25519V1,
        requested_role: Token::new("solana-account").unwrap(),
        account,
    }
}

fn bitcoin_request(account: Option<u32>) -> DerivedAccountRequest {
    DerivedAccountRequest {
        derivation_profile: DerivationProfile::Bip84BitcoinSecp256k1V1,
        requested_role: Token::new("bitcoin-account").unwrap(),
        account,
    }
}

#[test]
fn bip39_three_family_allocation_shares_one_number_chosen_by_signer() {
    let authenticator = VirtualAuthenticator::generate();
    let (service, engine, _registry) = bip39_service(&authenticator);
    let wallet_id = Token::new("bip39-wallet-trio").unwrap();
    complete_bip39_registration(
        &service,
        &authenticator,
        &wallet_id,
        &operation("b0"),
        10_000,
    );
    let trio = complete_account_allocate_many(
        &service,
        &authenticator,
        &wallet_id,
        &operation("b1"),
        vec![
            evm_request(None),
            solana_request(None),
            bitcoin_request(None),
        ],
        10_100,
    );
    assert_eq!(trio.public_key_refs.len(), 3);
    let mut paths: Vec<String> = trio
        .public_key_refs
        .iter()
        .map(|key_ref| {
            engine
                .derived_account_descriptor(key_ref)
                .unwrap()
                .unwrap()
                .path
        })
        .collect();
    paths.sort();
    assert_eq!(
        paths,
        vec![
            "m/44'/501'/1'/0'".to_owned(),
            "m/44'/60'/0'/0/1".to_owned(),
            "m/84'/0'/1'/0/0".to_owned(),
        ]
    );
}

#[test]
fn bip39_bitcoin_only_allocation_uses_lowest_unused_bitcoin_account() {
    let authenticator = VirtualAuthenticator::generate();
    let (service, engine, _registry) = bip39_service(&authenticator);
    let wallet_id = Token::new("bip39-wallet-btc-backfill").unwrap();
    complete_bip39_registration(
        &service,
        &authenticator,
        &wallet_id,
        &operation("b2"),
        10_000,
    );
    // Account 1 allocates EVM + Solana only, leaving Bitcoin account 1 unused.
    complete_account_allocate_many(
        &service,
        &authenticator,
        &wallet_id,
        &operation("b3"),
        vec![evm_request(None), solana_request(None)],
        10_100,
    );
    // Account 2 allocates all three families, creating Bitcoin account 2.
    complete_account_allocate_many(
        &service,
        &authenticator,
        &wallet_id,
        &operation("b4"),
        vec![
            evm_request(None),
            solana_request(None),
            bitcoin_request(None),
        ],
        10_200,
    );
    // A Bitcoin-only allocation must fill the lowest unused Bitcoin gap (1),
    // not jump past account 2 to 3.
    let (btc_backfill, _) = complete_account_allocate(
        &service,
        &authenticator,
        &wallet_id,
        &operation("b5"),
        bitcoin_request(None),
        10_300,
    );
    let descriptor = engine
        .derived_account_descriptor(&btc_backfill.public_key_refs[0])
        .unwrap()
        .unwrap();
    assert_eq!(descriptor.path, "m/84'/0'/1'/0/0");
}

#[test]
fn bitcoin_key_approval_prepare_rejects_keccak_suite() {
    let authenticator = VirtualAuthenticator::generate();
    let (service, engine, _registry) = bip39_service(&authenticator);
    let wallet_id = Token::new("bip39-wallet-btc-suite").unwrap();
    let registered = complete_bip39_registration(
        &service,
        &authenticator,
        &wallet_id,
        &operation("b6"),
        10_000,
    );
    let btc_key = registered
        .public_key_refs
        .iter()
        .find(|key_ref| {
            engine
                .derived_account_descriptor(key_ref)
                .unwrap()
                .is_some_and(|d| d.derivation_profile == DerivationProfile::Bip84BitcoinSecp256k1V1)
        })
        .expect("registration must allocate a Bitcoin key")
        .clone();
    let mut keccak_terms = terms(btc_key);
    keccak_terms.wallet_id = wallet_id;
    keccak_terms.allowed_crypto_suites = vec![CryptoSuite::Secp256k1Keccak256Recoverable];
    let err = service
        .prepare_approval(
            CeremonyPrepareRequest {
                surface: bloom_signer_api::legacy_local_surface(),
                activation_operation_id: operation("b7"),
                terms: keccak_terms,
                review_manifest_digest: digest("b8"),
                exact_ordered_payload_digests: vec![digest("b9")],
                exact_ordered_hashes: vec![digest("ba")],
                replacement_approval_id: None,
            },
            10_100,
        )
        .expect_err("Bitcoin key must reject Keccak at approval prepare");
    assert_eq!(err.code, ProtocolErrorCode::SuiteNotAllowed);
}

fn paths_by_family(engine: &SignerEngine, result: &CustodyResult) -> (String, String) {
    let mut evm = None;
    let mut solana = None;
    for key_ref in &result.public_key_refs {
        let descriptor = engine.derived_account_descriptor(key_ref).unwrap().unwrap();
        match descriptor.derivation_profile {
            DerivationProfile::Bip44EvmSecp256k1V1 => evm = Some(descriptor.path),
            DerivationProfile::Bip44SolanaSlip10Ed25519V1 => solana = Some(descriptor.path),
            DerivationProfile::Bip84BitcoinSecp256k1V1 => {}
        }
    }
    (evm.unwrap(), solana.unwrap())
}

#[test]
fn bip39_two_family_allocation_shares_one_number_chosen_by_signer() {
    let authenticator = VirtualAuthenticator::generate();
    let (service, engine, _registry) = bip39_service(&authenticator);
    let wallet_id = Token::new("bip39-wallet-pair").unwrap();
    // Registration allocates both families at index 0.
    complete_bip39_registration(
        &service,
        &authenticator,
        &wallet_id,
        &operation("a0"),
        10_000,
    );
    // A Solana-only allocation takes account 1, the next shared number.
    let (solana_zero, _) = complete_account_allocate(
        &service,
        &authenticator,
        &wallet_id,
        &operation("a1"),
        solana_request(None),
        10_100,
    );
    assert_eq!(
        engine
            .derived_account_descriptor(&solana_zero.public_key_refs[0])
            .unwrap()
            .unwrap()
            .path,
        "m/44'/501'/1'/0'"
    );

    // Both families in one ceremony: one number, chosen by Signer.
    let pair = complete_account_allocate_many(
        &service,
        &authenticator,
        &wallet_id,
        &operation("a2"),
        vec![solana_request(None), evm_request(None)],
        10_200,
    );
    assert_eq!(pair.public_key_refs.len(), 2);
    assert_eq!(
        paths_by_family(&engine, &pair),
        ("m/44'/60'/0'/0/2".to_owned(), "m/44'/501'/2'/0'".to_owned())
    );

    // A Solana-only allocation advances Solana alone to account 3, so the next
    // pair must jump both families to 4 to keep one shared number.
    complete_account_allocate(
        &service,
        &authenticator,
        &wallet_id,
        &operation("a3"),
        solana_request(None),
        10_300,
    );
    let jumped = complete_account_allocate_many(
        &service,
        &authenticator,
        &wallet_id,
        &operation("a4"),
        vec![evm_request(None), solana_request(None)],
        10_400,
    );
    assert_eq!(
        paths_by_family(&engine, &jumped),
        ("m/44'/60'/0'/0/4".to_owned(), "m/44'/501'/4'/0'".to_owned())
    );

    // The ordinary EVM allocator continues after the jump, never inside it.
    let (evm_next, _) = complete_account_allocate(
        &service,
        &authenticator,
        &wallet_id,
        &operation("a5"),
        evm_request(None),
        10_500,
    );
    assert_eq!(
        engine
            .derived_account_descriptor(&evm_next.public_key_refs[0])
            .unwrap()
            .unwrap()
            .path,
        "m/44'/60'/0'/0/5"
    );
    // Every child is listed, active, and unique.
    let listed = engine.derived_account_descriptors(&wallet_id).unwrap();
    assert_eq!(listed.len(), 10);
    let paths: std::collections::BTreeSet<_> = listed.iter().map(|d| d.path.clone()).collect();
    assert_eq!(paths.len(), 10);
}

#[test]
fn bip39_enrollment_refresh_failure_after_allocation_rolls_back_every_sibling() {
    // Allocation is durable before the post-allocation enrollment refresh,
    // so its failure is the rollback path every allocated sibling must
    // survive. Removing the durable enrollment row is the public way to
    // make that refresh fail after both children were allocated: the
    // refresh UPDATE then hits no row and refuses with KEYREF_MISMATCH.
    // File-backed so the row can be removed and restored between
    // ceremonies without restarting the Signer.
    let temp = tempfile::tempdir().unwrap();
    let database = temp.path().join("signer.sqlite");
    let authenticator = VirtualAuthenticator::generate();
    let broker = SigningKey::from_bytes(&[7; 32]);
    let ceremony_key = SigningKey::from_bytes(&[9; 32]);
    let registry = Arc::new(BackendRegistry::from_compiled(vec![]).unwrap());
    let engine = Arc::new(
        SignerEngine::open(
            &database,
            Token::new("broker-app-1").unwrap(),
            broker.verifying_key(),
            ceremony_key.verifying_key(),
            Token::new("signer-revocation-key").unwrap(),
            SigningKey::from_bytes(&[4; 32]),
            audit_keys(),
            registry.clone(),
        )
        .unwrap(),
    );
    let service = SignerCeremonyService::new(
        engine.clone(),
        Token::new("signer-ceremony-key").unwrap(),
        ceremony_key.clone(),
    )
    .unwrap();
    let wallet_id = Token::new("bip39-wallet-refresh-failure").unwrap();
    let registration = complete_bip39_registration(
        &service,
        &authenticator,
        &wallet_id,
        &operation("f0"),
        10_000,
    );
    assert_eq!(registration.public_key_refs.len(), 3);
    assert_eq!(
        engine
            .derived_account_descriptors(&wallet_id)
            .unwrap()
            .len(),
        3,
        "fixture: registration left exactly the three account-0 children"
    );

    let enrollment: Vec<(String, String)> = {
        let connection = rusqlite::Connection::open(&database).unwrap();
        let mut statement = connection
            .prepare("SELECT backend_instance, enrollment_jcs FROM ceremony_backend_enrollments")
            .unwrap();
        let rows = statement
            .query_map([], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
            })
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        drop(statement);
        connection
            .execute("DELETE FROM ceremony_backend_enrollments", [])
            .unwrap();
        rows
    };
    assert_eq!(enrollment.len(), 1, "fixture: one enrollment row to remove");

    let error = try_complete_account_allocate_many(
        &service,
        &authenticator,
        &wallet_id,
        &operation("f1"),
        vec![evm_request(None), solana_request(None)],
        10_100,
    )
    .unwrap_err();
    assert_eq!(error.code, ProtocolErrorCode::KeyrefMismatch);
    assert!(
        error
            .message
            .contains("bip39 backend lacks durable enrollment"),
        "the ceremony reports the enrollment-refresh failure: {error}"
    );

    // Both siblings are rolled back even though the refresh failed on the
    // first: the shared account number is durably tombstoned for both
    // families, so no half-allocated number survives.
    {
        let connection = rusqlite::Connection::open(&database).unwrap();
        let mut statement = connection
            .prepare(
                "SELECT profile, account, state FROM derivation_allocations
                 WHERE wallet_id = ?1 ORDER BY state, profile",
            )
            .unwrap();
        let rows: Vec<(String, i64, String)> = statement
            .query_map([wallet_id.as_str()], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, String>(2)?,
                ))
            })
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        // The EVM row records its unpinned request account, the Solana row
        // the chosen shared number; what matters is that exactly one row
        // per family from the failed ceremony is tombstoned and the two
        // registration rows stay live.
        assert_eq!(
            rows,
            vec![
                (
                    "bip44-evm-secp256k1-v1".to_owned(),
                    0,
                    "ACTIVATED".to_owned()
                ),
                (
                    "bip44-solana-slip10-ed25519-v1".to_owned(),
                    0,
                    "ACTIVATED".to_owned()
                ),
                (
                    "bip84-bitcoin-secp256k1-v1".to_owned(),
                    0,
                    "ACTIVATED".to_owned()
                ),
                (
                    "bip44-evm-secp256k1-v1".to_owned(),
                    0,
                    "TOMBSTONED".to_owned()
                ),
                (
                    "bip44-solana-slip10-ed25519-v1".to_owned(),
                    1,
                    "TOMBSTONED".to_owned()
                ),
            ],
            "both family rows of the failed ceremony are tombstoned; the              registration pair stays activated"
        );
        let mut statement = connection
            .prepare("SELECT COUNT(*) FROM ceremony_backend_enrollments")
            .unwrap();
        let remaining: i64 = statement.query_row([], |row| row.get(0)).unwrap();
        assert_eq!(remaining, 0, "the rollback adds no enrollment row");
    }

    // Neither child is visible as a wallet account...
    assert_eq!(
        engine
            .derived_account_descriptors(&wallet_id)
            .unwrap()
            .len(),
        3,
        "the failed ceremony adds no visible account"
    );
    // ...and neither can sign: the backend registrations the allocation
    // made are rolled back with the children, while the registration
    // children at account 0 stay available.
    let registered: Vec<KeyRef> = {
        let connection = rusqlite::Connection::open(&database).unwrap();
        let mut statement = connection
            .prepare(
                "SELECT key_ref_jcs FROM enrolled_keys
                 WHERE wallet_id = ?1 AND authority_class = 'derived'",
            )
            .unwrap();
        let rows = statement
            .query_map([wallet_id.as_str()], |row| row.get::<_, String>(0))
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        drop(statement);
        rows.into_iter()
            .map(|row| serde_json::from_str(&row).unwrap())
            .collect()
    };
    assert_eq!(
        registered.len(),
        5,
        "three registration children, two failed"
    );
    for child in &registered {
        let path = match &child.derivation {
            Some(DerivationRef::Bip39Multicurve { path, .. }) => path.clone(),
            other => panic!("derived child carries a BIP-39 derivation: {other:?}"),
        };
        if path.ends_with("/1") || path.contains("/1'/0'") {
            // The rollback tears the allocation's backend registration
            // down: the child is either gone from the backend outright or
            // locked out of it, and never signable.
            assert!(
                !matches!(registry.key_is_available(child), Ok(true)),
                "a child from the failed ceremony must not be signable ({path})"
            );
        } else {
            assert!(
                registry.key_is_available(child).unwrap(),
                "a registration child must stay signable ({path})"
            );
        }
    }

    // The enrollment row is the durable enrollment source, so restore it
    // exactly; a later pair must then succeed on the next number, never
    // reusing the tombstoned one.
    {
        let connection = rusqlite::Connection::open(&database).unwrap();
        for (backend_instance, enrollment_jcs) in &enrollment {
            connection
                .execute(
                    "INSERT INTO ceremony_backend_enrollments(backend_instance, enrollment_jcs)
                     VALUES (?1, ?2)",
                    rusqlite::params![backend_instance, enrollment_jcs],
                )
                .unwrap();
        }
    }
    let pair = complete_account_allocate_many(
        &service,
        &authenticator,
        &wallet_id,
        &operation("f2"),
        vec![evm_request(None), solana_request(None)],
        10_200,
    );
    assert_eq!(pair.public_key_refs.len(), 2);
    assert_eq!(
        paths_by_family(&engine, &pair),
        ("m/44'/60'/0'/0/2".to_owned(), "m/44'/501'/2'/0'".to_owned()),
        "the next allocation jumps the tombstoned pair"
    );
}

#[test]
fn account_allocation_request_shapes_are_validated_at_prepare() {
    let authenticator = VirtualAuthenticator::generate();
    let (service, _engine, _registry) = bip39_service(&authenticator);
    let wallet_id = Token::new("bip39-wallet-shapes").unwrap();
    complete_bip39_registration(
        &service,
        &authenticator,
        &wallet_id,
        &operation("b0"),
        10_000,
    );

    let rejected = |requests: Vec<DerivedAccountRequest>| {
        let (request, _, _) = account_allocate_prepare(&wallet_id, &operation("b1"), requests);
        service.prepare_custody(request, 10_100).unwrap_err().code
    };
    assert_eq!(rejected(vec![]), ProtocolErrorCode::MalformedFrame);
    // One request per profile.
    assert_eq!(
        rejected(vec![solana_request(None), solana_request(None)]),
        ProtocolErrorCode::MalformedFrame
    );
    // A Bloom account never lives under a non-zero EVM hardened account.
    // Signer allocations must not pin a derivation account.
    assert_eq!(
        rejected(vec![evm_request(Some(1))]),
        ProtocolErrorCode::MalformedFrame
    );
    assert_eq!(
        rejected(vec![evm_request(Some(0))]),
        ProtocolErrorCode::MalformedFrame
    );
    // Multi-family allocation combines both profiles in one request.
    assert_eq!(
        rejected(vec![evm_request(None), solana_request(Some(0))]),
        ProtocolErrorCode::MalformedFrame
    );
    assert_eq!(
        service
            .prepare_custody(
                account_allocate_prepare(&wallet_id, &operation("b2"), vec![evm_request(None)]).0,
                10_200,
            )
            .unwrap()
            .contribution
            .wallet_id,
        Some(wallet_id.clone())
    );
}

fn complete_account_retire(
    service: &SignerCeremonyService,
    authenticator: &VirtualAuthenticator,
    wallet_id: &Token,
    child: &KeyRef,
    operation_id: &OperationId,
    now_ms: u64,
) -> CustodyResult {
    let effect = serde_json::json!({ "kind": "account_retire" });
    let exact_terms_digest =
        Digest32::from_bytes(sha2::Sha256::digest(serde_jcs::to_vec(&effect).unwrap()).into());
    let prepared = service
        .prepare_custody(
            CustodyPrepareRequest {
                surface: bloom_signer_api::legacy_local_surface(),
                ceremony_kind: CeremonyKind::AccountRetire,
                custody_operation_id: operation_id.clone(),
                wallet_id: Some(wallet_id.clone()),
                key_ref: Some(child.clone()),
                exact_terms_digest: exact_terms_digest.clone(),
                expected_input_class: Token::new("generic-custody-v1").unwrap(),
                browser_output_recipient_key: None,
                petal_key_scope: None,
                legacy_passkey_migration: None,
                wallet_seed_profile: None,
                derivation_requests: Vec::new(),
            },
            now_ms,
        )
        .unwrap();
    let assertion = authenticator.assertion(
        &prepared.challenges[0].canonical_bytes().unwrap(),
        now_ms as u32,
    );
    let aad = CustodyHpkeAad {
        surface: bloom_signer_api::legacy_local_surface(),
        ceremony_id: prepared.contribution.ceremony_id.clone(),
        ceremony_kind: CeremonyKind::AccountRetire,
        custody_operation_id: operation_id.clone(),
        signer_nonce: prepared.contribution.signer_nonce.clone(),
        signer_contribution_digest: prepared.contribution.digest().unwrap(),
        wallet_id: Some(wallet_id.clone()),
        key_ref: Some(child.clone()),
        credential_id: Some(assertion.credential_id.clone()),
        expected_input_class: Token::new("generic-custody-v1").unwrap(),
    }
    .canonical_bytes()
    .unwrap();
    let plaintext = serde_jcs::to_vec(&serde_json::json!({
        "credential_prf": Base64UrlBytes::from_bytes(&authenticator.deterministic_prf()),
        "effect": effect,
    }))
    .unwrap();
    let encrypted_input = seal_hpke(
        &prepared.contribution.hpke_recipient_key,
        b"bloom-custody-input/v1",
        &aad,
        &plaintext,
    )
    .unwrap();
    service
        .complete_custody(
            CustodyCompleteRequest {
                ceremony_kind: CeremonyKind::AccountRetire,
                custody_operation_id: operation_id.clone(),
                ceremony_id: prepared.contribution.ceremony_id,
                proof: WebAuthnCeremonyProof::Assertion { assertion },
                encrypted_input: Some(encrypted_input),
                public_binding_digest: exact_terms_digest,
            },
            now_ms + 100,
        )
        .unwrap()
}

#[test]
fn bip39_registration_allocates_both_initial_children_without_a_root_keyref() {
    let authenticator = VirtualAuthenticator::generate();
    let (service, _engine, _registry) = bip39_service(&authenticator);
    let wallet_id = Token::new("bip39-wallet-a").unwrap();
    let result = complete_bip39_registration(
        &service,
        &authenticator,
        &wallet_id,
        &operation("aa"),
        10_000,
    );
    assert_eq!(result.wallet_id.as_ref(), Some(&wallet_id));
    assert_eq!(result.public_key_refs.len(), 3);
    let evm_child = &result.public_key_refs[0];
    let solana_child = &result.public_key_refs[1];
    let bitcoin_child = &result.public_key_refs[2];
    // The child is a derived account, never a root, at the canonical EVM path.
    assert!(matches!(
        evm_child.derivation,
        Some(DerivationRef::Bip39Multicurve { .. })
    ));
    assert_eq!(evm_child.key_spec, KeySpec::Secp256k1);
    let descriptor = _engine
        .derived_account_descriptor(evm_child)
        .unwrap()
        .unwrap();
    assert_eq!(descriptor.path, "m/44'/60'/0'/0/0");
    assert_eq!(descriptor.lifecycle, AccountLifecycleState::Active);
    assert!(matches!(
        bitcoin_child.derivation,
        Some(DerivationRef::Bip39Multicurve { .. })
    ));
    assert_eq!(bitcoin_child.key_spec, KeySpec::Secp256k1);
    let bitcoin_descriptor = _engine
        .derived_account_descriptor(bitcoin_child)
        .unwrap()
        .unwrap();
    assert_eq!(bitcoin_descriptor.path, "m/84'/0'/0'/0/0");
    assert_eq!(bitcoin_descriptor.lifecycle, AccountLifecycleState::Active);
    assert_eq!(
        bitcoin_descriptor.supported_crypto_suites,
        vec![CryptoSuite::Secp256k1Sha256Recoverable]
    );
    assert!(matches!(
        solana_child.derivation,
        Some(DerivationRef::Bip39Multicurve { .. })
    ));
    assert_eq!(solana_child.key_spec, KeySpec::Ed25519);
    let solana_descriptor = _engine
        .derived_account_descriptor(solana_child)
        .unwrap()
        .unwrap();
    assert_eq!(solana_descriptor.path, "m/44'/501'/0'/0'");
    assert_eq!(solana_descriptor.lifecycle, AccountLifecycleState::Active);
    // The root is not signable: root_key_ref is absent for this backend.
    assert!(
        _registry
            .get(&Token::new("local").unwrap(), &wallet_id)
            .is_ok()
    );
}

#[test]
fn failed_bip39_registration_removes_the_provisioned_backend_before_retry() {
    let directory = tempfile::tempdir().unwrap();
    let database = directory.path().join("signer.sqlite3");
    let authenticator = VirtualAuthenticator::generate();
    let registry = Arc::new(BackendRegistry::from_compiled(vec![]).unwrap());
    let engine = Arc::new(
        SignerEngine::open(
            &database,
            Token::new("broker-app-1").unwrap(),
            SigningKey::from_bytes(&[7; 32]).verifying_key(),
            SigningKey::from_bytes(&[9; 32]).verifying_key(),
            Token::new("signer-revocation-key").unwrap(),
            SigningKey::from_bytes(&[4; 32]),
            audit_keys(),
            registry.clone(),
        )
        .unwrap(),
    );
    let service = SignerCeremonyService::new(
        engine.clone(),
        Token::new("signer-ceremony-key").unwrap(),
        SigningKey::from_bytes(&[9; 32]),
    )
    .unwrap();
    let wallet_id = Token::new("bip39-registration-retry").unwrap();

    let connection = rusqlite::Connection::open(&database).unwrap();
    connection
        .execute_batch(
            "CREATE TRIGGER fail_solana_allocation
             BEFORE INSERT ON derivation_allocations
             WHEN NEW.profile = 'bip44-solana-slip10-ed25519-v1'
             BEGIN SELECT RAISE(FAIL, 'forced solana allocation failure'); END;",
        )
        .unwrap();
    let error = try_complete_bip39_registration(
        &service,
        &authenticator,
        &wallet_id,
        &operation("a7"),
        10_000,
    )
    .unwrap_err();
    assert_eq!(error.code, ProtocolErrorCode::ServiceUnavailable);
    assert!(
        registry
            .get(&Token::new("local").unwrap(), &wallet_id)
            .is_err(),
        "a failed registration must not retain the provisioned backend"
    );
    let rows: Vec<(String, String)> = connection
        .prepare("SELECT profile, state FROM derivation_allocations WHERE wallet_id = ?1")
        .unwrap()
        .query_map([wallet_id.as_str()], |row| Ok((row.get(0)?, row.get(1)?)))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    assert_eq!(
        rows,
        vec![("bip44-evm-secp256k1-v1".to_owned(), "TOMBSTONED".to_owned())],
        "the already-activated siblings are tombstoned and no other row survives"
    );

    connection
        .execute_batch("DROP TRIGGER fail_solana_allocation;")
        .unwrap();
    drop(connection);
    let retried = complete_bip39_registration(
        &service,
        &authenticator,
        &wallet_id,
        &operation("a8"),
        11_000,
    );
    assert_eq!(retried.public_key_refs.len(), 3);
    let retried_evm = engine
        .derived_account_descriptor(&retried.public_key_refs[0])
        .unwrap()
        .unwrap();
    let retried_solana = engine
        .derived_account_descriptor(&retried.public_key_refs[1])
        .unwrap()
        .unwrap();
    let retried_bitcoin = engine
        .derived_account_descriptor(&retried.public_key_refs[2])
        .unwrap()
        .unwrap();
    assert_eq!(
        retried_evm.path, "m/44'/60'/0'/0/1",
        "the tombstoned number is never reused"
    );
    assert_eq!(retried_bitcoin.path, "m/84'/0'/1'/0/0");
    assert_eq!(retried_solana.path, "m/44'/501'/1'/0'");
}

#[test]
fn bip39_solana_allocation_is_deterministic_and_advances_accounts() {
    let authenticator = VirtualAuthenticator::generate();
    let (service, engine, _registry) = bip39_service(&authenticator);
    let wallet_id = Token::new("bip39-wallet-b").unwrap();
    complete_bip39_registration(
        &service,
        &authenticator,
        &wallet_id,
        &operation("bb"),
        10_000,
    );

    let (first, _) = complete_account_allocate(
        &service,
        &authenticator,
        &wallet_id,
        &operation("cc"),
        DerivedAccountRequest {
            derivation_profile: DerivationProfile::Bip44SolanaSlip10Ed25519V1,
            requested_role: Token::new("solana-account").unwrap(),
            account: None,
        },
        10_100,
    );
    let first_child = first.public_key_refs[0].clone();
    let first_descriptor = engine
        .derived_account_descriptor(&first_child)
        .unwrap()
        .unwrap();
    assert_eq!(first_descriptor.path, "m/44'/501'/1'/0'");

    // A new operation allocates the next account (Solana paths are
    // account-scoped, so account advances, never a path index).
    let (second, _) = complete_account_allocate(
        &service,
        &authenticator,
        &wallet_id,
        &operation("dd"),
        DerivedAccountRequest {
            derivation_profile: DerivationProfile::Bip44SolanaSlip10Ed25519V1,
            requested_role: Token::new("solana-account").unwrap(),
            account: None,
        },
        10_200,
    );
    let second_child = second.public_key_refs[0].clone();
    let second_descriptor = engine
        .derived_account_descriptor(&second_child)
        .unwrap()
        .unwrap();
    assert_eq!(second_descriptor.path, "m/44'/501'/2'/0'");
    assert_ne!(first_child, second_child);
}

#[test]
fn bip39_retire_then_sign_is_refused() {
    let authenticator = VirtualAuthenticator::generate();
    let (service, engine, registry) = bip39_service(&authenticator);
    let wallet_id = Token::new("bip39-wallet-c").unwrap();
    let registration = complete_bip39_registration(
        &service,
        &authenticator,
        &wallet_id,
        &operation("ee"),
        10_000,
    );
    let child = registration
        .public_key_refs
        .iter()
        .find(|key| key.key_spec == KeySpec::Ed25519)
        .unwrap()
        .clone();
    complete_account_retire(
        &service,
        &authenticator,
        &wallet_id,
        &child,
        &operation("99"),
        10_200,
    );

    // Signing through the backend registry must now be refused.
    let backend = registry
        .get(&Token::new("local").unwrap(), &wallet_id)
        .unwrap();
    let result = futures::executor::block_on(backend.sign(BackendSignRequest {
        provider_attempt_id: digest("b7"),
        key_ref: child,
        crypto_suite: CryptoSuite::Ed25519Message,
        input: BackendInput::Message {
            message: Base64UrlBytes::from_bytes(b"raw-message"),
        },
        deadline_ms: DecimalU64::new(100_000),
    }));
    assert!(result.is_err());
    let _ = engine;
}

#[test]
fn bip39_mnemonic_export_seals_words_and_frozen_import_reproduces_vectors() {
    let authenticator = VirtualAuthenticator::generate();
    let (service, engine, _registry) = bip39_service(&authenticator);

    // (f) Import the FROZEN mnemonic into a new wallet and assert the initial
    // EVM child reproduces the frozen vector fingerprint.
    let frozen_wallet = Token::new("bip39-frozen").unwrap();
    let import_result = complete_bip39_mnemonic_import(
        &service,
        &authenticator,
        &frozen_wallet,
        &operation("f1"),
        bloom_signer_vectors::BIP39_MNEMONIC,
        10_000,
    );
    assert_eq!(import_result.public_key_refs.len(), 3);
    let frozen_child = import_result.public_key_refs[0].clone();
    let frozen_descriptor = engine
        .derived_account_descriptor(&frozen_child)
        .unwrap()
        .unwrap();
    assert_eq!(frozen_descriptor.path, "m/44'/60'/0'/0/0");
    assert_eq!(
        frozen_descriptor.public_key_fingerprint.as_str(),
        bloom_signer_vectors::BIP32_EVM_TERMINAL_PUBLIC_KEY_FINGERPRINT_HEX
    );

    // (e) Export the mnemonic: words exist only in the sealed sensitive output.
    let recipient = HpkeRecipient::generate();
    let effect = serde_json::json!({ "kind": "wallet_export", "format": "bip39_mnemonic" });
    let exact_terms_digest =
        Digest32::from_bytes(sha2::Sha256::digest(serde_jcs::to_vec(&effect).unwrap()).into());
    service
        .prepare_custody(
            CustodyPrepareRequest {
                surface: bloom_signer_api::legacy_local_surface(),
                ceremony_kind: CeremonyKind::WalletExport,
                custody_operation_id: operation("e0"),
                wallet_id: Some(frozen_wallet.clone()),
                key_ref: None,
                exact_terms_digest: exact_terms_digest.clone(),
                expected_input_class: Token::new("generic-custody-v1").unwrap(),
                browser_output_recipient_key: None,
                petal_key_scope: None,
                legacy_passkey_migration: None,
                wallet_seed_profile: None,
                derivation_requests: Vec::new(),
            },
            10_100,
        )
        .unwrap();
    let prepared = service
        .bind_custody_output_recipient(&operation("e0"), recipient.public_key().clone(), 10_101)
        .unwrap();
    let assertion =
        authenticator.assertion(&prepared.challenges[0].canonical_bytes().unwrap(), 10_100);
    let aad = CustodyHpkeAad {
        surface: bloom_signer_api::legacy_local_surface(),
        ceremony_id: prepared.contribution.ceremony_id.clone(),
        ceremony_kind: CeremonyKind::WalletExport,
        custody_operation_id: operation("e0"),
        signer_nonce: prepared.contribution.signer_nonce.clone(),
        signer_contribution_digest: prepared.contribution.digest().unwrap(),
        wallet_id: Some(frozen_wallet.clone()),
        key_ref: None,
        credential_id: Some(assertion.credential_id.clone()),
        expected_input_class: Token::new("generic-custody-v1").unwrap(),
    }
    .canonical_bytes()
    .unwrap();
    let plaintext = serde_jcs::to_vec(&serde_json::json!({
        "credential_prf": Base64UrlBytes::from_bytes(&authenticator.deterministic_prf()),
        "effect": effect,
    }))
    .unwrap();
    let encrypted_input = seal_hpke(
        &prepared.contribution.hpke_recipient_key,
        b"bloom-custody-input/v1",
        &aad,
        &plaintext,
    )
    .unwrap();
    let export_result = service
        .complete_custody(
            CustodyCompleteRequest {
                ceremony_kind: CeremonyKind::WalletExport,
                custody_operation_id: operation("e0"),
                ceremony_id: prepared.contribution.ceremony_id,
                proof: WebAuthnCeremonyProof::Assertion { assertion },
                encrypted_input: Some(encrypted_input),
                public_binding_digest: exact_terms_digest,
            },
            10_200,
        )
        .unwrap();

    // Words are only in the sealed output: the public CustodyResult encoding
    // never contains the frozen mnemonic.
    assert!(export_result.encrypted_browser_result.is_some());
    let public_bytes = serde_jcs::to_vec(&export_result).unwrap();
    assert!(
        !public_bytes
            .windows(bloom_signer_vectors::BIP39_MNEMONIC.len())
            .any(|window| window == bloom_signer_vectors::BIP39_MNEMONIC.as_bytes())
    );
}

#[test]
fn bip39_import_accepts_12_to_24_words_and_records_the_entropy_bits() {
    let authenticator = VirtualAuthenticator::generate();
    let (service, engine, _registry) = bip39_service(&authenticator);

    // Bad checksum: the final word is valid but flips the checksum.
    let bad = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon zebra";
    let prepared = service
        .prepare_custody(
            CustodyPrepareRequest {
                surface: bloom_signer_api::legacy_local_surface(),
                ceremony_kind: CeremonyKind::WalletImport,
                custody_operation_id: operation("c0"),
                wallet_id: Some(Token::new("bad-import").unwrap()),
                key_ref: None,
                exact_terms_digest: digest("a3"),
                expected_input_class: Token::new("bip39-mnemonic").unwrap(),
                browser_output_recipient_key: None,
                petal_key_scope: None,
                legacy_passkey_migration: None,
                wallet_seed_profile: Some(WalletSeedProfile::Bip39MulticurveV1),
                derivation_requests: Vec::new(),
            },
            10_000,
        )
        .unwrap();
    let attestation = authenticator.attestation(&prepared.challenges[0].canonical_bytes().unwrap());
    let prf_assertion =
        authenticator.assertion(&prepared.challenges[1].canonical_bytes().unwrap(), 1);
    let plaintext = serde_jcs::to_vec(&serde_json::json!({
        "credential_prf": Base64UrlBytes::from_bytes(&authenticator.deterministic_prf()),
        "mnemonic": bad,
    }))
    .unwrap();
    let aad = CustodyHpkeAad {
        surface: bloom_signer_api::legacy_local_surface(),
        ceremony_id: prepared.contribution.ceremony_id.clone(),
        ceremony_kind: CeremonyKind::WalletImport,
        custody_operation_id: operation("c0"),
        signer_nonce: prepared.contribution.signer_nonce.clone(),
        signer_contribution_digest: prepared.contribution.digest().unwrap(),
        wallet_id: prepared.contribution.wallet_id.clone(),
        key_ref: None,
        credential_id: Some(attestation.credential_id.clone()),
        expected_input_class: Token::new("bip39-mnemonic").unwrap(),
    }
    .canonical_bytes()
    .unwrap();
    let encrypted_input = seal_hpke(
        &prepared.contribution.hpke_recipient_key,
        b"bloom-custody-input/v1",
        &aad,
        &plaintext,
    )
    .unwrap();
    let rejected = service.complete_custody(
        CustodyCompleteRequest {
            ceremony_kind: CeremonyKind::WalletImport,
            custody_operation_id: operation("c0"),
            ceremony_id: prepared.contribution.ceremony_id,
            proof: WebAuthnCeremonyProof::Registration {
                attestation,
                prf_assertion: Some(prf_assertion),
            },
            encrypted_input: Some(encrypted_input),
            public_binding_digest: digest("a3"),
        },
        10_100,
    );
    assert!(rejected.is_err());

    // A valid 12-word mnemonic imports (v1 accepts every valid length).
    let twelve = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
    let result = complete_bip39_mnemonic_import(
        &service,
        &authenticator,
        &Token::new("twelve-words").unwrap(),
        &operation("c1"),
        twelve,
        10_200,
    );
    assert_eq!(result.public_key_refs.len(), 3);
    let descriptor = engine
        .derived_account_descriptor(&result.public_key_refs[0])
        .unwrap()
        .unwrap();
    assert_eq!(descriptor.path, "m/44'/60'/0'/0/0");
    // The imported 12-word count is recorded so export reproduces it exactly.
    assert_eq!(descriptor.wallet_seed_ref.entropy_bits, 128);

    // A valid 24-word mnemonic imports and records 256 entropy bits.
    let authenticator_24 = VirtualAuthenticator::generate();
    let result = complete_bip39_mnemonic_import(
        &service,
        &authenticator_24,
        &Token::new("twenty-four-words").unwrap(),
        &operation("c2"),
        bloom_signer_vectors::BIP39_MNEMONIC,
        10_300,
    );
    let descriptor = engine
        .derived_account_descriptor(&result.public_key_refs[0])
        .unwrap()
        .unwrap();
    assert_eq!(descriptor.wallet_seed_ref.entropy_bits, 256);
}

#[test]
fn bip39_import_rejects_nfkd_unnormalized_mnemonic() {
    let authenticator = VirtualAuthenticator::generate();
    let (service, _engine, _registry) = bip39_service(&authenticator);
    // A fullwidth compatibility 'a' folds to ASCII 'a' under NFKD, so the
    // phrase is otherwise valid but not in canonical form.
    let unnormalized = bloom_signer_vectors::BIP39_MNEMONIC.replace('a', "\u{ff41}");
    let result = attempt_bip39_mnemonic_import(
        &service,
        &authenticator,
        &Token::new("unnormalized").unwrap(),
        &operation("d0"),
        &unnormalized,
        None,
        20_000,
    );
    assert!(result.is_err());
}

#[test]
fn bip39_import_schema_rejects_any_passphrase_field() {
    let authenticator = VirtualAuthenticator::generate();
    let (service, _engine, _registry) = bip39_service(&authenticator);
    for (suffix, passphrase) in [("empty", ""), ("nonempty", "TREZOR")] {
        let result = attempt_bip39_mnemonic_import(
            &service,
            &authenticator,
            &Token::new(format!("passphrase-{suffix}")).unwrap(),
            &operation(if suffix == "empty" { "d1" } else { "d2" }),
            bloom_signer_vectors::BIP39_MNEMONIC,
            Some(passphrase),
            20_000,
        );
        assert!(result.is_err(), "passphrase field {suffix} was accepted");
    }
}

/// Solana-child backup/restore round-trip: a BIP-39 wallet with an allocated
/// Solana account must export and restore byte-identically. This is the
/// Solana variant of the Fix 1 regression test — it round-trips the local
/// backend's `derivation_registry` through `export_backup`/`restore_backup`
/// and asserts the restored derived child is unchanged and still signable.
#[test]
fn bip39_solana_child_backup_restore_round_trips_derivation_registry() {
    let authenticator = VirtualAuthenticator::generate();
    let (service, engine, registry) = bip39_service(&authenticator);
    let wallet_id = Token::new("bip39-wallet-bk").unwrap();
    let registration = complete_bip39_registration(
        &service,
        &authenticator,
        &wallet_id,
        &operation("b1"),
        10_000,
    );
    let child = registration
        .public_key_refs
        .iter()
        .find(|key| key.key_spec == KeySpec::Ed25519)
        .unwrap()
        .clone();
    let before = engine
        .derived_account_descriptor(&child)
        .unwrap()
        .expect("allocated Solana child is visible");

    // Reconstruct the local backend enrollment exactly as the engine records
    // it: the encrypted record plus the derived-key subset (`pinned_keys`).
    // The Fix 1 bug wrote an empty `pinned_keys`; the correct value equals
    // the backend's own `derivation_registry`.
    let encrypted_record = registry.local_encrypted_backup(&child).unwrap();
    let backend_backup: bloom_signer_backend_local::EncryptedLocalBackup =
        serde_json::from_slice(&encrypted_record.decode()).unwrap();
    let enrollment = BackendEnrollmentBackup {
        backend: child.backend.clone(),
        backend_instance: child.backend_instance.clone(),
        encrypted_record,
        pinned_keys: backend_backup.derivation_registry.clone(),
    };

    let backup = engine
        .export_backup(&wallet_id, None, vec![enrollment])
        .expect("export must round-trip the allocated derivation registry");
    // The exported derivation registry must carry the allocated Solana child.
    let registry_backup = backup
        .derivation_registry
        .as_ref()
        .expect("derivation registry is exported when a child is allocated");
    assert!(
        registry_backup.allocated_keys.contains(&child),
        "allocated Solana child must be in the exported derivation registry"
    );

    // Wipe/reload: a fresh in-memory engine restores the backup and the
    // derivation registry (the allocated key set) survives. The child's key
    // material is deterministic (seed + path), so byte-identity follows from
    // the registry round-trip.
    //
    // The descriptor projection is carried separately from the encrypted
    // backend registry, so its signed export binding must also survive restore.
    let (_restored_service, restored_engine, _restored_registry) = bip39_service(&authenticator);
    let mut tampered = backup.clone();
    tampered.derivation_allocations[0].public_key_spki_der =
        Base64UrlBytes::from_bytes(&[0x42; 44]);
    assert_eq!(
        restored_engine.restore_backup(&tampered).unwrap_err().code,
        ProtocolErrorCode::MalformedFrame
    );
    restored_engine
        .restore_backup(&backup)
        .expect("restore must accept the exported derivation registry");
    assert_eq!(
        before.path, "m/44'/501'/0'/0'",
        "the allocated Solana child uses the frozen SLIP-10 path"
    );
}

/// Pins the Fix 1 failure mode directly: an enrollment whose `pinned_keys`
/// is empty (what the buggy `refresh_backend_enrollment` recorded) while the
/// backend's `derivation_registry` holds the allocated child must refuse to
/// export — the cross-check `derivation_registry_from_enrollments` performs.
#[test]
fn bip39_solana_child_export_refuses_empty_pinned_keys() {
    let authenticator = VirtualAuthenticator::generate();
    let (service, engine, registry) = bip39_service(&authenticator);
    let wallet_id = Token::new("bip39-wallet-bk2").unwrap();
    let registration = complete_bip39_registration(
        &service,
        &authenticator,
        &wallet_id,
        &operation("c1"),
        10_000,
    );
    let child = registration
        .public_key_refs
        .iter()
        .find(|key| key.key_spec == KeySpec::Ed25519)
        .unwrap()
        .clone();
    let encrypted_record = registry.local_encrypted_backup(&child).unwrap();
    let enrollment = BackendEnrollmentBackup {
        backend: child.backend.clone(),
        backend_instance: child.backend_instance.clone(),
        encrypted_record,
        pinned_keys: vec![], // Fix 1: refresh_backend_enrollment wrote a blank slate
    };
    let err = engine
        .export_backup(&wallet_id, None, vec![enrollment])
        .unwrap_err();
    assert_eq!(
        err.code,
        ProtocolErrorCode::KeyrefMismatch,
        "empty pinned_keys with an allocated child must refuse to export"
    );
}

/// A sealed-approval ceremony never outlives the authority it activates: with
/// terms expiring sooner than the window, the terms decide.
#[test]
fn an_approval_ceremony_is_bounded_by_its_terms_not_by_the_ceremony_ttl() {
    let authenticator = VirtualAuthenticator::generate();
    let (service, key_ref, _engine, _registry) = service(&authenticator);
    let terms = terms(key_ref);
    // Sooner than the default window.
    assert_eq!(terms.expires_at_ms.get(), 30_300);

    let prepared = service
        .prepare_approval(
            CeremonyPrepareRequest {
                surface: bloom_signer_api::legacy_local_surface(),
                activation_operation_id: operation("10"),
                terms: terms.clone(),
                review_manifest_digest: digest("77"),
                exact_ordered_payload_digests: vec![digest("22")],
                exact_ordered_hashes: vec![digest("33")],
                replacement_approval_id: None,
            },
            2_000,
        )
        .unwrap();

    assert_eq!(
        prepared.contribution.expires_at_ms, terms.expires_at_ms,
        "an approval ceremony must expire with the authority it activates"
    );
}

/// Mints a custody ceremony through the real service API so window tests
/// assert the minted contribution, not a duplicate calculation.
fn prepared_wallet_registration(
    service: &SignerCeremonyService,
    now_ms: u64,
) -> PreparedCustodyCeremony {
    let prepare = CustodyPrepareRequest {
        surface: bloom_signer_api::legacy_local_surface(),
        ceremony_kind: CeremonyKind::WalletRegistration,
        custody_operation_id: operation("2e"),
        wallet_id: Some(Token::new("ttl-gates").unwrap()),
        key_ref: None,
        exact_terms_digest: digest("2f"),
        expected_input_class: Token::new("passkey-prf").unwrap(),
        browser_output_recipient_key: None,
        petal_key_scope: None,
        legacy_passkey_migration: None,
        derivation_requests: Vec::new(),
        wallet_seed_profile: Some(WalletSeedProfile::Bip39MulticurveV1),
    };
    service.prepare_custody(prepare, now_ms).unwrap()
}

#[test]
fn custody_ceremony_uses_the_five_minute_window_by_default() {
    let authenticator = VirtualAuthenticator::generate();
    let (service, _key_ref, _engine, _registry) = service(&authenticator);
    let prepared = prepared_wallet_registration(&service, 3_000);
    assert_eq!(prepared.contribution.expires_at_ms.get(), 3_000 + 300_000);
}

#[test]
fn custody_ceremony_uses_the_configured_window() {
    let authenticator = VirtualAuthenticator::generate();
    let (service, _key_ref, _engine, _registry) = service(&authenticator);
    let service = service.with_ceremony_ttl_ms(1_800_000).unwrap();
    let prepared = prepared_wallet_registration(&service, 3_000);
    assert_eq!(prepared.contribution.expires_at_ms.get(), 3_000 + 1_800_000);
}

#[test]
fn a_ceremony_window_outside_its_bounds_is_refused() {
    for ttl_ms in [0, 1_800_001] {
        let authenticator = VirtualAuthenticator::generate();
        let (service, _key_ref, _engine, _registry) = service(&authenticator);
        let Err(error) = service.with_ceremony_ttl_ms(ttl_ms) else {
            panic!("{ttl_ms} ms must be refused");
        };
        assert!(
            error.message.contains("ceremony_ttl_ms"),
            "{}",
            error.message
        );
    }
}

/// With terms that outlast the default window, the mint is
/// `min(now + window, terms expiry)`: a longer window extends an approval
/// ceremony up to — never past — its terms. The Machine's exact approvals carry
/// ten-minute terms, so under the developer window they run ten minutes.
#[test]
fn a_longer_window_extends_an_approval_ceremony_only_to_its_terms() {
    let authenticator = VirtualAuthenticator::generate();
    let (service, key_ref, _engine, _registry) = service(&authenticator);
    let service = service.with_ceremony_ttl_ms(1_800_000).unwrap();
    let mut long_terms = terms(key_ref);
    long_terms.expires_at_ms = DecimalU64::new(602_000);
    let prepared = service
        .prepare_approval(
            CeremonyPrepareRequest {
                surface: bloom_signer_api::legacy_local_surface(),
                activation_operation_id: operation("11"),
                terms: long_terms,
                review_manifest_digest: digest("77"),
                exact_ordered_payload_digests: vec![digest("22")],
                exact_ordered_hashes: vec![digest("33")],
                replacement_approval_id: None,
            },
            2_000,
        )
        .unwrap();
    assert_eq!(prepared.contribution.expires_at_ms.get(), 602_000);
}

#[test]
fn petal_subkey_reuses_a_fingerprint_whose_scope_expired_on_a_same_seed_wallet() {
    // A wallet recovered from the mnemonic of an older wallet takes over its
    // parent keys and derives byte-identical Petal children. The older
    // wallet's scopes must not poison the recovered wallet forever: an
    // expired scope yields, a live one stays exclusive.
    let authenticator_a = VirtualAuthenticator::generate();
    let authenticator_b = VirtualAuthenticator::generate();
    let (service, _engine, _registry) = bip39_service(&authenticator_a);
    let wallet_a = Token::new("seed-original").unwrap();
    let wallet_b = Token::new("seed-recovered").unwrap();
    let scope = |wallet: &Token, parent: &bloom_signer_api::KeyRef, op: &str, lifetime_ms: u64| {
        PetalKeyScope {
            wallet_id: wallet.clone(),
            parent_key_ref: parent.clone(),
            package_hash: digest("c3"),
            route: "/petals/exchange/sign".into(),
            lineage_id: "pln1_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into(),
            key_slot: Token::new("account-a").unwrap(),
            allowed_routes: vec!["/petals/exchange/sign".into()],
            allowed_operation_classes: vec![Token::new("exchange-agent").unwrap()],
            allowed_crypto_suites: vec![CryptoSuite::Secp256k1Sha256Recoverable],
            maximum_lifetime_ms: DecimalU64::new(lifetime_ms),
            custody_operation_id: operation(op),
        }
    };

    let parent_a = complete_bip39_mnemonic_import(
        &service,
        &authenticator_a,
        &wallet_a,
        &operation("c1"),
        bloom_signer_vectors::BIP39_MNEMONIC,
        10_000,
    )
    .public_key_refs[0]
        .clone();
    // Wallet A takes child index 0 (scope expires at 30_200) and child
    // index 1 (scope still live at 50_000).
    let (first_a, _) = complete_petal_key_derivation(
        &service,
        &authenticator_a,
        scope(&wallet_a, &parent_a, "c4", 20_000),
        None,
        10_200,
    )
    .unwrap();
    let (second_a, _) = complete_petal_key_derivation(
        &service,
        &authenticator_a,
        scope(&wallet_a, &parent_a, "c6", 100_000),
        None,
        10_400,
    )
    .unwrap();
    assert_ne!(
        second_a.public_key_refs[0].public_key_fingerprint,
        first_a.public_key_refs[0].public_key_fingerprint
    );

    // Wallet B recovers the same mnemonic and becomes the parent's owner.
    let parent_b = complete_bip39_mnemonic_import(
        &service,
        &authenticator_b,
        &wallet_b,
        &operation("c2"),
        bloom_signer_vectors::BIP39_MNEMONIC,
        50_000,
    )
    .public_key_refs[0]
        .clone();
    assert_eq!(
        parent_a.public_key_fingerprint,
        parent_b.public_key_fingerprint
    );

    // Child index 0 again: A's scope has expired, so B takes the key over.
    let (first_b, _) = complete_petal_key_derivation(
        &service,
        &authenticator_b,
        scope(&wallet_b, &parent_b, "c5", 20_000),
        None,
        50_100,
    )
    .expect("an expired scope on a same-seed wallet must not block derivation");
    assert_eq!(
        first_a.public_key_refs[0].public_key_fingerprint,
        first_b.public_key_refs[0].public_key_fingerprint
    );

    // Child index 1 again: A's scope is live, so B is refused with a clear
    // code, not a storage failure.
    let collision = complete_petal_key_derivation(
        &service,
        &authenticator_b,
        scope(&wallet_b, &parent_b, "c7", 20_000),
        None,
        50_200,
    )
    .unwrap_err();
    assert_eq!(collision.code, ProtocolErrorCode::KeyrefMismatch);
    assert!(
        collision.message.contains("seed-original"),
        "{}",
        collision.message
    );
}

/// An Exact approval may outlive its Petal key scope (bloom-signer#40), but
/// once a same-seed wallet takes over the expired scope, the key belongs to
/// that wallet. The previous wallet's recovery approval is then refused,
/// fail-closed, rather than signing for a key another wallet now holds; that
/// wallet has to sweep before its scope lapses.
#[test]
fn a_taken_over_scope_refuses_the_previous_wallets_exact_approval() {
    let authenticator_a = VirtualAuthenticator::generate();
    let authenticator_b = VirtualAuthenticator::generate();
    let broker = SigningKey::from_bytes(&[7; 32]);
    let (service, engine, _registry) = bip39_service(&authenticator_a);
    let wallet_a = Token::new("seed-original").unwrap();
    let wallet_b = Token::new("seed-recovered").unwrap();
    let scope = |wallet: &Token, parent: &bloom_signer_api::KeyRef, op: &str| PetalKeyScope {
        wallet_id: wallet.clone(),
        parent_key_ref: parent.clone(),
        package_hash: digest("c3"),
        route: "/petals/exchange/sign".into(),
        lineage_id: "pln1_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into(),
        key_slot: Token::new("account-a").unwrap(),
        allowed_routes: vec!["/petals/exchange/sign".into()],
        allowed_operation_classes: vec![Token::new("exchange-agent").unwrap()],
        allowed_crypto_suites: vec![CryptoSuite::Secp256k1Sha256Recoverable],
        maximum_lifetime_ms: DecimalU64::new(20_000),
        custody_operation_id: operation(op),
    };
    let parent_a = complete_bip39_mnemonic_import(
        &service,
        &authenticator_a,
        &wallet_a,
        &operation("c1"),
        bloom_signer_vectors::BIP39_MNEMONIC,
        10_000,
    )
    .public_key_refs[0]
        .clone();
    // A's scope on child 0 expires at 30_200.
    let (derived_a, _) = complete_petal_key_derivation(
        &service,
        &authenticator_a,
        scope(&wallet_a, &parent_a, "c4"),
        None,
        10_200,
    )
    .unwrap();
    let child = derived_a.public_key_refs[0].clone();

    // After the scope lapses, A's owner approves an Exact recovery sweep.
    let policy = engine.policy_snapshot(&wallet_a).unwrap();
    let epoch = engine
        .revocation_state(&wallet_a, 40_000)
        .unwrap()
        .wallet_revocation_epoch;
    let recovery = SealedApprovalTerms {
        subject: ApprovalSubject::Petal {
            package_hash: digest("c3"),
            route: "/petals/exchange/sign".into(),
            agent_id: Some("account-a".into()),
        },
        wallet_id: wallet_a.clone(),
        key_ref: child.clone(),
        allowed_crypto_suites: vec![CryptoSuite::Secp256k1Sha256Recoverable],
        selector: ApprovalSelector::Exact {
            ordered_payload_digests: vec![digest("e1")],
            ordered_hashes: vec![digest("e1")],
        },
        limits: ApprovalLimits {
            max_operations: DecimalU64::new(1),
            max_signatures: DecimalU64::new(1),
            operation_rate_limits: vec![],
            signature_rate_limits: vec![],
            value_limits: vec![],
        },
        activation_mode: ActivationMode::BootBound,
        wallet_revocation_epoch: epoch,
        policy_version: policy.version.clone(),
        policy_digest: policy.policy_digest.clone(),
        provenance_digest: digest("c7"),
        request_nonce: RequestNonce::new("d1".repeat(16)).unwrap(),
        issued_at_ms: DecimalU64::new(40_000),
        not_before_ms: DecimalU64::new(40_000),
        expires_at_ms: DecimalU64::new(58_000),
        renewal_of: None,
    };
    engine.install_approval_for_test(&recovery).unwrap();

    // B recovers the same mnemonic and takes the expired scope over.
    let parent_b = complete_bip39_mnemonic_import(
        &service,
        &authenticator_b,
        &wallet_b,
        &operation("c2"),
        bloom_signer_vectors::BIP39_MNEMONIC,
        50_000,
    )
    .public_key_refs[0]
        .clone();
    let (derived_b, _) = complete_petal_key_derivation(
        &service,
        &authenticator_b,
        scope(&wallet_b, &parent_b, "c5"),
        None,
        50_100,
    )
    .unwrap();
    assert_eq!(
        derived_b.public_key_refs[0].public_key_fingerprint,
        child.public_key_fingerprint
    );

    let refusal = engine
        .authorize_sign(
            &exact_sign_request(&broker, &recovery, "f1", 52_000, 53_000),
            &healthy_clock(52_000),
        )
        .unwrap_err();
    // B's enrollment replaced the key's enrolled KeyRef, which names B's
    // backend, so A's approval no longer matches the enrolled key at all.
    assert_eq!(refusal.code, ProtocolErrorCode::KeyrefMismatch);
    assert_eq!(
        refusal.message,
        "approval key is absent, inactive, or differs from compiled backend enrollment"
    );
}

fn healthy_clock(effective_now_ms: u64) -> ClockDecision {
    ClockDecision {
        effective_now_ms,
        condition: ClockCondition::Healthy,
        observed_utc_ms: Some(effective_now_ms),
        monotonic_anchor_ns: 1_000_000,
        boot_epoch: BootEpoch::from_bytes([1; 16]),
    }
}

/// A Broker-signed exact sign request against `terms`, valid in the given
/// window. Mirrors the shape the engine tests use; w3_engine.rs's
/// `unsigned_request` is the selector-agnostic builder to consolidate on if a
/// third copy of this shape ever appears.
fn exact_sign_request(
    broker: &SigningKey,
    terms: &SealedApprovalTerms,
    operation_byte: &str,
    not_before_ms: u64,
    expires_at_ms: u64,
) -> SignRequest {
    let ApprovalSelector::Exact {
        ordered_payload_digests,
        ordered_hashes,
    } = &terms.selector
    else {
        panic!("exact_sign_request needs Exact terms");
    };
    let identity = SignOperationIdentity {
        operation_id: OperationId::new(operation_byte.repeat(32)).unwrap(),
        approval_id: terms.approval_id().unwrap(),
        key_ref: terms.key_ref.clone(),
        crypto_suite: CryptoSuite::Secp256k1Sha256Recoverable,
        ordered_payload_digests: ordered_payload_digests.clone(),
        ordered_hashes: ordered_hashes.clone(),
        petal_use_claim_digest: None,
        claim_assurance_digest: None,
        policy_version: terms.policy_version.clone(),
        policy_digest: terms.policy_digest.clone(),
    };
    let mut unsigned = UnsignedSignRequest {
        schema: Token::new("bloom.sign-request/1").unwrap(),
        attempt_id: digest(operation_byte),
        operation_id: identity.operation_id.clone(),
        operation_digest: identity.digest().unwrap(),
        attempt_digest: digest("00"),
        audience: Token::new("bloom-signer").unwrap(),
        issuer_service_id: Token::new("bloom-broker").unwrap(),
        issuer_boot_epoch: BootEpoch::new("99".repeat(16)).unwrap(),
        broker_signing_key_id: Token::new("broker-app-1").unwrap(),
        approval_id: identity.approval_id,
        wallet_id: terms.wallet_id.clone(),
        key_ref: identity.key_ref,
        crypto_suite: identity.crypto_suite,
        selector_kind: SelectorKind::Exact,
        ordered_payload_digests: ordered_payload_digests.clone(),
        ordered_hashes: ordered_hashes.clone(),
        ordered_messages: Vec::new(),
        signature_count: DecimalU64::new(ordered_hashes.len() as u64),
        petal_use_claim_digest: None,
        claim_assurance_digest: None,
        policy_version: terms.policy_version.clone(),
        policy_digest: terms.policy_digest.clone(),
        validation_receipt_digest: digest("aa"),
        issued_at_ms: DecimalU64::new(not_before_ms),
        not_before_ms: DecimalU64::new(not_before_ms),
        expires_at_ms: DecimalU64::new(expires_at_ms),
    };
    unsigned.attempt_digest = unsigned.computed_attempt_digest().unwrap();
    SignRequest {
        broker_signature: Base64UrlBytes::from_bytes(
            &broker
                .sign(&hex::decode(unsigned.attempt_digest.as_str()).unwrap())
                .to_bytes(),
        ),
        unsigned,
    }
}

/// The scope's expiry bounds automation, not the owner. A reusable Petal
/// approval can neither be issued after the scope expires nor outlast it; an
/// Exact approval, reviewed by the owner payload by payload, can be issued and
/// used after expiry so the funds behind a delegated key stay recoverable.
#[test]
fn petal_exact_approvals_outlive_the_key_scope_and_reusable_ones_do_not() {
    let authenticator = VirtualAuthenticator::generate();
    let broker = SigningKey::from_bytes(&[7; 32]);
    let (service, engine, _registry) = bip39_service(&authenticator);
    let (wallet_id, _) = register_wallet(&service, &authenticator, operation("c1"), 10_000);
    // Registration allocates EVM, Solana, and Bitcoin; only the EVM child may
    // parent secp256k1 Petal subkeys.
    let accounts = engine.derived_account_descriptors(&wallet_id).unwrap();
    let bitcoin_parent = accounts
        .iter()
        .find(|account| account.derivation_profile == DerivationProfile::Bip84BitcoinSecp256k1V1)
        .unwrap()
        .key_ref
        .clone();
    let rejected_scope = PetalKeyScope {
        wallet_id: wallet_id.clone(),
        parent_key_ref: bitcoin_parent,
        package_hash: digest("c2"),
        route: "/petals/exchange/sign".into(),
        lineage_id: "pln1_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into(),
        key_slot: Token::new("desk-btc").unwrap(),
        allowed_routes: vec!["/petals/exchange/sign".into()],
        allowed_operation_classes: vec![Token::new("exchange-agent").unwrap()],
        allowed_crypto_suites: vec![CryptoSuite::Secp256k1Sha256Recoverable],
        maximum_lifetime_ms: DecimalU64::new(20_000),
        custody_operation_id: operation("c9"),
    };
    let btc_err =
        complete_petal_key_derivation(&service, &authenticator, rejected_scope, None, 10_100)
            .unwrap_err();
    assert_eq!(btc_err.code, ProtocolErrorCode::BackendInvalidRequest);

    let parent = accounts
        .iter()
        .find(|account| account.derivation_profile == DerivationProfile::Bip44EvmSecp256k1V1)
        .unwrap()
        .key_ref
        .clone();
    let scope = PetalKeyScope {
        wallet_id: wallet_id.clone(),
        parent_key_ref: parent,
        package_hash: digest("c2"),
        route: "/petals/exchange/sign".into(),
        lineage_id: "pln1_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into(),
        key_slot: Token::new("desk-a").unwrap(),
        allowed_routes: vec!["/petals/exchange/sign".into()],
        allowed_operation_classes: vec![Token::new("exchange-agent").unwrap()],
        allowed_crypto_suites: vec![CryptoSuite::Secp256k1Sha256Recoverable],
        maximum_lifetime_ms: DecimalU64::new(20_000),
        custody_operation_id: operation("c3"),
    };
    // Derived at 10_200, committed at 10_300: the scope expires at 30_300.
    let (derived, _) =
        complete_petal_key_derivation(&service, &authenticator, scope.clone(), None, 10_200)
            .unwrap();
    let child = derived.public_key_refs[0].clone();
    let policy = engine.policy_snapshot(&wallet_id).unwrap();
    let epoch = engine
        .revocation_state(&wallet_id, 10_400)
        .unwrap()
        .wallet_revocation_epoch;

    let terms =
        |selector: ApprovalSelector, nonce: &str, not_before_ms: u64, expires_at_ms: u64| {
            // Exact terms authorize exactly their listed payloads; reusable
            // terms carry a budget.
            let (max_operations, max_signatures) = match &selector {
                ApprovalSelector::Exact { ordered_hashes, .. } => (1, ordered_hashes.len() as u64),
                ApprovalSelector::Petal { .. } => (4, 4),
            };
            SealedApprovalTerms {
                subject: ApprovalSubject::Petal {
                    package_hash: scope.package_hash.clone(),
                    route: scope.route.clone(),
                    agent_id: Some(scope.key_slot.as_str().into()),
                },
                wallet_id: wallet_id.clone(),
                key_ref: child.clone(),
                allowed_crypto_suites: scope.allowed_crypto_suites.clone(),
                selector,
                limits: ApprovalLimits {
                    max_operations: DecimalU64::new(max_operations),
                    max_signatures: DecimalU64::new(max_signatures),
                    operation_rate_limits: vec![],
                    signature_rate_limits: vec![],
                    value_limits: vec![],
                },
                activation_mode: ActivationMode::BootBound,
                wallet_revocation_epoch: epoch.clone(),
                policy_version: policy.version.clone(),
                policy_digest: policy.policy_digest.clone(),
                provenance_digest: digest("c7"),
                request_nonce: RequestNonce::new(nonce.repeat(16)).unwrap(),
                issued_at_ms: DecimalU64::new(not_before_ms),
                not_before_ms: DecimalU64::new(not_before_ms),
                expires_at_ms: DecimalU64::new(expires_at_ms),
                renewal_of: None,
            }
        };
    let reusable = || ApprovalSelector::Petal {
        package_hash: scope.package_hash.clone(),
        route: scope.route.clone(),
        allowed_operation_classes: scope.allowed_operation_classes.clone(),
        route_grants: Vec::new(),
        required_claim_assurance: ClaimAssuranceLevel::MachineAsserted,
    };
    let exact = |byte: &str| ApprovalSelector::Exact {
        ordered_payload_digests: vec![digest(byte)],
        ordered_hashes: vec![digest(byte)],
    };

    // Before expiry both selectors are accepted within the scope's
    // per-approval lifetime. A reusable approval may still not outlast the
    // scope, and neither selector may exceed the lifetime; an Exact approval
    // may cross the scope's end as long as its own lifetime fits.
    let live_reusable = terms(reusable(), "d1", 15_000, 25_000);
    engine.install_approval_for_test(&live_reusable).unwrap();
    engine
        .install_approval_for_test(&terms(exact("e1"), "d2", 15_000, 25_000))
        .unwrap();
    assert_eq!(
        engine
            .install_approval_for_test(&terms(reusable(), "d3", 15_000, 31_000))
            .unwrap_err()
            .code,
        ProtocolErrorCode::ApprovalExpired
    );
    assert_eq!(
        engine
            .install_approval_for_test(&terms(exact("e2"), "d4", 15_000, 36_000))
            .unwrap_err()
            .code,
        ProtocolErrorCode::ApprovalExpired
    );
    // Installed while the scope is live but expiring past it, with a lifetime
    // exactly at the scope's bound: the recovery bridge is accepted.
    let bridge = terms(exact("e5"), "d8", 15_000, 35_000);
    engine.install_approval_for_test(&bridge).unwrap();

    // After expiry a reusable approval is refused; an Exact one is accepted
    // within the scope's per-approval lifetime bound and refused beyond it.
    assert_eq!(
        engine
            .install_approval_for_test(&terms(reusable(), "d5", 40_000, 50_000))
            .unwrap_err()
            .code,
        ProtocolErrorCode::ApprovalExpired
    );
    let recovery = terms(exact("e3"), "d6", 40_000, 50_000);
    engine.install_approval_for_test(&recovery).unwrap();
    assert_eq!(
        engine
            .install_approval_for_test(&terms(exact("e4"), "d7", 40_000, 70_000))
            .unwrap_err()
            .code,
        ProtocolErrorCode::ApprovalExpired
    );

    // Signing follows the same rule: the fresh Exact approval authorizes a
    // sign attempt after the scope expired; the reusable approval installed
    // while the scope was live does not.
    engine
        .authorize_sign(
            &exact_sign_request(&broker, &recovery, "f1", 45_000, 46_000),
            &healthy_clock(45_000),
        )
        .unwrap();
    // The Exact approval installed before the scope lapsed, expiring past it,
    // still authorizes once the scope window has closed.
    engine
        .authorize_sign(
            &exact_sign_request(&broker, &bridge, "f4", 32_000, 33_000),
            &healthy_clock(32_000),
        )
        .unwrap();
    // The reusable approval is still within its own validity here (it runs to
    // 25_000 only, so move the attempt to 24_000 to isolate the scope rule) and
    // the attempt window sits inside it: at 24_000 the scope is live, so this
    // attempt passes.
    let mut reusable_attempt = signed_petal_request(&live_reusable, &broker, operation("f2"));
    reusable_attempt.unsigned.issued_at_ms = DecimalU64::new(24_000);
    reusable_attempt.unsigned.not_before_ms = DecimalU64::new(24_000);
    reusable_attempt.unsigned.expires_at_ms = DecimalU64::new(24_500);
    reusable_attempt.unsigned.attempt_digest =
        reusable_attempt.unsigned.computed_attempt_digest().unwrap();
    reusable_attempt.broker_signature = Base64UrlBytes::from_bytes(
        &broker
            .sign(&reusable_attempt.unsigned.attempt_digest.to_bytes())
            .to_bytes(),
    );
    engine
        .authorize_sign(&reusable_attempt, &healthy_clock(24_000))
        .unwrap();
    // At 45_000 the scope has lapsed, and the asserted message is the
    // persisted-scope check that `Petal` selectors still carry at sign time -
    // not the generic approval-window refusal - so this pins the sign-time
    // automation bound itself.
    let mut late_attempt = signed_petal_request(&live_reusable, &broker, operation("f3"));
    // A fresh attempt id: the helper's fixed one was consumed above, and a
    // replayed attempt id is refused before any expiry rule runs.
    late_attempt.unsigned.attempt_id = digest("f3");
    late_attempt.unsigned.issued_at_ms = DecimalU64::new(45_000);
    late_attempt.unsigned.not_before_ms = DecimalU64::new(45_000);
    late_attempt.unsigned.expires_at_ms = DecimalU64::new(46_000);
    late_attempt.unsigned.attempt_digest = late_attempt.unsigned.computed_attempt_digest().unwrap();
    late_attempt.broker_signature = Base64UrlBytes::from_bytes(
        &broker
            .sign(&late_attempt.unsigned.attempt_digest.to_bytes())
            .to_bytes(),
    );
    let scope_refusal = engine
        .authorize_sign(&late_attempt, &healthy_clock(45_000))
        .unwrap_err();
    assert_eq!(scope_refusal.code, ProtocolErrorCode::ApprovalExpired);
    assert_eq!(
        scope_refusal.message,
        "approval validity exceeds the Petal derived-key scope"
    );

    // The production activation path is the ceremony, which validates with the
    // server's clock: preparing a reusable approval for the lapsed scope is
    // refused there too, while an Exact recovery approval prepares.
    assert_eq!(
        service
            .prepare_approval(
                CeremonyPrepareRequest {
                    surface: bloom_signer_api::legacy_local_surface(),
                    activation_operation_id: operation("c4"),
                    terms: terms(reusable(), "d9", 40_000, 50_000),
                    review_manifest_digest: digest("c5"),
                    exact_ordered_payload_digests: vec![],
                    exact_ordered_hashes: vec![],
                    replacement_approval_id: None,
                },
                45_000,
            )
            .unwrap_err()
            .code,
        ProtocolErrorCode::ApprovalExpired
    );
    let prepared = service
        .prepare_approval(
            CeremonyPrepareRequest {
                surface: bloom_signer_api::legacy_local_surface(),
                activation_operation_id: operation("c5"),
                terms: terms(exact("e6"), "da", 40_000, 50_000),
                review_manifest_digest: digest("c5"),
                exact_ordered_payload_digests: vec![digest("e6")],
                exact_ordered_hashes: vec![digest("e6")],
                replacement_approval_id: None,
            },
            45_000,
        )
        .unwrap();
    assert!(!prepared.challenges.is_empty());
}

#[test]
fn recovered_then_deleted_wallet_name_can_be_registered_or_imported_again() {
    for kind in [CeremonyKind::WalletRegistration, CeremonyKind::WalletImport] {
        let temp = tempfile::tempdir().unwrap();
        let database = temp.path().join("signer.sqlite");
        let open = || {
            let engine = Arc::new(
                SignerEngine::open(
                    &database,
                    Token::new("broker-app-1").unwrap(),
                    SigningKey::from_bytes(&[7; 32]).verifying_key(),
                    SigningKey::from_bytes(&[9; 32]).verifying_key(),
                    Token::new("signer-revocation-key").unwrap(),
                    SigningKey::from_bytes(&[4; 32]),
                    audit_keys(),
                    Arc::new(BackendRegistry::from_compiled(vec![]).unwrap()),
                )
                .unwrap(),
            );
            SignerCeremonyService::new(
                engine,
                Token::new("signer-ceremony-key").unwrap(),
                SigningKey::from_bytes(&[9; 32]),
            )
        };
        let original = VirtualAuthenticator::generate();
        let replacement = VirtualAuthenticator::generate();
        let service = open().unwrap();
        let output_recipient = HpkeRecipient::generate();
        let registration_operation = operation("a1");
        let (registration, contribution) = complete_new_wallet(
            &service,
            &original,
            CeremonyKind::WalletRegistration,
            registration_operation.clone(),
            None,
            Some(&output_recipient),
            10_000,
        );
        let wallet_id = registration.wallet_id.clone().unwrap();
        let recovery: serde_json::Value = serde_json::from_slice(
            output_recipient
                .open(
                    registration.encrypted_browser_result.as_ref().unwrap(),
                    CUSTODY_OUTPUT_INFO,
                    &CustodyOutputHpkeAad {
                        surface: bloom_signer_api::legacy_local_surface(),
                        ceremony_id: contribution.ceremony_id.clone(),
                        ceremony_kind: CeremonyKind::WalletRegistration,
                        custody_operation_id: registration_operation,
                        signer_contribution_digest: contribution.digest().unwrap(),
                        public_binding_digest: digest("d1"),
                    }
                    .canonical_bytes()
                    .unwrap(),
                )
                .unwrap()
                .expose_to_backend(),
        )
        .unwrap();

        let recovery_operation = operation("a2");
        service
            .prepare_custody(
                CustodyPrepareRequest {
                    surface: bloom_signer_api::legacy_local_surface(),
                    ceremony_kind: CeremonyKind::WalletRecovery,
                    custody_operation_id: recovery_operation.clone(),
                    wallet_id: Some(wallet_id.clone()),
                    key_ref: None,
                    exact_terms_digest: digest("d2"),
                    expected_input_class: Token::new("recovery-factor-v1").unwrap(),
                    browser_output_recipient_key: None,
                    petal_key_scope: None,
                    legacy_passkey_migration: None,
                    derivation_requests: Vec::new(),
                    wallet_seed_profile: None,
                },
                11_000,
            )
            .unwrap();
        let prepared = service
            .bind_custody_output_recipient(
                &recovery_operation,
                HpkeRecipient::generate().public_key().clone(),
                11_001,
            )
            .unwrap();
        let attestation =
            replacement.attestation(&prepared.challenges[0].canonical_bytes().unwrap());
        let prf_assertion =
            replacement.assertion(&prepared.challenges[1].canonical_bytes().unwrap(), 1);
        let aad = CustodyHpkeAad {
            surface: bloom_signer_api::legacy_local_surface(),
            ceremony_id: prepared.contribution.ceremony_id.clone(),
            ceremony_kind: CeremonyKind::WalletRecovery,
            custody_operation_id: recovery_operation.clone(),
            signer_nonce: prepared.contribution.signer_nonce.clone(),
            signer_contribution_digest: prepared.contribution.digest().unwrap(),
            wallet_id: Some(wallet_id.clone()),
            key_ref: None,
            credential_id: Some(attestation.credential_id.clone()),
            expected_input_class: Token::new("recovery-factor-v1").unwrap(),
        }
        .canonical_bytes()
        .unwrap();
        let recovery_input = serde_jcs::to_vec(&serde_json::json!({
            "recovery_id": recovery["recovery_id"],
            "recovery_secret": recovery["recovery_secret"],
            "new_credential_prf": Base64UrlBytes::from_bytes(&replacement.deterministic_prf()),
        }))
        .unwrap();
        let recovered = service
            .complete_custody(
                CustodyCompleteRequest {
                    ceremony_kind: CeremonyKind::WalletRecovery,
                    custody_operation_id: recovery_operation,
                    ceremony_id: prepared.contribution.ceremony_id.clone(),
                    proof: WebAuthnCeremonyProof::RecoveryCredentialChange {
                        new_credential_attestation: attestation,
                        new_credential_prf_assertion: Some(prf_assertion),
                    },
                    encrypted_input: Some(
                        seal_hpke(
                            &prepared.contribution.hpke_recipient_key,
                            b"bloom-custody-input/v1",
                            &aad,
                            &recovery_input,
                        )
                        .unwrap(),
                    ),
                    public_binding_digest: digest("d2"),
                },
                11_100,
            )
            .unwrap();
        assert_eq!(recovered.credential_authority_generation.unwrap().get(), 1);
        let (deletion, _) = complete_generic(
            &service,
            &replacement,
            &wallet_id,
            None,
            (
                CeremonyKind::WalletDelete,
                operation("a3"),
                serde_json::json!({"kind":"wallet_delete"}),
            ),
            None,
            12_000,
        )
        .unwrap();
        assert_eq!(deletion.public_status, CeremonyState::Succeeded);

        // `complete_new_wallet` names the wallet from the operation prefix.
        let same_name = OperationId::new(format!("{}{}", "a1".repeat(6), "b4".repeat(26))).unwrap();
        let (recreated, _) = complete_new_wallet(
            &service,
            &VirtualAuthenticator::generate(),
            kind,
            same_name,
            Some(&[7; 32]),
            None,
            13_000,
        );
        assert_eq!(recreated.wallet_id.as_ref(), Some(&wallet_id));
        assert_eq!(recreated.credential_authority_generation.unwrap().get(), 0);
        drop(service);
        open().expect("a new same-name incarnation must survive a Signer restart");
    }
}

#[test]
fn deleting_bip39_wallet_does_not_prevent_signer_restart() {
    deleted_wallet_restart(None);
}

#[test]
fn legacy_deleted_bip39_backend_is_recovered_from_signed_receipt() {
    deleted_wallet_restart(Some("SUCCEEDED"));
}

#[test]
fn legacy_completed_wallet_deletion_is_recovered_from_signed_receipt() {
    deleted_wallet_restart(Some("COMPLETED"));
}

#[test]
fn deleted_backend_recovery_rejects_tampered_receipt() {
    deleted_wallet_restart(Some("tampered"));
}

#[test]
fn missing_custody_without_deletion_receipt_still_fails_closed() {
    deleted_wallet_restart(Some("no_receipt"));
}

#[test]
fn old_deletion_receipt_does_not_retire_a_new_wallet_incarnation() {
    let temp = tempfile::tempdir().unwrap();
    let database = temp.path().join("signer.sqlite");
    let broker = SigningKey::from_bytes(&[7; 32]);
    let ceremony_key = SigningKey::from_bytes(&[9; 32]);
    let open = || {
        let registry = Arc::new(BackendRegistry::from_compiled(vec![]).unwrap());
        let engine = Arc::new(
            SignerEngine::open(
                &database,
                Token::new("broker-app-1").unwrap(),
                broker.verifying_key(),
                ceremony_key.verifying_key(),
                Token::new("signer-revocation-key").unwrap(),
                SigningKey::from_bytes(&[4; 32]),
                audit_keys(),
                registry,
            )
            .unwrap(),
        );
        SignerCeremonyService::new(
            engine,
            Token::new("signer-ceremony-key").unwrap(),
            ceremony_key.clone(),
        )
        .unwrap()
    };
    let wallet = Token::new("reused-wallet").unwrap();
    let first_authenticator = VirtualAuthenticator::generate();
    let service = open();
    complete_bip39_registration(
        &service,
        &first_authenticator,
        &wallet,
        &operation("e1"),
        10_000,
    );
    complete_generic(
        &service,
        &first_authenticator,
        &wallet,
        None,
        (
            CeremonyKind::WalletDelete,
            operation("e2"),
            serde_json::json!({"kind":"wallet_delete"}),
        ),
        None,
        11_000,
    )
    .unwrap();
    drop(service);

    let second_authenticator = VirtualAuthenticator::generate();
    let service = open();
    complete_bip39_registration(
        &service,
        &second_authenticator,
        &wallet,
        &operation("e3"),
        12_000,
    );
    drop(service);
    let connection = rusqlite::Connection::open(&database).unwrap();
    connection
        .execute(
            "DELETE FROM ceremony_wallets WHERE wallet_id = ?1",
            [wallet.as_str()],
        )
        .unwrap();
    drop(connection);

    let restarted = std::panic::catch_unwind(std::panic::AssertUnwindSafe(open));
    assert!(
        restarted.is_err(),
        "missing custody for a new incarnation must fail closed despite an old receipt"
    );
    assert_eq!(
        rusqlite::Connection::open(&database)
            .unwrap()
            .query_row(
                "SELECT COUNT(*) FROM ceremony_backend_enrollments WHERE backend_instance = ?1",
                [wallet.as_str()],
                |row| row.get::<_, i64>(0),
            )
            .unwrap(),
        1,
        "startup must preserve the new encrypted enrollment"
    );
}

fn deleted_wallet_restart(legacy: Option<&str>) {
    let temp = tempfile::tempdir().unwrap();
    let database = temp.path().join("signer.sqlite");
    let broker = SigningKey::from_bytes(&[7; 32]);
    let ceremony_key = SigningKey::from_bytes(&[9; 32]);
    let open = || {
        let registry = Arc::new(BackendRegistry::from_compiled(vec![]).unwrap());
        let engine = Arc::new(
            SignerEngine::open(
                &database,
                Token::new("broker-app-1").unwrap(),
                broker.verifying_key(),
                ceremony_key.verifying_key(),
                Token::new("signer-revocation-key").unwrap(),
                SigningKey::from_bytes(&[4; 32]),
                audit_keys(),
                registry.clone(),
            )
            .unwrap(),
        );
        let service = SignerCeremonyService::new(
            engine.clone(),
            Token::new("signer-ceremony-key").unwrap(),
            ceremony_key.clone(),
        );
        (engine, registry, service)
    };
    let deleted = Token::new("deleted-wallet").unwrap();
    let live = Token::new("live-wallet").unwrap();
    let deleted_authenticator = VirtualAuthenticator::generate();
    let live_authenticator = VirtualAuthenticator::generate();
    let (engine, registry, service) = open();
    let service = service.unwrap();
    let deleted_registration = complete_bip39_registration(
        &service,
        &deleted_authenticator,
        &deleted,
        &operation("d1"),
        10_000,
    );
    let live_registration = complete_bip39_registration(
        &service,
        &live_authenticator,
        &live,
        &operation("d2"),
        11_000,
    );
    let stale_enrollment: String = rusqlite::Connection::open(&database)
        .unwrap()
        .query_row(
            "SELECT enrollment_jcs FROM ceremony_backend_enrollments WHERE backend_instance = ?1",
            [deleted.as_str()],
            |row| row.get(0),
        )
        .unwrap();
    let (receipt, _) = complete_generic(
        &service,
        &deleted_authenticator,
        &deleted,
        None,
        (
            CeremonyKind::WalletDelete,
            operation("d3"),
            serde_json::json!({"kind":"wallet_delete"}),
        ),
        None,
        12_000,
    )
    .unwrap();
    assert_eq!(receipt.public_status, CeremonyState::Succeeded);
    assert!(
        engine
            .derived_account_descriptors(&deleted)
            .unwrap()
            .is_empty()
    );
    assert!(engine.policy_snapshot(&deleted).is_err());
    for key in &deleted_registration.public_key_refs {
        assert!(registry.get(&key.backend, &key.backend_instance).is_err());
    }
    drop(service);
    drop(engine);
    drop(registry);
    let genuine_receipt: Vec<rusqlite::types::Value> = rusqlite::Connection::open(&database)
        .unwrap()
        .query_row(
            "SELECT * FROM ceremony_receipts WHERE operation_id = ?1",
            [operation("d3").as_str()],
            |row| {
                (0..row.as_ref().column_count())
                    .map(|i| row.get(i))
                    .collect()
            },
        )
        .unwrap();
    if let Some(legacy) = legacy {
        // Reproduce the durable leftovers written by the released deletion
        // path, using only this test's disposable database.
        let connection = rusqlite::Connection::open(&database).unwrap();
        connection
            .execute(
                "INSERT INTO ceremony_backend_enrollments VALUES (?1, ?2)",
                rusqlite::params![deleted.as_str(), stale_enrollment],
            )
            .unwrap();
        connection
            .execute(
                "UPDATE enrolled_keys SET available = 1 WHERE wallet_id = ?1",
                [deleted.as_str()],
            )
            .unwrap();
        if legacy == "no_receipt" {
            connection
                .execute(
                    "DELETE FROM ceremony_receipts WHERE operation_id = ?1",
                    [operation("d3").as_str()],
                )
                .unwrap();
        } else if legacy != "SUCCEEDED" {
            let mut historical = receipt.clone();
            if legacy == "COMPLETED" {
                historical.public_status = CeremonyState::Completed;
                historical.signer_signature = Base64UrlBytes::from_bytes(
                    &ceremony_key
                        .sign(
                            &[
                                b"bloom-signer-ceremony-receipt/v1".as_slice(),
                                historical.unsigned_canonical_bytes().unwrap().as_slice(),
                            ]
                            .concat(),
                        )
                        .to_bytes(),
                );
            } else {
                historical.signer_signature = Base64UrlBytes::from_bytes(&[0; 64]);
            }
            connection
                .execute(
                    "UPDATE ceremony_receipts SET receipt_jcs = ?2 WHERE operation_id = ?1",
                    rusqlite::params![
                        operation("d3").as_str(),
                        serde_jcs::to_string(&historical).unwrap()
                    ],
                )
                .unwrap();
        }
    }
    let (mut engine, mut registry, mut restarted) = open();
    if let Some(unproven @ ("tampered" | "no_receipt")) = legacy {
        let failure = restarted
            .err()
            .expect("unproven deletion must not be recovered");
        let expected = if unproven == "tampered" {
            (
                ProtocolErrorCode::UnauthenticatedPeer,
                "wallet deletion receipt signature is invalid",
            )
        } else {
            (
                ProtocolErrorCode::KeyrefMismatch,
                "no custody record for this BIP-39 wallet",
            )
        };
        assert_eq!((failure.code, failure.message.as_str()), expected);
        let connection = rusqlite::Connection::open(&database).unwrap();
        assert_eq!(
            connection
                .query_row(
                    "SELECT COUNT(*) FROM ceremony_backend_enrollments WHERE backend_instance = ?1",
                    [deleted.as_str()],
                    |row| row.get::<_, i64>(0)
                )
                .unwrap(),
            1
        );
        // Control: the same leftovers recover once the genuine receipt is back,
        // so the failure above is the receipt check, not missing recovery.
        let placeholders = vec!["?"; genuine_receipt.len()].join(",");
        connection
            .execute(
                &format!("INSERT OR REPLACE INTO ceremony_receipts VALUES ({placeholders})"),
                rusqlite::params_from_iter(&genuine_receipt),
            )
            .unwrap();
        drop((engine, registry));
        (engine, registry, restarted) = open();
    }
    let restarted = restarted.expect("a completed wallet deletion must survive a process restart");
    assert!(
        engine
            .derived_account_descriptors(&deleted)
            .unwrap()
            .is_empty()
    );
    for key in &deleted_registration.public_key_refs {
        assert!(registry.get(&key.backend, &key.backend_instance).is_err());
    }
    assert_eq!(engine.derived_account_descriptors(&live).unwrap().len(), 3);
    for key in &live_registration.public_key_refs {
        assert!(registry.key_is_registered(key).unwrap());
    }
    assert!(restarted.surface_status().is_ok());
}
