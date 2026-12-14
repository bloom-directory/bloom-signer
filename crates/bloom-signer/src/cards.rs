//! Card-only custody. No wallet state, persisted CVC, or reusable release.
use crate::{
    custody::{EncryptedBlob, decrypt, encrypt},
    hpke::{CUSTODY_INPUT_INFO, CUSTODY_OUTPUT_INFO, HpkeRecipient, seal_to_recipient},
    webauthn::{verify_webauthn_assertion_for_origin, verify_webauthn_attestation_for_origin},
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use bloom_signer_api::*;
use bloom_signer_backend_api::SecretBytes;
use ed25519_dalek::{Signer, SigningKey};
use hkdf::Hkdf;
use parking_lot::Mutex;
use rand::{TryRng, rngs::SysRng};
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    fs::OpenOptions,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
    sync::Arc,
};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

fn error(code: ProtocolErrorCode, message: &'static str) -> ProtocolError {
    ProtocolError::new(code, message)
}
fn storage(_: rusqlite::Error) -> ProtocolError {
    error(
        ProtocolErrorCode::ServiceUnavailable,
        "card custody storage failed",
    )
}
fn malformed(_: serde_json::Error) -> ProtocolError {
    error(
        ProtocolErrorCode::MalformedFrame,
        "invalid private card input",
    )
}
fn random<const N: usize>() -> [u8; N] {
    let mut b = [0; N];
    SysRng
        .try_fill_bytes(&mut b)
        .expect("OS randomness unavailable");
    b
}

#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct CardDetails {
    pub number: String,
    pub expiry_month: u8,
    pub expiry_year: u16,
    pub name: String,
}
impl CardDetails {
    fn validate(&self, now_ms: u64) -> Result<(), ProtocolError> {
        let digits = self.number.as_bytes();
        let sum: u32 = digits
            .iter()
            .rev()
            .enumerate()
            .map(|(i, b)| {
                let n = u32::from(b.saturating_sub(b'0'));
                if i % 2 == 1 {
                    let v = n * 2;
                    if v > 9 { v - 9 } else { v }
                } else {
                    n
                }
            })
            .sum();
        // Civil month comparison without introducing local timezone behavior.
        let days = (now_ms / 86_400_000) as i64;
        let z = days + 719468;
        let era = z / 146097;
        let doe = z - era * 146097;
        let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
        let mut year = yoe + era * 400;
        let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
        let mp = (5 * doy + 2) / 153;
        let month = mp + if mp < 10 { 3 } else { -9 };
        year += i64::from(month <= 2);
        if !(12..=19).contains(&digits.len())
            || !digits.iter().all(u8::is_ascii_digit)
            || digits.iter().all(|b| *b == b'0')
            || !sum.is_multiple_of(10)
            || !(1..=12).contains(&self.expiry_month)
            || (i64::from(self.expiry_year), i64::from(self.expiry_month)) < (year, month)
            || i64::from(self.expiry_year) > year + 30
            || self.name.is_empty()
            || self.name.len() > 128
            || self.name.chars().any(char::is_control)
        {
            return Err(error(
                ProtocolErrorCode::BackendInvalidRequest,
                "invalid card details",
            ));
        }
        Ok(())
    }
}
fn card_brand(number: &str) -> &'static str {
    let prefix = |len: usize| {
        number
            .get(..len)
            .and_then(|p| p.parse::<u32>().ok())
            .unwrap_or(0)
    };
    match () {
        _ if number.starts_with('4') => "Visa",
        _ if matches!(prefix(2), 34 | 37) => "Amex",
        _ if (51..=55).contains(&prefix(2)) || (2221..=2720).contains(&prefix(4)) => "Mastercard",
        _ if prefix(4) == 6011 || prefix(2) == 65 || (644..=649).contains(&prefix(3)) => "Discover",
        _ => "Card",
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PrivateInput {
    credential_prf: Zeroizing<String>,
    #[serde(default)]
    card: Option<CardDetails>,
    #[serde(default)]
    cvc: Option<Zeroizing<String>>,
    #[serde(default)]
    record: Option<crate::records::RecordDetails>,
}
#[derive(Serialize)]
struct Release<'a> {
    #[serde(flatten)]
    card: &'a CardDetails,
    cvc: &'a str,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Container {
    id: Digest32,
    credential: WebAuthnCredential,
    wrapped_key: EncryptedBlob,
}
struct Pending {
    request: CardPrepareRequest,
    prepared: SignerPreparedCustody,
    recipient: HpkeRecipient,
}
struct State {
    db: Connection,
    pending: HashMap<OperationId, Pending>,
}

#[cfg(test)]
mod expiry_tests {
    use super::*;

    #[test]
    fn status_evicts_all_expired_recipient_keys_and_persists_expiry() {
        let cards = CardCeremonies::new(
            SigningKey::from_bytes(&[7; 32]),
            Token::new("test").unwrap(),
            "http://localhost:28778".into(),
        )
        .unwrap();
        let operation_id = OperationId::from_bytes([1; 32]);
        let prepared = cards
            .prepare(
                CardPrepareRequest {
                    surface: bloom_signer_api::legacy_local_surface(),
                    operation_id: operation_id.clone(),
                    effect: CardEffect::Add {
                        card_id: Token::new("test").unwrap(),
                        label: "Test".into(),
                    },
                },
                1000,
            )
            .unwrap();
        let expiry = prepared.contribution.expires_at_ms.get();
        assert_eq!(cards.state.lock().pending.len(), 1);
        assert_eq!(
            cards.status(&operation_id, expiry - 1).unwrap().state,
            CardOperationState::Prepared
        );
        // A status read for any operation must retire every expired private key.
        cards
            .status(&OperationId::from_bytes([2; 32]), expiry)
            .unwrap();
        assert!(cards.state.lock().pending.is_empty());
        assert_eq!(
            cards.status(&operation_id, expiry).unwrap().state,
            CardOperationState::Expired
        );
        assert_eq!(
            cards.status(&operation_id, expiry + 1).unwrap().state,
            CardOperationState::Expired
        );
    }
}
pub struct CardCeremonies {
    state: Mutex<State>,
    key: SigningKey,
    key_id: Token,
    origin: String,
    /// The Signer engine whose signed audit chain and mutation latch govern
    /// card mutations. Production always attaches it.
    audit: Option<Arc<crate::engine::SignerEngine>>,
}

/// Retention for public receipts. Checkout and record fill receipts never
/// retain their encrypted release.
const RESULT_REPLAY_MS: u64 = 3_600_000;

/// Bind both private release kinds to the same operation and contribution.
fn seal_release(
    request: &CardPrepareRequest,
    contribution: &CustodySignerContribution,
    complete: &CustodyCompleteRequest,
    recipient_key: &Base64UrlBytes,
    release: &[u8],
) -> Result<HpkeEnvelope, ProtocolError> {
    let aad = CustodyOutputHpkeAad {
        surface: request.surface.clone(),
        ceremony_id: contribution.ceremony_id.clone(),
        ceremony_kind: contribution.ceremony_kind,
        custody_operation_id: complete.custody_operation_id.clone(),
        signer_contribution_digest: contribution.digest()?,
        public_binding_digest: request.digest()?,
    };
    seal_to_recipient(
        recipient_key,
        CUSTODY_OUTPUT_INFO,
        &aad.canonical_bytes()?,
        release,
    )
}

fn initialize(db: Connection) -> Result<State, ProtocolError> {
    // 0.5.x stored saved travelers in a separate `travelers` table with the
    // legacy `bloom-traveler-record/v1` AAD; drop it under `secure_delete=ON`
    // so orphaned encrypted PII is not left behind on upgrade.
    db.execute_batch("PRAGMA synchronous=FULL; PRAGMA journal_mode=DELETE; PRAGMA secure_delete=ON;
      CREATE TABLE IF NOT EXISTS container (id INTEGER PRIMARY KEY CHECK(id=1), value TEXT NOT NULL);
      CREATE TABLE IF NOT EXISTS cards (id TEXT PRIMARY KEY, public TEXT NOT NULL, encrypted TEXT NOT NULL);
      CREATE TABLE IF NOT EXISTS records (id TEXT PRIMARY KEY, public TEXT NOT NULL, encrypted TEXT NOT NULL);
      CREATE TABLE IF NOT EXISTS operations (id TEXT PRIMARY KEY, digest TEXT NOT NULL, state TEXT NOT NULL);
      DROP TABLE IF EXISTS travelers;").map_err(storage)?;
    // Completed results are kept briefly for replay after a lost response.
    let has_result: bool = db
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM pragma_table_info('operations') WHERE name='result')",
            [],
            |r| r.get(0),
        )
        .map_err(storage)?;
    if !has_result {
        db.execute_batch(
            "ALTER TABLE operations ADD COLUMN result TEXT;
             ALTER TABLE operations ADD COLUMN output_aad TEXT;
             ALTER TABLE operations ADD COLUMN completed_ms INTEGER;",
        )
        .map_err(storage)?;
    }
    // Older candidates persisted encrypted releases. Retire all encrypted
    // replay on restart. Terminal states and non-secret receipts remain.
    db.execute_batch(
        "UPDATE operations SET result=NULL, output_aad=NULL
         WHERE json_type(result, '$.encrypted_browser_result')='object';",
    )
    .map_err(storage)?;
    // A restart destroys every pending recipient key. `consumed` without
    // `succeeded` means the effect transaction never committed, because the
    // effect and `succeeded` commit together.
    db.execute_batch(
        "UPDATE operations SET state='failed' WHERE state IN ('prepared','consumed');",
    )
    .map_err(storage)?;
    Ok(State {
        db,
        pending: HashMap::new(),
    })
}
fn container(db: &Connection) -> Result<Option<Container>, ProtocolError> {
    let value: Option<String> = db
        .query_row("SELECT value FROM container WHERE id=1", [], |r| r.get(0))
        .optional()
        .map_err(storage)?;
    value
        .map(|s| serde_json::from_str(&s).map_err(malformed))
        .transpose()
}
fn json<T: Serialize>(value: &T) -> Result<String, ProtocolError> {
    serde_json::to_string(value).map_err(malformed)
}
fn wrap_key(
    prf: &SecretBytes,
    id: &Digest32,
    credential: &Base64UrlBytes,
) -> Result<SecretBytes, ProtocolError> {
    if prf.expose_to_backend().len() != 32 {
        return Err(error(
            ProtocolErrorCode::MalformedFrame,
            "card PRF must contain 32 bytes",
        ));
    }
    let salt = Sha256::digest(serde_jcs::to_vec(&(id, credential)).map_err(malformed)?);
    let mut key = vec![0; 32];
    Hkdf::<Sha256>::new(Some(&salt), prf.expose_to_backend())
        .expand(b"bloom-passkey-card-wrap/v1", &mut key)
        .map_err(|_| {
            error(
                ProtocolErrorCode::ServiceUnavailable,
                "card key derivation failed",
            )
        })?;
    Ok(SecretBytes::new(key))
}
fn card_aad(container_id: &Digest32, card_id: &Token) -> Result<Vec<u8>, ProtocolError> {
    serde_jcs::to_vec(&("bloom-card-record/v1", container_id, card_id)).map_err(malformed)
}
fn record_aad(
    container_id: &Digest32,
    record_id: &Token,
    kind: RecordKind,
    origin: Option<&str>,
) -> Result<Vec<u8>, ProtocolError> {
    serde_jcs::to_vec(&("bloom-record/v1", container_id, record_id, kind, origin))
        .map_err(malformed)
}
/// Where and to whom a saved record may be released.
fn check_fill(
    public: &RecordPublic,
    scope: &FillScope,
    agent_visible: bool,
) -> Result<(), ProtocolError> {
    if public
        .origin
        .as_ref()
        .is_some_and(|origin| *origin != scope.origin)
    {
        return Err(error(
            ProtocolErrorCode::BackendInvalidRequest,
            "record is saved for another site",
        ));
    }
    // The approval page shows a login's website only, so no other frame may
    // receive it.
    if public.kind == RecordKind::Login && scope.frame_origins != [scope.origin.clone()] {
        return Err(error(
            ProtocolErrorCode::BackendInvalidRequest,
            "a login is filled only on its own site",
        ));
    }
    // Logins never appear on the agent's page. Person fields (including
    // document metadata) may be filled after approval; Checkout hides
    // document_number from the agent after typing it.
    if agent_visible && public.kind == RecordKind::Login {
        return Err(error(
            ProtocolErrorCode::BackendInvalidRequest,
            "this record cannot be shown to the agent",
        ));
    }
    if scope.fields.iter().any(|f| !public.fields.contains(f)) {
        return Err(error(
            ProtocolErrorCode::BackendInvalidRequest,
            "requested record field is missing",
        ));
    }
    Ok(())
}

/// Build and check the `FillScope` enforced for each record in a checkout bundle.
fn bundle_fill_scope(public: &RecordPublic, shop_origin: &str) -> Result<FillScope, ProtocolError> {
    let scope = FillScope {
        origin: shop_origin.to_owned(),
        frame_origins: vec![shop_origin.to_owned()],
        document_binding: Digest32::from_bytes([0; 32]),
        fields: public.fields.clone(),
    };
    scope.validate()?;
    // CheckoutBundle fills records onto the agent-visible shopping page, so
    // `agent_visible` is true: Signer refuses logins, while Checkout enforces
    // which frames receive the filled details.
    check_fill(public, &scope, true)?;
    Ok(scope)
}

impl CardCeremonies {
    pub fn new(key: SigningKey, key_id: Token, origin: String) -> Result<Self, ProtocolError> {
        Ok(Self {
            state: Mutex::new(initialize(Connection::open_in_memory().map_err(storage)?)?),
            key,
            key_id,
            origin,
            audit: None,
        })
    }
    /// Govern card mutations by this engine's audit chain and mutation latch.
    pub fn with_audit(mut self, engine: Arc<crate::engine::SignerEngine>) -> Self {
        self.audit = Some(engine);
        self
    }
    /// Refuse while Signer is degraded read-only and record the mutation in
    /// the signed audit chain before the card database changes.
    fn audit(&self, event: &str, payload: serde_json::Value) -> Result<(), ProtocolError> {
        match &self.audit {
            Some(engine) => engine.audit_card_mutation(event, &payload),
            None => Ok(()),
        }
    }
    pub fn open_storage(&self, path: &Path) -> Result<(), ProtocolError> {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path)
            .map_err(|_| {
                error(
                    ProtocolErrorCode::ServiceUnavailable,
                    "cannot open card custody file",
                )
            })?;
        let meta = file.metadata().map_err(|_| {
            error(
                ProtocolErrorCode::ServiceUnavailable,
                "cannot inspect card custody file",
            )
        })?;
        if !meta.is_file() || meta.uid() != unsafe { libc::geteuid() } || meta.mode() & 0o077 != 0 {
            return Err(error(
                ProtocolErrorCode::UnauthenticatedPeer,
                "unsafe card custody file ownership",
            ));
        }
        let mut state = self.state.lock();
        if !state.pending.is_empty() {
            return Err(error(
                ProtocolErrorCode::OperationIdConflict,
                "cannot replace active card custody",
            ));
        }
        *state = initialize(Connection::open(path).map_err(storage)?)?;
        Ok(())
    }
    pub fn list(&self) -> Result<Vec<CardPublic>, ProtocolError> {
        let state = self.state.lock();
        let mut stmt = state
            .db
            .prepare("SELECT public FROM cards ORDER BY id")
            .map_err(storage)?;
        let rows = stmt
            .query_map([], |r| r.get::<_, String>(0))
            .map_err(storage)?;
        rows.map(|s| serde_json::from_str(&s.map_err(storage)?).map_err(malformed))
            .collect()
    }
    pub fn records(&self) -> Result<Vec<RecordPublic>, ProtocolError> {
        let state = self.state.lock();
        let mut stmt = state
            .db
            .prepare("SELECT public FROM records ORDER BY id")
            .map_err(storage)?;
        stmt.query_map([], |r| r.get::<_, String>(0))
            .map_err(storage)?
            .map(|s| serde_json::from_str(&s.map_err(storage)?).map_err(malformed))
            .collect()
    }
    pub fn status(
        &self,
        operation_id: &OperationId,
        now_ms: u64,
    ) -> Result<CardOperationStatus, ProtocolError> {
        let mut state = self.state.lock();
        let expired: Vec<_> = state
            .pending
            .iter()
            .filter(|(_, p)| p.prepared.contribution.expires_at_ms.get() <= now_ms)
            .map(|(id, _)| id.clone())
            .collect();
        if !expired.is_empty() {
            let tx = state.db.transaction().map_err(storage)?;
            for id in &expired {
                tx.execute(
                    "UPDATE operations SET state='expired' WHERE id=?1 AND state='prepared'",
                    [id.as_str()],
                )
                .map_err(storage)?;
            }
            tx.commit().map_err(storage)?;
            for id in expired {
                state.pending.remove(&id);
            }
        }
        // Housekeeping, not a custody mutation: it only forgets ciphertext.
        state
            .db
            .execute(
                "UPDATE operations SET result=NULL, output_aad=NULL WHERE completed_ms<=?1",
                [now_ms.saturating_sub(RESULT_REPLAY_MS) as i64],
            )
            .map_err(storage)?;
        let row: Option<(String, Option<String>, Option<String>)> = state
            .db
            .query_row(
                "SELECT state, result, output_aad FROM operations WHERE id=?1",
                [operation_id.as_str()],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()
            .map_err(storage)?;
        let (value, receipt, output_aad) = match row {
            Some((state, receipt, aad)) => (Some(state), receipt, aad),
            None => (None, None, None),
        };
        let status = match value.as_deref() {
            Some("prepared") => CardOperationState::Prepared,
            Some("consumed") => CardOperationState::Consumed,
            Some("succeeded") => CardOperationState::Succeeded,
            Some("failed") => CardOperationState::Failed,
            Some("cancelled") => CardOperationState::Cancelled,
            Some("expired") => CardOperationState::Expired,
            None => CardOperationState::Missing,
            _ => {
                return Err(error(
                    ProtocolErrorCode::ServiceUnavailable,
                    "invalid card operation state",
                ));
            }
        };
        Ok(CardOperationStatus {
            operation_id: operation_id.clone(),
            state: status,
            receipt: receipt
                .map(|s| serde_json::from_str(&s).map_err(malformed))
                .transpose()?,
            output_aad: output_aad
                .map(|s| serde_json::from_str(&s).map_err(malformed))
                .transpose()?,
        })
    }
    pub fn cancel(
        &self,
        operation_id: &OperationId,
        now_ms: u64,
    ) -> Result<CardOperationStatus, ProtocolError> {
        {
            let mut state = self.state.lock();
            if state
                .pending
                .get(operation_id)
                .is_some_and(|pending| pending.prepared.contribution.expires_at_ms.get() <= now_ms)
            {
                state
                    .db
                    .execute(
                        "UPDATE operations SET state='expired' WHERE id=?1 AND state='prepared'",
                        [operation_id.as_str()],
                    )
                    .map_err(storage)?;
                state.pending.remove(operation_id);
            }
            let prepared: bool = state
                .db
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM operations WHERE id=?1 AND state='prepared')",
                    [operation_id.as_str()],
                    |r| r.get(0),
                )
                .map_err(storage)?;
            if prepared {
                self.audit(
                    "card.cancel",
                    serde_json::json!({"operation_id": operation_id}),
                )?;
            }
            if state
                .db
                .execute(
                    "UPDATE operations SET state='cancelled' WHERE id=?1 AND state='prepared'",
                    [operation_id.as_str()],
                )
                .map_err(storage)?
                != 1
            {
                drop(state);
                // Cancelling an already-closed operation is a no-op; only a
                // consumed approval cannot be withdrawn.
                let status = self.status(operation_id, now_ms)?;
                if matches!(
                    status.state,
                    CardOperationState::Consumed | CardOperationState::Succeeded
                ) {
                    return Err(error(
                        ProtocolErrorCode::OperationIdConflict,
                        "card operation cannot be cancelled after consumption",
                    ));
                }
                return Ok(status);
            }
            state.pending.remove(operation_id);
        }
        self.status(operation_id, now_ms)
    }
    pub fn prepare(
        &self,
        request: CardPrepareRequest,
        now_ms: u64,
    ) -> Result<SignerPreparedCustody, ProtocolError> {
        if request.surface.surface_id.as_str() != "local" {
            return Err(error(
                ProtocolErrorCode::UnauthenticatedPeer,
                "cards require the local ceremony surface",
            ));
        }
        let digest = request.digest()?;
        // Retire expired approvals before admitting another custody operation.
        self.status(&request.operation_id, now_ms)?;
        let mut state = self.state.lock();
        if let Some(pending) = state.pending.get(&request.operation_id) {
            if pending.request.digest()? != digest {
                return Err(error(
                    ProtocolErrorCode::OperationIdConflict,
                    "card operation terms changed",
                ));
            }
            return Ok(pending.prepared.clone());
        }
        let used: bool = state
            .db
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM operations WHERE id=?1)",
                [request.operation_id.as_str()],
                |r| r.get(0),
            )
            .map_err(storage)?;
        if used {
            return Err(error(
                ProtocolErrorCode::OperationIdConflict,
                "card operation already used",
            ));
        }
        // A reviewed record must remain unchanged until its approval closes.
        // Completion holds this same mutex through the durable mutation.
        if !state.pending.is_empty() {
            return Err(error(
                ProtocolErrorCode::OperationIdConflict,
                "finish or cancel the active card or record approval first",
            ));
        }
        let existing = container(&state.db)?;
        if existing.is_none()
            && !matches!(
                request.effect,
                CardEffect::Add { .. }
                    | CardEffect::SaveRecord { .. }
                    | CardEffect::ManualCheckout { card_id: None, .. }
                    | CardEffect::SiteCheckout { .. }
            )
        {
            return Err(error(
                ProtocolErrorCode::ApprovalNotFound,
                "card container is not enrolled",
            ));
        }
        let present: bool = match request.effect.card_id() {
            Some(card_id) => state
                .db
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM cards WHERE id=?1)",
                    [card_id.as_str()],
                    |r| r.get(0),
                )
                .map_err(storage)?,
            None => true,
        };
        if let CardEffect::CheckoutBundle {
            record_ids,
            shop_origin,
            ..
        } = &request.effect
        {
            for record_id in record_ids {
                let public: String = state
                    .db
                    .query_row(
                        "SELECT public FROM records WHERE id=?1",
                        [record_id.as_str()],
                        |r| r.get(0),
                    )
                    .optional()
                    .map_err(storage)?
                    .ok_or_else(|| {
                        error(ProtocolErrorCode::ApprovalNotFound, "record not found")
                    })?;
                let public: RecordPublic = serde_json::from_str(&public).map_err(malformed)?;
                bundle_fill_scope(&public, shop_origin)?;
            }
        }
        if let CardEffect::SaveRecord {
            record_id,
            record_kind,
            ..
        } = &request.effect
        {
            let existing_record: Option<String> = state
                .db
                .query_row(
                    "SELECT public FROM records WHERE id=?1",
                    [record_id.as_str()],
                    |r| r.get(0),
                )
                .optional()
                .map_err(storage)?;
            if let Some(public) = existing_record {
                let public: RecordPublic = serde_json::from_str(&public).map_err(malformed)?;
                if public.kind != *record_kind {
                    return Err(error(
                        ProtocolErrorCode::OperationIdConflict,
                        "saved record cannot change kind",
                    ));
                }
            }
        }
        if let CardEffect::FillRecord { record_id, .. } | CardEffect::DeleteRecord { record_id } =
            &request.effect
        {
            let public: String = state
                .db
                .query_row(
                    "SELECT public FROM records WHERE id=?1",
                    [record_id.as_str()],
                    |r| r.get(0),
                )
                .optional()
                .map_err(storage)?
                .ok_or_else(|| error(ProtocolErrorCode::ApprovalNotFound, "record not found"))?;
            let public: RecordPublic = serde_json::from_str(&public).map_err(malformed)?;
            if let CardEffect::FillRecord {
                scope,
                agent_visible,
                ..
            } = &request.effect
            {
                check_fill(&public, scope, *agent_visible)?;
            }
        }
        // Adding under an existing ID replaces that card; nothing else may
        // name a missing card.
        if !present && !matches!(request.effect, CardEffect::Add { .. }) {
            return Err(error(
                ProtocolErrorCode::OperationIdConflict,
                "card record does not match requested operation",
            ));
        }
        let first = existing.is_none();
        let recipient = HpkeRecipient::generate();
        let mut contribution = CustodySignerContribution {
            surface: request.surface.clone(),
            credential_authority_generation: DecimalU64::new(1),
            ceremony_id: Digest32::from_bytes(random()),
            ceremony_kind: request.effect.ceremony_kind(),
            custody_operation_id: request.operation_id.clone(),
            signer_nonce: Digest32::from_bytes(random()),
            review_manifest_digest: digest.clone(),
            wallet_id: None,
            key_ref: None,
            expected_input_class: Token::new(if request.effect.record_id().is_some() {
                "record-input-v1"
            } else {
                "card-input-v1"
            })?,
            required_user_verification: true,
            hpke_recipient_key: recipient.public_key().clone(),
            browser_output_recipient_key: match &request.effect {
                CardEffect::Checkout { recipient_key, .. }
                | CardEffect::CheckoutBundle { recipient_key, .. }
                | CardEffect::FillRecord { recipient_key, .. } => Some(recipient_key.clone()),
                _ => None,
            },
            petal_key_scope: None,
            wallet_seed_profile: None,
            // A person reads the request, finds the link and their passkey.
            expires_at_ms: DecimalU64::new(now_ms.saturating_add(900_000)),
            signer_key_id: self.key_id.clone(),
            signer_signature: Base64UrlBytes::from_bytes(&[]),
        };
        let mut signed = b"bloom-signer-ceremony-contribution/v1".to_vec();
        signed.extend(contribution.unsigned_canonical_bytes()?);
        contribution.signer_signature =
            Base64UrlBytes::from_bytes(&self.key.sign(&signed).to_bytes());
        let phases = if first {
            vec![CeremonyPhase::RegisterCredential, CeremonyPhase::ConfirmPrf]
        } else {
            vec![CeremonyPhase::Approve]
        };
        let challenges = phases
            .into_iter()
            .map(|phase| {
                Ok(CeremonyChallenge {
                    surface: request.surface.clone(),
                    schema: Token::new("bloom.ceremony.challenge.v1")?,
                    ceremony_id: contribution.ceremony_id.clone(),
                    ceremony_kind: contribution.ceremony_kind,
                    operation_id: request.operation_id.clone(),
                    signer_nonce: contribution.signer_nonce.clone(),
                    review_manifest_digest: digest.clone(),
                    signer_contribution_digest: contribution.digest()?,
                    exact_terms_digest: digest.clone(),
                    phase,
                })
            })
            .collect::<Result<Vec<_>, ProtocolError>>()?;
        let prepared = SignerPreparedCustody {
            contribution,
            challenges,
            webauthn_options: CeremonyWebAuthnOptions {
                allowed_credentials: existing
                    .as_ref()
                    .map(|c| {
                        vec![CredentialPrfInput {
                            credential_id: c.credential.credential_id.clone(),
                            prf_salt: c.credential.prf_salt.clone(),
                        }]
                    })
                    .unwrap_or_default(),
                registration_user_handle: if first {
                    Some(Base64UrlBytes::from_bytes(&random::<32>()))
                } else {
                    None
                },
                registration_prf_salt: if first {
                    Some(Base64UrlBytes::from_bytes(&random::<32>()))
                } else {
                    None
                },
            },
            verification_credentials: existing.map(|c| vec![c.credential]).unwrap_or_default(),
        };
        self.audit(
            "card.prepare",
            serde_json::json!({
                "operation_id": request.operation_id,
                "ceremony_kind": prepared.contribution.ceremony_kind,
                "public_binding_digest": digest,
            }),
        )?;
        state
            .db
            .execute(
                "INSERT INTO operations (id, digest, state) VALUES (?1,?2,'prepared')",
                params![request.operation_id.as_str(), digest.as_str()],
            )
            .map_err(storage)?;
        state.pending.insert(
            request.operation_id.clone(),
            Pending {
                request,
                prepared: prepared.clone(),
                recipient,
            },
        );
        Ok(prepared)
    }
    pub(crate) fn operation_surface(
        &self,
        operation_id: &OperationId,
    ) -> Result<SurfaceRef, ProtocolError> {
        self.state
            .lock()
            .pending
            .get(operation_id)
            .map(|p| p.request.surface.clone())
            .ok_or_else(|| {
                error(
                    ProtocolErrorCode::OperationIdConflict,
                    "card approval is no longer usable",
                )
            })
    }
    pub fn complete(
        &self,
        complete: CustodyCompleteRequest,
        now_ms: u64,
    ) -> Result<CustodyResult, ProtocolError> {
        let mut state = self.state.lock();
        let id = complete.custody_operation_id.clone();
        // A caller that lost the response reads the committed result back
        // through `status`; completion itself stays single-use.
        let pending = state.pending.get(&id).ok_or_else(|| {
            error(
                ProtocolErrorCode::OperationIdConflict,
                "card approval is no longer usable",
            )
        })?;
        if pending.prepared.contribution.expires_at_ms.get() <= now_ms {
            state
                .db
                .execute(
                    "UPDATE operations SET state='expired' WHERE id=?1 AND state='prepared'",
                    [id.as_str()],
                )
                .map_err(storage)?;
            state.pending.remove(&id);
            return Err(error(
                ProtocolErrorCode::ApprovalExpired,
                "card approval expired",
            ));
        }
        self.audit(
            "card.consume",
            serde_json::json!({
                "operation_id": id,
                "ceremony_kind": pending.prepared.contribution.ceremony_kind,
                "public_binding_digest": pending.prepared.contribution.review_manifest_digest,
            }),
        )?;
        // FULL synchronous commit precedes opening any private input or
        // releasing card data. The pending authority stays until it lands,
        // so a storage error leaves an operation that can still be retried.
        let changed = state
            .db
            .execute(
                "UPDATE operations SET state='consumed' WHERE id=?1 AND state='prepared'",
                [id.as_str()],
            )
            .map_err(storage)?;
        let pending = state.pending.remove(&id).expect("checked above");
        if changed != 1 {
            return Err(error(
                ProtocolErrorCode::OperationIdConflict,
                "card approval already consumed",
            ));
        }
        let result = self.apply(&mut state, pending, complete, now_ms);
        if result.is_err() {
            // The consumed mark committed alone; nothing was released.
            state
                .db
                .execute(
                    "UPDATE operations SET state='failed' WHERE id=?1 AND state='consumed'",
                    [id.as_str()],
                )
                .map_err(storage)?;
        }
        result
    }
    fn apply(
        &self,
        state: &mut State,
        pending: Pending,
        complete: CustodyCompleteRequest,
        now_ms: u64,
    ) -> Result<CustodyResult, ProtocolError> {
        let contribution = &pending.prepared.contribution;
        let digest = pending.request.digest()?;
        if complete.ceremony_kind != contribution.ceremony_kind
            || complete.ceremony_id != contribution.ceremony_id
            || complete.public_binding_digest != digest
            || now_ms >= contribution.expires_at_ms.get()
        {
            return Err(error(
                ProtocolErrorCode::CeremonyKindMismatch,
                "card approval binding or expiry mismatch",
            ));
        }
        let mut existing = container(&state.db)?;
        let credential = match (&existing, &complete.proof) {
            (
                None,
                WebAuthnCeremonyProof::Registration {
                    attestation,
                    prf_assertion: Some(assertion),
                },
            ) => {
                let mut credential = verify_webauthn_attestation_for_origin(
                    attestation,
                    &pending.prepared.challenges[0].canonical_bytes()?,
                    pending
                        .prepared
                        .webauthn_options
                        .registration_user_handle
                        .clone()
                        .ok_or_else(|| {
                            error(
                                ProtocolErrorCode::MalformedFrame,
                                "missing card enrollment handle",
                            )
                        })?,
                    pending
                        .prepared
                        .webauthn_options
                        .registration_prf_salt
                        .clone()
                        .ok_or_else(|| {
                            error(ProtocolErrorCode::MalformedFrame, "missing card PRF salt")
                        })?,
                    &self.origin,
                    "localhost",
                )?;
                credential.surface = pending.request.surface.clone();
                let verified = verify_webauthn_assertion_for_origin(
                    assertion,
                    &credential,
                    &pending.prepared.challenges[1].canonical_bytes()?,
                    true,
                    &self.origin,
                    "localhost",
                )?;
                credential.sign_count = DecimalU64::new(u64::from(verified.sign_count));
                credential
            }
            (Some(container), WebAuthnCeremonyProof::Assertion { assertion }) => {
                if container.credential.surface != pending.request.surface {
                    return Err(error(
                        ProtocolErrorCode::UnauthenticatedPeer,
                        "card credential surface mismatch",
                    ));
                }
                let mut credential = container.credential.clone();
                let verified = verify_webauthn_assertion_for_origin(
                    assertion,
                    &credential,
                    &pending.prepared.challenges[0].canonical_bytes()?,
                    true,
                    &self.origin,
                    "localhost",
                )?;
                credential.sign_count = DecimalU64::new(u64::from(verified.sign_count));
                credential
            }
            _ => {
                return Err(error(
                    ProtocolErrorCode::CeremonyKindMismatch,
                    "invalid card ceremony proof",
                ));
            }
        };
        let aad = CustodyHpkeAad {
            surface: pending.request.surface.clone(),
            ceremony_id: contribution.ceremony_id.clone(),
            ceremony_kind: contribution.ceremony_kind,
            custody_operation_id: complete.custody_operation_id.clone(),
            signer_nonce: contribution.signer_nonce.clone(),
            signer_contribution_digest: contribution.digest()?,
            wallet_id: None,
            key_ref: None,
            credential_id: Some(credential.credential_id.clone()),
            expected_input_class: contribution.expected_input_class.clone(),
        };
        let secret = pending.recipient.open(
            complete.encrypted_input.as_ref().ok_or_else(|| {
                error(
                    ProtocolErrorCode::MalformedFrame,
                    "missing encrypted card input",
                )
            })?,
            CUSTODY_INPUT_INFO,
            &aad.canonical_bytes()?,
        )?;
        let input: PrivateInput =
            serde_json::from_slice(secret.expose_to_backend()).map_err(malformed)?;
        if !matches!(pending.request.effect, CardEffect::SaveRecord { .. })
            && input.record.is_some()
        {
            return Err(error(
                ProtocolErrorCode::MalformedFrame,
                "unexpected private record input",
            ));
        }
        if pending.request.effect.record_id().is_some()
            && (input.card.is_some() || input.cvc.is_some())
        {
            return Err(error(
                ProtocolErrorCode::MalformedFrame,
                "record ceremony cannot accept card input",
            ));
        }
        let prf = SecretBytes::new(
            URL_SAFE_NO_PAD
                .decode(input.credential_prf.as_bytes())
                .map_err(|_| {
                    error(
                        ProtocolErrorCode::MalformedFrame,
                        "invalid card PRF encoding",
                    )
                })?,
        );
        let container_id = existing
            .as_ref()
            .map(|c| c.id.clone())
            .unwrap_or_else(|| Digest32::from_bytes(random()));
        let wrapping = wrap_key(&prf, &container_id, &credential.credential_id)?;
        let key = if let Some(c) = &existing {
            SecretBytes::new(decrypt(
                &wrapping,
                &c.wrapped_key,
                b"bloom-card-container-key/v1",
            )?)
        } else {
            SecretBytes::new(random::<32>().to_vec())
        };
        let mut output = None;
        let tx = state.db.transaction().map_err(storage)?;
        match &pending.request.effect {
            CardEffect::SaveRecord {
                record_id,
                record_kind: kind,
                label,
                origin,
            } => {
                let record = input.record.as_ref().ok_or_else(|| {
                    error(ProtocolErrorCode::MalformedFrame, "record details required")
                })?;
                record.validate(*kind)?;
                let count: u32 = tx
                    .query_row(
                        "SELECT COUNT(*) FROM records WHERE id<>?1",
                        [record_id.as_str()],
                        |r| r.get(0),
                    )
                    .map_err(storage)?;
                if count >= 64 {
                    return Err(error(
                        ProtocolErrorCode::BackendInvalidRequest,
                        "record limit reached",
                    ));
                }
                let public = RecordPublic {
                    record_id: record_id.clone(),
                    kind: *kind,
                    label: label.clone(),
                    origin: origin.clone(),
                    fields: record.fields(),
                    revision: URL_SAFE_NO_PAD.encode(random::<16>()),
                };
                let plaintext = Zeroizing::new(serde_json::to_vec(record).map_err(malformed)?);
                let encrypted = encrypt(
                    &key,
                    &plaintext,
                    &record_aad(&container_id, record_id, *kind, origin.as_deref())?,
                )?;
                tx.execute(
                    "INSERT OR REPLACE INTO records VALUES (?1,?2,?3)",
                    params![record_id.as_str(), json(&public)?, json(&encrypted)?],
                )
                .map_err(storage)?;
            }
            CardEffect::DeleteRecord { record_id } => {
                if tx
                    .execute("DELETE FROM records WHERE id=?1", [record_id.as_str()])
                    .map_err(storage)?
                    != 1
                {
                    return Err(error(
                        ProtocolErrorCode::ApprovalNotFound,
                        "record not found",
                    ));
                }
            }
            CardEffect::FillRecord {
                record_id,
                scope,
                recipient_key,
                ..
            } => {
                let (public, raw): (String, String) = tx
                    .query_row(
                        "SELECT public, encrypted FROM records WHERE id=?1",
                        [record_id.as_str()],
                        |r| Ok((r.get(0)?, r.get(1)?)),
                    )
                    .optional()
                    .map_err(storage)?
                    .ok_or_else(|| {
                        error(ProtocolErrorCode::ApprovalNotFound, "record not found")
                    })?;
                let public: RecordPublic = serde_json::from_str(&public).map_err(malformed)?;
                let blob: EncryptedBlob = serde_json::from_str(&raw).map_err(malformed)?;
                let plaintext = Zeroizing::new(decrypt(
                    &key,
                    &blob,
                    &record_aad(
                        &container_id,
                        record_id,
                        public.kind,
                        public.origin.as_deref(),
                    )?,
                )?);
                let record: crate::records::RecordDetails =
                    serde_json::from_slice(&plaintext).map_err(malformed)?;
                record.validate(public.kind)?;
                let mut fields = std::collections::BTreeMap::new();
                for field in &scope.fields {
                    let value = record.value(*field).ok_or_else(|| {
                        error(
                            ProtocolErrorCode::BackendInvalidRequest,
                            "requested record field is missing",
                        )
                    })?;
                    fields.insert(*field, Zeroizing::new(value.to_owned()));
                }
                let release = Zeroizing::new(serde_json::to_vec(&fields).map_err(malformed)?);
                output = Some(seal_release(
                    &pending.request,
                    contribution,
                    &complete,
                    recipient_key,
                    &release,
                )?);
            }
            CardEffect::ManualCheckout { .. } | CardEffect::SiteCheckout { .. } => {
                if input.card.is_some() || input.cvc.is_some() {
                    return Err(error(
                        ProtocolErrorCode::MalformedFrame,
                        "manual view cannot accept or release card details",
                    ));
                }
            }
            CardEffect::Add { card_id, label } => {
                if input.cvc.is_some() {
                    return Err(error(
                        ProtocolErrorCode::MalformedFrame,
                        "CVC cannot be stored",
                    ));
                }
                let card = input.card.as_ref().ok_or_else(|| {
                    error(ProtocolErrorCode::MalformedFrame, "card details required")
                })?;
                card.validate(now_ms)?;
                let public = CardPublic {
                    card_id: card_id.clone(),
                    label: label.clone(),
                    brand: card_brand(&card.number).into(),
                    last4: card.number[card.number.len() - 4..].into(),
                };
                let plaintext = Zeroizing::new(serde_json::to_vec(card).map_err(malformed)?);
                let encrypted = encrypt(&key, &plaintext, &card_aad(&container_id, card_id)?)?;
                tx.execute(
                    "INSERT OR REPLACE INTO cards VALUES (?1,?2,?3)",
                    params![card_id.as_str(), json(&public)?, json(&encrypted)?],
                )
                .map_err(storage)?;
            }
            CardEffect::Delete { card_id } => {
                if input.card.is_some() || input.cvc.is_some() {
                    return Err(error(
                        ProtocolErrorCode::MalformedFrame,
                        "unexpected card deletion input",
                    ));
                }
                if tx
                    .execute("DELETE FROM cards WHERE id=?1", [card_id.as_str()])
                    .map_err(storage)?
                    != 1
                {
                    return Err(error(ProtocolErrorCode::ApprovalNotFound, "card not found"));
                }
            }
            CardEffect::Checkout {
                card_id,
                recipient_key,
                ..
            } => {
                if input.card.is_some() {
                    return Err(error(
                        ProtocolErrorCode::MalformedFrame,
                        "checkout cannot replace card details",
                    ));
                }
                let cvc = input
                    .cvc
                    .as_deref()
                    .ok_or_else(|| error(ProtocolErrorCode::MalformedFrame, "CVC required"))?;
                let raw: String = tx
                    .query_row(
                        "SELECT encrypted FROM cards WHERE id=?1",
                        [card_id.as_str()],
                        |r| r.get(0),
                    )
                    .optional()
                    .map_err(storage)?
                    .ok_or_else(|| error(ProtocolErrorCode::ApprovalNotFound, "card not found"))?;
                let blob: EncryptedBlob = serde_json::from_str(&raw).map_err(malformed)?;
                let plaintext =
                    Zeroizing::new(decrypt(&key, &blob, &card_aad(&container_id, card_id)?)?);
                let card: CardDetails = serde_json::from_slice(&plaintext).map_err(malformed)?;
                card.validate(now_ms)?;
                let lengths = match card_brand(&card.number) {
                    "Amex" => 4..=4,
                    "Card" => 3..=4,
                    _ => 3..=3,
                };
                if !lengths.contains(&cvc.len()) || !cvc.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(error(ProtocolErrorCode::MalformedFrame, "invalid CVC"));
                }
                let release = Zeroizing::new(
                    serde_json::to_vec(&Release { card: &card, cvc }).map_err(malformed)?,
                );
                output = Some(seal_release(
                    &pending.request,
                    contribution,
                    &complete,
                    recipient_key,
                    &release,
                )?);
            }
            CardEffect::CheckoutBundle {
                card_id,
                record_ids,
                shop_origin,
                recipient_key,
                ..
            } => {
                if input.card.is_some() {
                    return Err(error(
                        ProtocolErrorCode::MalformedFrame,
                        "checkout cannot replace card details",
                    ));
                }
                let cvc = input
                    .cvc
                    .as_deref()
                    .ok_or_else(|| error(ProtocolErrorCode::MalformedFrame, "CVC required"))?;
                let raw: String = tx
                    .query_row(
                        "SELECT encrypted FROM cards WHERE id=?1",
                        [card_id.as_str()],
                        |r| r.get(0),
                    )
                    .optional()
                    .map_err(storage)?
                    .ok_or_else(|| error(ProtocolErrorCode::ApprovalNotFound, "card not found"))?;
                let blob: EncryptedBlob = serde_json::from_str(&raw).map_err(malformed)?;
                let plaintext =
                    Zeroizing::new(decrypt(&key, &blob, &card_aad(&container_id, card_id)?)?);
                let card: CardDetails = serde_json::from_slice(&plaintext).map_err(malformed)?;
                card.validate(now_ms)?;
                let lengths = match card_brand(&card.number) {
                    "Amex" => 4..=4,
                    "Card" => 3..=4,
                    _ => 3..=3,
                };
                if !lengths.contains(&cvc.len()) || !cvc.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(error(ProtocolErrorCode::MalformedFrame, "invalid CVC"));
                }
                let mut records = std::collections::BTreeMap::new();
                for record_id in record_ids {
                    let (public, raw): (String, String) = tx
                        .query_row(
                            "SELECT public, encrypted FROM records WHERE id=?1",
                            [record_id.as_str()],
                            |r| Ok((r.get(0)?, r.get(1)?)),
                        )
                        .optional()
                        .map_err(storage)?
                        .ok_or_else(|| {
                            error(ProtocolErrorCode::ApprovalNotFound, "record not found")
                        })?;
                    let public: RecordPublic = serde_json::from_str(&public).map_err(malformed)?;
                    let scope = bundle_fill_scope(&public, shop_origin)?;
                    let blob: EncryptedBlob = serde_json::from_str(&raw).map_err(malformed)?;
                    let pt = Zeroizing::new(decrypt(
                        &key,
                        &blob,
                        &record_aad(
                            &container_id,
                            record_id,
                            public.kind,
                            public.origin.as_deref(),
                        )?,
                    )?);
                    let record: crate::records::RecordDetails =
                        serde_json::from_slice(&pt).map_err(malformed)?;
                    record.validate(public.kind)?;
                    let mut fields = std::collections::BTreeMap::new();
                    for field in &scope.fields {
                        let value = record.value(*field).ok_or_else(|| {
                            error(
                                ProtocolErrorCode::BackendInvalidRequest,
                                "requested record field is missing",
                            )
                        })?;
                        fields.insert(*field, Zeroizing::new(value.to_owned()));
                    }
                    records.insert(record_id.as_str().to_owned(), fields);
                }
                #[derive(Serialize)]
                struct BundleRelease<'a> {
                    card: Release<'a>,
                    records: std::collections::BTreeMap<
                        String,
                        std::collections::BTreeMap<RecordField, Zeroizing<String>>,
                    >,
                }
                let release = Zeroizing::new(
                    serde_json::to_vec(&BundleRelease {
                        card: Release { card: &card, cvc },
                        records,
                    })
                    .map_err(malformed)?,
                );
                output = Some(seal_release(
                    &pending.request,
                    contribution,
                    &complete,
                    recipient_key,
                    &release,
                )?);
            }
        }
        let new_container = if let Some(mut container) = existing.take() {
            container.credential = credential;
            container
        } else {
            Container {
                id: container_id,
                credential,
                wrapped_key: encrypt(
                    &wrapping,
                    key.expose_to_backend(),
                    b"bloom-card-container-key/v1",
                )?,
            }
        };
        tx.execute(
            "INSERT OR REPLACE INTO container VALUES (1,?1)",
            [json(&new_container)?],
        )
        .map_err(storage)?;
        let mut result = CustodyResult {
            surface: Some(pending.request.surface.clone()),
            credential_authority_generation: Some(DecimalU64::new(1)),
            ceremony_kind: contribution.ceremony_kind,
            custody_operation_id: complete.custody_operation_id.clone(),
            public_status: CeremonyState::Succeeded,
            wallet_id: None,
            public_key_refs: vec![],
            credential_summaries: vec![],
            initial_policy: None,
            receipt_digest: digest,
            encrypted_browser_result: output,
            signer_key_id: self.key_id.clone(),
            signer_signature: Base64UrlBytes::from_bytes(&[]),
        };
        let mut bytes = b"bloom-signer-ceremony-receipt/v1".to_vec();
        bytes.extend(result.unsigned_canonical_bytes()?);
        result.signer_signature = Base64UrlBytes::from_bytes(&self.key.sign(&bytes).to_bytes());
        let output_aad = CustodyOutputHpkeAad {
            surface: pending.request.surface.clone(),
            ceremony_id: contribution.ceremony_id.clone(),
            ceremony_kind: contribution.ceremony_kind,
            custody_operation_id: complete.custody_operation_id.clone(),
            signer_contribution_digest: contribution.digest()?,
            public_binding_digest: result.receipt_digest.clone(),
        };
        // Checkout ciphertext contains a one-use CVC and a fill may contain a
        // password. Return it once, but persist only a separately signed
        // public receipt for reconciliation.
        let mut retained = result.clone();
        if matches!(
            pending.request.effect,
            CardEffect::Checkout { .. }
                | CardEffect::CheckoutBundle { .. }
                | CardEffect::FillRecord { .. }
        ) {
            retained.encrypted_browser_result = None;
            let mut bytes = b"bloom-signer-ceremony-receipt/v1".to_vec();
            bytes.extend(retained.unsigned_canonical_bytes()?);
            retained.signer_signature =
                Base64UrlBytes::from_bytes(&self.key.sign(&bytes).to_bytes());
        }
        tx.execute(
            "UPDATE operations SET state='succeeded', result=?2, output_aad=?3, completed_ms=?4 WHERE id=?1",
            params![
                complete.custody_operation_id.as_str(),
                json(&retained)?,
                json(&output_aad)?,
                now_ms as i64
            ],
        )
        .map_err(storage)?;
        tx.commit().map_err(storage)?;
        Ok(result)
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn card_brand_names_common_networks() {
        for (number, brand) in [
            ("4242424242424242", "Visa"),
            ("378282246310005", "Amex"),
            ("5555555555554444", "Mastercard"),
            ("2223003122003222", "Mastercard"),
            ("6011111111111117", "Discover"),
            ("3566002020360505", "Card"),
        ] {
            assert_eq!(super::card_brand(number), brand, "{number}");
        }
    }

    #[test]
    fn initialize_drops_legacy_travelers_table_and_preserves_cards() {
        let db = rusqlite::Connection::open_in_memory().unwrap();
        db.execute_batch(
            "CREATE TABLE cards (id TEXT PRIMARY KEY, public TEXT NOT NULL, encrypted TEXT NOT NULL);
             CREATE TABLE travelers (id TEXT PRIMARY KEY, public TEXT NOT NULL, encrypted TEXT NOT NULL);
             INSERT INTO cards VALUES ('c1', '{}', '{}');
             INSERT INTO travelers VALUES ('t1', '{}', '{\"ct\":\"secret\"}');",
        )
        .unwrap();

        let state = super::initialize(db).unwrap();
        let has_travelers: bool = state
            .db
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='travelers')",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert!(!has_travelers, "legacy travelers table must be dropped");
        let card_count: u32 = state
            .db
            .query_row("SELECT COUNT(*) FROM cards WHERE id='c1'", [], |r| r.get(0))
            .unwrap();
        assert_eq!(card_count, 1, "existing saved cards must survive upgrade");
    }
}
