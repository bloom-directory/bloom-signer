use bloom_signer_api::{
    ActivationMode, Base64UrlBytes, CeremonyChallenge, CeremonyCompleteRequest, CeremonyKind,
    CeremonyPhase, CeremonyPrepareRequest, CeremonyPublicStatus, CeremonyState,
    CeremonyWebAuthnOptions, CredentialPrfInput, CredentialSummary,
    CrossSurfaceAlreadyRegisteredRequest, CrossSurfaceCompleteDestinationRequest,
    CrossSurfaceCompleteSourceRequest, CrossSurfaceHandoff, CrossSurfaceHpkeAad,
    CrossSurfacePairStartRequest, CrossSurfacePairing, CrossSurfacePrepareSourceRequest,
    CrossSurfaceSourcePrepared, CustodyCompleteRequest, CustodyHpkeAad, CustodyOutputHpkeAad,
    CustodyPrepareRequest, CustodyResult, CustodySignerContribution, DecimalU64, DerivationRef,
    Digest32, ExposureMode, LocalPrfHpkeAad, OperationId, PetalKeyScope,
    PolicyUpdateCeremonyCompleteRequest, PolicyUpdateCeremonyPrepareRequest, ProtocolError,
    ProtocolErrorCode, SignerActivationReceipt, SignerCeremonyContribution, SurfaceDescriptor,
    SurfaceEffectiveReport, SurfaceIdentity, SurfaceLifecycle, SurfaceRef, SurfaceStatus, Token,
    WebAuthnAssertion, WebAuthnAttestation, WebAuthnCeremonyProof, WebAuthnCredential,
};
use bloom_signer_backend_api::SecretBytes;
use ed25519_dalek::{Signer as _, SigningKey};
use futures::lock::Mutex as AsyncMutex;
use hkdf::Hkdf;
use parking_lot::Mutex;
use rand::{TryRng as _, rngs::SysRng};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use std::{
    collections::{BTreeMap, HashMap},
    sync::Arc,
};
use zeroize::Zeroizing;

#[cfg(feature = "local")]
use crate::registry::BackendRegistry;
use crate::{
    custody::{UnlockedWallet, WalletCustody, WalletCustodyBackup},
    engine::{CeremonyDatabaseEffect, CustodySnapshotCommit, SignerEngine},
    hpke::{
        CUSTODY_INPUT_INFO, CUSTODY_OUTPUT_INFO, HpkeRecipient, LOCAL_PRF_INFO, seal_to_recipient,
    },
    legacy_passkey::{LEGACY_PASSKEY_INPUT_CLASS, LegacyMigrationStore, PreparedLegacyMigration},
    webauthn::{
        ceremony_origin_for_port, resolve_ceremony_port, verify_webauthn_assertion_for_origin,
        verify_webauthn_attestation_for_origin,
    },
};

fn ceremony_state_name(state: CeremonyState) -> &'static str {
    match state {
        CeremonyState::Prepared => "prepared",
        CeremonyState::AwaitingUser => "awaiting_user",
        CeremonyState::Verifying => "verifying",
        CeremonyState::WalletCommitted => "wallet_committed",
        CeremonyState::AwaitingRecoveryAck => "awaiting_recovery_ack",
        CeremonyState::Completed => "completed",
        CeremonyState::ApprovingRootChange => "approving_root_change",
        CeremonyState::CreatingCredential => "creating_credential",
        CeremonyState::Committing => "committing",
        CeremonyState::Succeeded => "succeeded",
        CeremonyState::Cancelled => "cancelled",
        CeremonyState::Expired => "expired",
        CeremonyState::Failed => "failed",
        CeremonyState::AlreadyRegistered => "already_registered",
    }
}

fn ceremony_kind_name(kind: CeremonyKind) -> &'static str {
    match kind {
        CeremonyKind::SealedApproval => "sealed_approval",
        CeremonyKind::WalletRegistration => "wallet_registration",
        CeremonyKind::WalletImport => "wallet_import",
        CeremonyKind::WalletExport => "wallet_export",
        CeremonyKind::WalletDelete => "wallet_delete",
        CeremonyKind::WalletRecovery => "wallet_recovery",
        CeremonyKind::CredentialAdd => "credential_add",
        CeremonyKind::CredentialReplace => "credential_replace",
        CeremonyKind::CredentialRemove => "credential_remove",
        CeremonyKind::BackendEnrollment => "backend_enrollment",
        CeremonyKind::KeyDerive => "key_derive",
        CeremonyKind::PolicyUpdate => "policy_update",
        CeremonyKind::AccountAllocate => "account_allocate",
        CeremonyKind::AccountRetire => "account_retire",
        CeremonyKind::CardAdd => "card_add",
        CeremonyKind::CardDelete => "card_delete",
        CeremonyKind::CardCheckout => "card_checkout",
    }
}

/// How long a freshly minted ceremony stays open unless the Signer config sets
/// `ceremony_ttl_ms`.
pub const CEREMONY_TTL_MS: u64 = 5 * 60 * 1_000;
/// The longest ceremony window a Signer config may set. The developer harness
/// uses it because a person drives each ceremony by hand.
pub const MAXIMUM_CEREMONY_TTL_MS: u64 = 30 * 60 * 1_000;

fn default_surface_status() -> SurfaceStatus {
    let identity = SurfaceIdentity::local(0);
    let reference = identity.reference().expect("static local identity");
    SurfaceStatus {
        surfaces: vec![SurfaceDescriptor {
            identity,
            identity_digest: reference.identity_digest,
            lifecycle: SurfaceLifecycle::Active,
            lifecycle_revision: DecimalU64::new(0),
        }],
        installation_id: None,
        installation_admin_key_sha256: None,
        desired_mode: ExposureMode::RemoteEnabled,
        desired_revision: DecimalU64::new(0),
        effective_mode: ExposureMode::LocalhostOnly,
        effective_revision: DecimalU64::new(0),
        remote_tls_ready: false,
        remote_routing_ready: false,
    }
}

const CONTRIBUTION_DOMAIN: &[u8] = b"bloom-signer-ceremony-contribution/v1";
const RECEIPT_DOMAIN: &[u8] = b"bloom-signer-ceremony-receipt/v1";
const WRAP_INFO: &[u8] = b"bloom-passkey-wallet-wrap/v1";
const DERIVATION_AUTHORITY_DOMAIN: &[u8] = b"bloom-key-derive-authority/v1";
const PETAL_SUBKEY_NAMESPACE: &str = "petal-subkeys-v1";
const PETAL_SUBKEY_PREFIX: &str = "m/44'/60'/0'/18735";
const PETAL_ED25519_BRANCH: u32 = 18_735;

#[derive(Clone, Debug)]
pub struct PreparedApprovalCeremony {
    pub contribution: SignerCeremonyContribution,
    pub challenges: Vec<CeremonyChallenge>,
    pub webauthn_options: CeremonyWebAuthnOptions,
}

#[derive(Clone, Debug)]
pub struct PreparedCustodyCeremony {
    pub contribution: CustodySignerContribution,
    pub challenges: Vec<CeremonyChallenge>,
    pub webauthn_options: CeremonyWebAuthnOptions,
    pub verification_credentials: Vec<WebAuthnCredential>,
}

enum PendingRequest {
    Approval(Box<CeremonyPrepareRequest>),
    Custody(Box<CustodyPrepareRequest>),
    PolicyUpdate(Box<PolicyUpdateCeremonyPrepareRequest>),
}

#[allow(clippy::large_enum_variant)]
enum PendingContribution {
    Approval(SignerCeremonyContribution),
    Custody(CustodySignerContribution),
}

struct RegistrationSecrets {
    wallet_id: Token,
    user_handle: Base64UrlBytes,
    prf_salt: Base64UrlBytes,
    root: SecretBytes,
    policy_seed: SecretBytes,
    wkek: SecretBytes,
    recovery_id: Token,
    recovery_secret: Base64UrlBytes,
}

struct CredentialCreation {
    user_handle: Base64UrlBytes,
    prf_salt: Base64UrlBytes,
}

struct PendingCeremony {
    request_digest: Digest32,
    request: PendingRequest,
    contribution: PendingContribution,
    challenges: Vec<CeremonyChallenge>,
    hpke_recipient: Option<HpkeRecipient>,
    registration: Option<RegistrationSecrets>,
    credential_creation: Option<CredentialCreation>,
    legacy_migration: Option<PreparedLegacyMigration>,
    /// Recovery publishes a fixed generation to unauthenticated browsers;
    /// the actual epoch remains private until its factor is proven.
    private_recovery_generation: Option<u64>,
}

#[derive(Clone)]
struct BoundCredential {
    wallet_id: Token,
    credential: WebAuthnCredential,
}

const CROSS_SOURCE_INFO: &[u8] = b"bloom-cross-surface-source-prf/v1";
const CROSS_DESTINATION_INFO: &[u8] = b"bloom-cross-surface-destination-prf/v1";
const CROSS_HANDOFF_INFO: &[u8] = b"bloom-cross-surface-handoff/v1";
const CROSS_PAIR_TTL_MS: u64 = 10 * 60 * 1_000;

struct CrossSurfacePairState {
    pairing: CrossSurfacePairing,
    prepared: Option<CrossSurfaceSourcePrepared>,
    source_recipient: Option<HpkeRecipient>,
    destination_recipient: Option<HpkeRecipient>,
    unlocked: Option<UnlockedWallet>,
    source_credential_id: Option<Base64UrlBytes>,
    source_sign_count: Option<u32>,
    capability: Option<Zeroizing<[u8; 32]>>,
    handoff: Option<CrossSurfaceHandoff>,
    source_completion_digest: Option<Digest32>,
    attempts: u8,
}

enum CompletedCeremony {
    Approval(Box<SignerActivationReceipt>),
    Custody {
        result: Box<CustodyResult>,
        ceremony_id: Digest32,
        expires_at_ms: DecimalU64,
    },
}

#[derive(Clone, Debug)]
pub enum SignerCeremonyStatus {
    Pending,
    CompletedApproval(Box<SignerActivationReceipt>),
    CompletedCustody(Box<CustodyResult>),
    /// A ceremony that ran and reached a durable non-successful terminal:
    /// failed closed, expired, or cancelled. Distinct from `Missing`, which
    /// means Signer holds no record of the operation at all.
    Terminal(CeremonyState),
    Missing,
}

struct CustodyApplyContext {
    recipient: Option<HpkeRecipient>,
    registration: Option<RegistrationSecrets>,
    credential_creation: Option<CredentialCreation>,
    legacy_migration: Option<PreparedLegacyMigration>,
}

type SensitiveCustodyOutput = Zeroizing<Vec<u8>>;
type CustodySnapshot = (
    Vec<crate::custody::WalletCustodyBackup>,
    Vec<(Token, WebAuthnCredential)>,
);

/// A derived key this ceremony produced, with the operation id its backend
/// pending-derivation entry is keyed by. Rolled back together if the ceremony
/// fails to commit, finalized together once it does.
struct DerivedKeyCommit {
    key_ref: bloom_signer_api::KeyRef,
    operation_id: bloom_signer_api::OperationId,
}

struct CustodyApplyOutcome {
    sensitive_output: Option<SensitiveCustodyOutput>,
    database_effect: CeremonyDatabaseEffect,
    derived_keys: Vec<DerivedKeyCommit>,
    rollback_provisioned_backend: Option<bloom_signer_api::KeyRef>,
    public_key_refs: Vec<bloom_signer_api::KeyRef>,
    consume_legacy_migration: bool,
}

struct GenericCustodyOutcome {
    sensitive_output: Option<SensitiveCustodyOutput>,
    database_effect: CeremonyDatabaseEffect,
    derived_keys: Vec<DerivedKeyCommit>,
    public_key_refs: Vec<bloom_signer_api::KeyRef>,
}

#[cfg(feature = "local")]
struct ProvisionedLocalBackendRollback<'a> {
    registry: &'a BackendRegistry,
    backend_instance: Token,
    armed: bool,
}

#[cfg(feature = "local")]
impl<'a> ProvisionedLocalBackendRollback<'a> {
    fn new(registry: &'a BackendRegistry, backend_instance: Token) -> Self {
        Self {
            registry,
            backend_instance,
            armed: true,
        }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

#[cfg(feature = "local")]
impl Drop for ProvisionedLocalBackendRollback<'_> {
    fn drop(&mut self) {
        if self.armed {
            self.registry
                .remove_local_wallet_backend_instance(&self.backend_instance);
        }
    }
}

/// Signer-owned, single-use ceremony state.
///
/// Pending HPKE and registration secrets exist only in this process. Restart
/// destroys them and therefore fails pre-commit ceremonies closed; completed
/// receipts remain the responsibility of the durable RPC host.
pub struct SignerCeremonyService {
    pub(crate) cards: crate::cards::CardCeremonies,
    engine: Arc<SignerEngine>,
    signer_key_id: Token,
    signing_key: SigningKey,
    /// Effective ceremony port resolved once at construction from the
    /// explicit config value or the legacy default/fallback. Fixed
    /// hostname/RP ID is `localhost`; only the port varies.
    ceremony_port: u16,
    /// Immutable expected WebAuthn origin derived from `ceremony_port`,
    /// threaded through every assertion and attestation verification.
    expected_origin: String,
    pending: Mutex<HashMap<OperationId, PendingCeremony>>,
    completed: Mutex<HashMap<OperationId, CompletedCeremony>>,
    cross_surface: Mutex<HashMap<Digest32, CrossSurfacePairState>>,
    credentials: Mutex<BTreeMap<String, BoundCredential>>,
    wallets: Mutex<BTreeMap<Token, Arc<WalletCustody>>>,
    legacy_migrations: Option<Arc<LegacyMigrationStore>>,
    ceremony_ttl_ms: u64,
    approval_completion_barrier: AsyncMutex<()>,
    custody_completion_barrier: Mutex<()>,
}

pub(crate) struct VerifiedCeremonyActivation(());

impl SignerCeremonyService {
    pub fn new(
        engine: Arc<SignerEngine>,
        signer_key_id: Token,
        signing_key: SigningKey,
    ) -> Result<Self, ProtocolError> {
        // Existing callers keep the current default/fallback behavior: an
        // absent file value retains the development-only legacy environment
        // fallback, then the default port.
        let ceremony_port = resolve_ceremony_port(None)?;
        Self::new_with_ceremony_port(engine, signer_key_id, signing_key, ceremony_port)
    }

    /// Build a service trusting the WebAuthn origin for an explicit ceremony
    /// port. The port is validated (integer 1 through 65535) and the expected
    /// origin is resolved once here as immutable instance state, never read
    /// per assertion from process-global state or the environment.
    pub fn new_with_ceremony_port(
        engine: Arc<SignerEngine>,
        signer_key_id: Token,
        signing_key: SigningKey,
        ceremony_port: u16,
    ) -> Result<Self, ProtocolError> {
        let ceremony_port = resolve_ceremony_port(Some(ceremony_port))?;
        let expected_origin = ceremony_origin_for_port(ceremony_port);
        Self::new_impl(
            engine,
            signer_key_id,
            signing_key,
            ceremony_port,
            expected_origin,
        )
    }

    /// Effective ceremony port this service instance trusts.
    pub fn ceremony_port(&self) -> u16 {
        self.ceremony_port
    }

    pub fn cards_storage(&self, path: &std::path::Path) -> Result<(), ProtocolError> {
        self.cards.open_storage(path)
    }

    pub fn card_list(&self) -> Result<Vec<bloom_signer_api::CardPublic>, ProtocolError> {
        self.cards.list()
    }
    pub fn traveler_list(&self) -> Result<Vec<bloom_signer_api::TravelerPublic>, ProtocolError> {
        self.cards.travelers()
    }

    pub fn card_status(
        &self,
        operation_id: &OperationId,
        now_ms: u64,
    ) -> Result<bloom_signer_api::CardOperationStatus, ProtocolError> {
        self.cards.status(operation_id, now_ms)
    }

    pub fn card_cancel(
        &self,
        operation_id: &OperationId,
        now_ms: u64,
    ) -> Result<bloom_signer_api::CardOperationStatus, ProtocolError> {
        self.cards.cancel(operation_id, now_ms)
    }

    pub fn prepare_card(
        &self,
        request: bloom_signer_api::CardPrepareRequest,
        now_ms: u64,
    ) -> Result<bloom_signer_api::SignerPreparedCustody, ProtocolError> {
        self.require_surface(
            &request.surface,
            matches!(
                request.effect,
                bloom_signer_api::CardEffect::Add { .. }
                    | bloom_signer_api::CardEffect::SaveTraveler { .. }
            ),
        )?;
        self.cards.prepare(request, now_ms)
    }

    /// Recheck the active surface before consuming a card approval.
    pub fn complete_card(
        &self,
        request: CustodyCompleteRequest,
        now_ms: u64,
    ) -> Result<CustodyResult, ProtocolError> {
        let surface = self
            .cards
            .operation_surface(&request.custody_operation_id)?;
        self.require_surface(&surface, false)?;
        self.cards.complete(request, now_ms)
    }

    /// Expected WebAuthn origin (`http://localhost:<port>`, or
    /// `http://localhost` for port 80) every clientDataJSON must carry.
    pub fn ceremony_origin(&self) -> &str {
        &self.expected_origin
    }

    /// The clientDataJSON origin a surface's proofs must carry. The local
    /// surface is served on this service's configured ceremony port; its
    /// persisted identity stays fixed at the shipping origin. Every other
    /// surface (the remote relay origin) verifies against its own identity.
    fn verification_origin(&self, surface: &SurfaceDescriptor) -> Result<String, ProtocolError> {
        if surface.identity.surface_id.as_str() == "local" {
            return Ok(self.expected_origin.clone());
        }
        Ok(surface.identity.origin.clone())
    }

    fn new_impl(
        engine: Arc<SignerEngine>,
        signer_key_id: Token,
        signing_key: SigningKey,
        ceremony_port: u16,
        expected_origin: String,
    ) -> Result<Self, ProtocolError> {
        let recovery_now_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|_| {
                protocol(
                    ProtocolErrorCode::ServiceUnavailable,
                    "system clock is before the Unix epoch",
                )
            })?
            .as_millis()
            .try_into()
            .map_err(|_| {
                protocol(
                    ProtocolErrorCode::ServiceUnavailable,
                    "system clock exceeds the supported millisecond range",
                )
            })?;
        engine.recover_deleted_wallet_backends(&signing_key.verifying_key())?;
        engine.recover_incomplete_bip39_allocations(recovery_now_ms)?;
        #[cfg(feature = "local")]
        for enrollment in engine.load_ceremony_backend_enrollments()? {
            if enrollment.backend.as_str() != "local" {
                return Err(protocol(
                    ProtocolErrorCode::KeyrefMismatch,
                    "persisted ceremony backend enrollment is malformed",
                ));
            }
            match enrollment
                .pinned_keys
                .iter()
                .find(|key| key.derivation.is_none())
            {
                // Legacy / imported-scalar backend: exactly one root KeyRef.
                Some(root) => {
                    if enrollment.pinned_keys.len() != 1 {
                        return Err(protocol(
                            ProtocolErrorCode::KeyrefMismatch,
                            "persisted ceremony backend enrollment is malformed",
                        ));
                    }
                    engine.backend_registry().restore_local_wallet_backend(
                        &enrollment.backend_instance,
                        &enrollment.encrypted_record,
                        root,
                    )?;
                }
                // BIP-39 backend: no signable root; pinned keys are derived
                // children (or none yet) and the root is entropy-only.
                None => {
                    let descriptors =
                        engine.derived_account_descriptors(&enrollment.backend_instance)?;
                    let public_descriptions = descriptors
                        .iter()
                        .map(|descriptor| bloom_signer_backend_api::KeyDescription {
                            key_ref: descriptor.key_ref.clone(),
                            canonical_spki_der: descriptor.canonical_public_key.clone(),
                            public_key_fingerprint: descriptor.public_key_fingerprint.clone(),
                            supported_crypto_suites: descriptor.supported_crypto_suites.clone(),
                        })
                        .collect();
                    engine.backend_registry().restore_bip39_wallet_backend(
                        &enrollment.backend_instance,
                        &enrollment.encrypted_record,
                        public_descriptions,
                    )?;
                    if let Some(descriptor) = descriptors.first() {
                        // Persist the public-description migration immediately
                        // so every later restart follows the ordinary backend
                        // enrollment path without needing another repair.
                        engine.refresh_backend_enrollment(
                            &enrollment.backend_instance,
                            &descriptor.key_ref,
                        )?;
                    }
                }
            }
        }
        #[cfg(feature = "local")]
        for (operation_id, key_ref) in engine.backend_registry().pending_local_derivations() {
            // BIP-39 allocation children are committed only by the exact rows
            // named by their ceremony apply outcome. A custody receipt under
            // an aliased child operation ID is not sufficient. Other derived
            // keys use their ceremony operation ID directly and retain the
            // receipt-based recovery path.
            if engine.pending_derivation_is_committed(&operation_id, &key_ref)? {
                engine
                    .backend_registry()
                    .finalize_local_derived_key(&key_ref, &operation_id)?;
            } else {
                engine
                    .backend_registry()
                    .rollback_local_derived_key(&key_ref)?;
            }
        }
        let (wallet_backups, persisted_credentials) = engine.load_ceremony_custody()?;
        let wallets = wallet_backups
            .into_iter()
            .map(|backup| {
                Ok((
                    backup.wallet_id.clone(),
                    Arc::new(WalletCustody::restore(backup)?),
                ))
            })
            .collect::<Result<BTreeMap<_, _>, ProtocolError>>()?;
        let credentials = persisted_credentials
            .into_iter()
            .map(|(wallet_id, credential)| {
                (
                    credential.credential_id.encoded().to_owned(),
                    BoundCredential {
                        wallet_id,
                        credential,
                    },
                )
            })
            .collect();
        let service = Self {
            cards: crate::cards::CardCeremonies::new(
                signing_key.clone(),
                signer_key_id.clone(),
                expected_origin.clone(),
            )?
            .with_audit(engine.clone()),
            engine,
            signer_key_id,
            signing_key,
            ceremony_port,
            expected_origin,
            pending: Mutex::new(HashMap::new()),
            completed: Mutex::new(HashMap::new()),
            cross_surface: Mutex::new(HashMap::new()),
            credentials: Mutex::new(credentials),
            wallets: Mutex::new(wallets),
            legacy_migrations: None,
            ceremony_ttl_ms: CEREMONY_TTL_MS,
            approval_completion_barrier: AsyncMutex::new(()),
            custody_completion_barrier: Mutex::new(()),
        };
        // Broker-observed TLS and routing cannot survive a Signer process
        // boundary. Fence the persisted remote surface before serving RPC;
        // Broker must prove readiness again at the current desired revision.
        let status = service.surface_status()?;
        if status.effective_mode == ExposureMode::RemoteEnabled
            || status.remote_tls_ready
            || status.remote_routing_ready
        {
            service.report_effective(SurfaceEffectiveReport {
                desired_revision: status.desired_revision,
                remote_tls_ready: false,
                remote_routing_ready: false,
                remote_closed: true,
            })?;
        }
        Ok(service)
    }

    pub fn with_legacy_migrations(mut self, store: Arc<LegacyMigrationStore>) -> Self {
        self.legacy_migrations = Some(store);
        self
    }

    pub fn surface_status(&self) -> Result<SurfaceStatus, ProtocolError> {
        Ok(self
            .engine
            .load_surface_status()?
            .unwrap_or_else(default_surface_status))
    }

    /// Install only a relay-assigned identity after the privileged endpoint
    /// verifies its signed allocation receipt. Repeated setup keeps the
    /// original identity and the operator's desired exposure preference.
    pub fn install_remote_surface(
        &self,
        hostname: &str,
        installation_id: &str,
        admin_key_sha256: Digest32,
        created_at_ms: u64,
    ) -> Result<SurfaceStatus, ProtocolError> {
        let _guard = self.custody_completion_barrier.lock();
        let persisted = self.engine.load_surface_status()?;
        let current = persisted.clone().unwrap_or_else(default_surface_status);
        let remote_identity = SurfaceIdentity::remote(hostname, created_at_ms)?;
        if let Some(existing) = current
            .surfaces
            .iter()
            .find(|surface| surface.identity.surface_id.as_str() == "remote")
        {
            if existing.identity.origin != remote_identity.origin
                || current.installation_id.as_deref() != Some(installation_id)
                || current.installation_admin_key_sha256.as_ref() != Some(&admin_key_sha256)
            {
                return Err(operation_conflict());
            }
            return Ok(current);
        }
        if current.installation_id.is_some() || current.installation_admin_key_sha256.is_some() {
            return Err(operation_conflict());
        }
        let reference = remote_identity.reference()?;
        let mut next = current.clone();
        next.surfaces.push(SurfaceDescriptor {
            identity: remote_identity,
            identity_digest: reference.identity_digest,
            lifecycle: SurfaceLifecycle::Disabled,
            lifecycle_revision: DecimalU64::new(0),
        });
        next.installation_id = Some(installation_id.to_owned());
        next.installation_admin_key_sha256 = Some(admin_key_sha256);
        self.engine
            .commit_surface_status(persisted.as_ref(), &next, "surface.install")?;
        Ok(next)
    }

    pub fn cross_surface_pair_start(
        &self,
        request: CrossSurfacePairStartRequest,
        now_ms: u64,
    ) -> Result<CrossSurfacePairing, ProtocolError> {
        self.require_surface(&request.destination_surface, true)?;
        if request.expires_at_ms.get() <= now_ms
            || request.expires_at_ms.get() > now_ms.saturating_add(CROSS_PAIR_TTL_MS)
        {
            return Err(protocol(
                ProtocolErrorCode::MalformedFrame,
                "pairing deadline must be unexpired and within ten minutes",
            ));
        }
        if request.destination_hpke_public_key.decode().len() != 32 {
            return Err(protocol(
                ProtocolErrorCode::MalformedFrame,
                "destination pairing key must be an X25519 public key",
            ));
        }
        if self
            .engine
            .custody_receipt(&request.operation_id)?
            .is_some()
        {
            return Err(operation_conflict());
        }
        let mut pairs = self.cross_surface.lock();
        self.require_unopened_operation_id(&request.operation_id)?;
        pairs.retain(|_, pair| pair.pairing.expires_at_ms.get() > now_ms);
        if let Some(existing) = pairs
            .values()
            .find(|pair| pair.pairing.operation_id == request.operation_id)
        {
            if existing.pairing.destination_surface == request.destination_surface
                && existing.pairing.expires_at_ms == request.expires_at_ms
                && existing.pairing.exact_terms_digest == request.exact_terms_digest
                && existing.pairing.destination_hpke_public_key
                    == request.destination_hpke_public_key
            {
                return Ok(existing.pairing.clone());
            }
            return Err(operation_conflict());
        }
        if pairs.len() >= 64 {
            return Err(protocol(
                ProtocolErrorCode::ServiceUnavailable,
                "too many active destination pairings",
            ));
        }
        let pairing_id = random_digest();
        let code_bytes = pairing_id.to_bytes();
        let code =
            u32::from_be_bytes(code_bytes[..4].try_into().expect("digest prefix")) % 1_000_000;
        let pairing = CrossSurfacePairing {
            pairing_id: pairing_id.clone(),
            destination_surface: request.destination_surface,
            operation_id: request.operation_id,
            exact_terms_digest: request.exact_terms_digest,
            destination_hpke_public_key: request.destination_hpke_public_key,
            destination_challenge: random_digest(),
            confirmation_code: format!("{code:06}"),
            expires_at_ms: request.expires_at_ms,
        };
        pairs.insert(
            pairing_id,
            CrossSurfacePairState {
                pairing: pairing.clone(),
                prepared: None,
                source_recipient: None,
                destination_recipient: None,
                unlocked: None,
                source_credential_id: None,
                source_sign_count: None,
                capability: None,
                handoff: None,
                source_completion_digest: None,
                attempts: 0,
            },
        );
        Ok(pairing)
    }

    pub fn cross_surface_prepare_source(
        &self,
        request: CrossSurfacePrepareSourceRequest,
        now_ms: u64,
    ) -> Result<CrossSurfaceSourcePrepared, ProtocolError> {
        let source_descriptor = self.require_surface(&request.source_surface, false)?;
        self.wallet(&request.wallet_id)?;
        let mut pairs = self.cross_surface.lock();
        if pairs.values().any(|pair| {
            (pair.unlocked.is_some() || pair.handoff.is_some())
                && pair.prepared.as_ref().is_some_and(|prepared| {
                    prepared.wallet_id == request.wallet_id
                        && pair.pairing.pairing_id != request.pairing_id
                })
        }) {
            return Err(protocol(
                ProtocolErrorCode::OperationIdConflict,
                "wallet already has a live cross-surface addition",
            ));
        }
        let pair = pairs.get_mut(&request.pairing_id).ok_or_else(replay)?;
        // The approving passkey may live on the destination's own surface: a
        // second device on the same origin is paired exactly like one on the
        // other origin, with separate sessions, challenges and capabilities.
        if now_ms >= pair.pairing.expires_at_ms.get()
            || pair.pairing.operation_id != request.operation_id
            || pair.pairing.exact_terms_digest != request.exact_terms_digest
        {
            return Err(operation_conflict());
        }
        if let Some(prepared) = &pair.prepared {
            if prepared.source_surface == request.source_surface
                && prepared.wallet_id == request.wallet_id
            {
                return Ok(prepared.clone());
            }
            return Err(operation_conflict());
        }
        let destination_descriptor =
            self.require_surface(&pair.pairing.destination_surface, true)?;
        let options = self.options_for_wallet(Some(&request.wallet_id), &request.source_surface);
        if options.allowed_credentials.is_empty() {
            return Err(protocol(
                ProtocolErrorCode::ApprovalNotFound,
                "source surface has no enrolled authority credential",
            ));
        }
        let source_credentials = options
            .allowed_credentials
            .iter()
            .filter_map(|allowed| {
                self.credential(&request.wallet_id, &allowed.credential_id)
                    .ok()
            })
            .filter(|credential| credential.surface == request.source_surface)
            .collect::<Vec<_>>();
        let creation = self
            .new_credential_creation(Some(&request.wallet_id), &pair.pairing.destination_surface);
        let source_recipient = HpkeRecipient::generate();
        let destination_recipient = HpkeRecipient::generate();
        let challenge = |surface: SurfaceRef, phase: CeremonyPhase| CeremonyChallenge {
            surface,
            schema: Token::new("bloom.ceremony.challenge.v1").expect("static challenge schema"),
            ceremony_id: pair.pairing.pairing_id.clone(),
            ceremony_kind: CeremonyKind::CredentialAdd,
            operation_id: pair.pairing.operation_id.clone(),
            signer_nonce: pair.pairing.destination_challenge.clone(),
            review_manifest_digest: pair.pairing.exact_terms_digest.clone(),
            signer_contribution_digest: pair.pairing.pairing_id.clone(),
            exact_terms_digest: pair.pairing.exact_terms_digest.clone(),
            phase,
        };
        let mut prepared = CrossSurfaceSourcePrepared {
            pairing: pair.pairing.clone(),
            source_surface: request.source_surface,
            wallet_id: request.wallet_id.clone(),
            source_challenge: challenge(source_descriptor.reference(), CeremonyPhase::Approve),
            destination_challenges: vec![
                challenge(
                    destination_descriptor.reference(),
                    CeremonyPhase::RegisterCredential,
                ),
                challenge(
                    destination_descriptor.reference(),
                    CeremonyPhase::ConfirmPrf,
                ),
            ],
            source_credentials,
            source_prf_inputs: options.allowed_credentials,
            destination_user_handle: creation.user_handle,
            destination_prf_salt: creation.prf_salt,
            source_hpke_recipient_key: source_recipient.public_key().clone(),
            destination_hpke_recipient_key: destination_recipient.public_key().clone(),
            credential_authority_generation: DecimalU64::new(
                self.authority_generation(Some(&request.wallet_id)),
            ),
            destination_existing_credentials: self
                .options_for_wallet(Some(&request.wallet_id), &pair.pairing.destination_surface)
                .allowed_credentials
                .into_iter()
                .map(|allowed| allowed.credential_id)
                .collect(),
            signer_signature: Base64UrlBytes::from_bytes(&[]),
        };
        let unsigned = serde_jcs::to_vec(&prepared).map_err(malformed)?;
        prepared.signer_signature = Base64UrlBytes::from_bytes(
            &self
                .signing_key
                .sign(
                    &[
                        b"bloom-cross-surface-source-prepared/v1".as_slice(),
                        &unsigned,
                    ]
                    .concat(),
                )
                .to_bytes(),
        );
        pair.source_recipient = Some(source_recipient);
        pair.destination_recipient = Some(destination_recipient);
        pair.prepared = Some(prepared.clone());
        Ok(prepared)
    }

    pub fn cross_surface_complete_source(
        &self,
        request: CrossSurfaceCompleteSourceRequest,
        now_ms: u64,
    ) -> Result<CrossSurfaceHandoff, ProtocolError> {
        let mut pairs = self.cross_surface.lock();
        pairs.retain(|_, pair| pair.pairing.expires_at_ms.get() > now_ms && pair.attempts < 5);
        if pairs
            .values()
            .filter(|pair| pair.unlocked.is_some())
            .count()
            >= 4
            && pairs
                .get(&request.pairing_id)
                .is_none_or(|pair| pair.handoff.is_none())
        {
            return Err(protocol(
                ProtocolErrorCode::ServiceUnavailable,
                "too many volatile unlocked cross-surface sessions",
            ));
        }
        let pair = pairs.get_mut(&request.pairing_id).ok_or_else(replay)?;
        if pair.pairing.operation_id != request.operation_id {
            return Err(operation_conflict());
        }
        let request_digest = canonical_digest(&request)?;
        if let Some(handoff) = &pair.handoff {
            if pair.source_completion_digest.as_ref() != Some(&request_digest) {
                return Err(operation_conflict());
            }
            return Ok(handoff.clone());
        }
        pair.attempts += 1;
        let prepared = pair.prepared.as_ref().ok_or_else(replay)?;
        let source = self.require_surface(&prepared.source_surface, false)?;
        let credential = prepared
            .source_credentials
            .iter()
            .find(|credential| {
                credential.credential_id == request.authority_assertion.credential_id
            })
            .ok_or_else(|| {
                protocol(
                    ProtocolErrorCode::UnauthenticatedPeer,
                    "source credential is not enrolled on the approved surface",
                )
            })?;
        if self.authority_generation(Some(&prepared.wallet_id))
            != prepared.credential_authority_generation.get()
        {
            return Err(replay());
        }
        let verified = verify_webauthn_assertion_for_origin(
            &request.authority_assertion,
            credential,
            &prepared.source_challenge.canonical_bytes()?,
            true,
            &self.verification_origin(&source)?,
            source.identity.rp_id.as_str(),
        )?;
        let aad = cross_surface_aad(prepared, "source_prf")?.canonical_bytes()?;
        let prf = pair.source_recipient.take().ok_or_else(replay)?.open(
            &request.encrypted_authority_prf,
            CROSS_SOURCE_INFO,
            &aad,
        )?;
        if prf.expose_to_backend().len() != 32 {
            return Err(protocol(
                ProtocolErrorCode::BackendInvalidRequest,
                "source credential PRF must be 32 bytes",
            ));
        }
        let key = credential_wrap_key(&prf, &prepared.wallet_id, &credential.credential_id)?;
        let unlocked = self
            .wallet(&prepared.wallet_id)?
            .unlock_with_credential(&credential.credential_id, &key)?;
        let capability = Zeroizing::new(random_32());
        let aad = cross_surface_aad(prepared, "handoff")?.canonical_bytes()?;
        let encrypted_capability = seal_to_recipient(
            &pair.pairing.destination_hpke_public_key,
            CROSS_HANDOFF_INFO,
            &aad,
            &*capability,
        )?;
        let handoff = CrossSurfaceHandoff {
            pairing_id: request.pairing_id,
            encrypted_capability,
            expires_at_ms: pair.pairing.expires_at_ms.clone(),
        };
        pair.source_credential_id = Some(credential.credential_id.clone());
        pair.source_sign_count = Some(verified.sign_count);
        pair.unlocked = Some(unlocked);
        pair.capability = Some(capability);
        pair.handoff = Some(handoff.clone());
        pair.source_completion_digest = Some(request_digest);
        Ok(handoff)
    }

    pub fn cross_surface_complete_destination(
        &self,
        request: CrossSurfaceCompleteDestinationRequest,
        now_ms: u64,
    ) -> Result<CustodyResult, ProtocolError> {
        let pairing_id = request.pairing_id.clone();
        let result = self.cross_surface_complete_destination_inner(request, now_ms);
        if result.is_err() {
            let mut pairs = self.cross_surface.lock();
            let terminal = pairs.get(&pairing_id).is_some_and(|pair| {
                // Optional secrets are absent both before their stage begins
                // and after one-shot consumption. Only the latter is terminal.
                let source_completed = pair.source_completion_digest.is_some();
                pair.attempts >= 5
                    || pair.pairing.expires_at_ms.get() <= now_ms
                    || (pair.prepared.is_some() && pair.destination_recipient.is_none())
                    || (source_completed && pair.unlocked.is_none())
                    || pair.prepared.as_ref().is_some_and(|prepared| {
                        self.require_surface(&prepared.source_surface, false)
                            .is_err()
                            || self
                                .require_surface(&pair.pairing.destination_surface, true)
                                .is_err()
                            || self.authority_generation(Some(&prepared.wallet_id))
                                != prepared.credential_authority_generation.get()
                            || (source_completed
                                && pair.source_credential_id.as_ref().is_none_or(|id| {
                                    self.bound_credential(id, &prepared.wallet_id).is_err()
                                }))
                    })
            });
            if terminal {
                pairs.remove(&pairing_id);
            }
        }
        result
    }

    fn cross_surface_complete_destination_inner(
        &self,
        request: CrossSurfaceCompleteDestinationRequest,
        now_ms: u64,
    ) -> Result<CustodyResult, ProtocolError> {
        use subtle::ConstantTimeEq as _;
        let _guard = self.custody_completion_barrier.lock();
        let mut pairs = self.cross_surface.lock();
        pairs.retain(|_, pair| pair.pairing.expires_at_ms.get() > now_ms && pair.attempts < 5);
        let pair = pairs.get_mut(&request.pairing_id).ok_or_else(replay)?;
        if pair.pairing.operation_id != request.operation_id {
            return Err(operation_conflict());
        }
        if let Some(result) = self.engine.custody_receipt(&pair.pairing.operation_id)? {
            return Ok(result);
        }
        pair.attempts += 1;
        let prepared = pair.prepared.as_ref().ok_or_else(replay)?;
        self.require_surface(&prepared.source_surface, false)?;
        let destination = self.require_surface(&pair.pairing.destination_surface, true)?;
        let source_id = pair.source_credential_id.as_ref().ok_or_else(replay)?;
        let current_source = self.bound_credential(source_id, &prepared.wallet_id)?;
        if current_source.credential.surface != prepared.source_surface {
            return Err(replay());
        }
        let capability = pair.capability.as_ref().ok_or_else(replay)?;
        if request.capability.decode().len() != 32
            || request
                .capability
                .decode()
                .ct_eq(&capability[..])
                .unwrap_u8()
                != 1
        {
            return Err(protocol(
                ProtocolErrorCode::UnauthenticatedPeer,
                "destination handoff capability is invalid",
            ));
        }
        if self.authority_generation(Some(&prepared.wallet_id))
            != prepared.credential_authority_generation.get()
        {
            return Err(replay());
        }
        let challenges = &prepared.destination_challenges;
        let mut credential = verify_webauthn_attestation_for_origin(
            &request.attestation,
            &challenges[0].canonical_bytes()?,
            prepared.destination_user_handle.clone(),
            prepared.destination_prf_salt.clone(),
            &self.verification_origin(&destination)?,
            destination.identity.rp_id.as_str(),
        )?;
        credential.surface = pair.pairing.destination_surface.clone();
        let verified = verify_webauthn_assertion_for_origin(
            &request.prf_assertion,
            &credential,
            &challenges[1].canonical_bytes()?,
            true,
            &self.verification_origin(&destination)?,
            destination.identity.rp_id.as_str(),
        )?;
        credential.sign_count = DecimalU64::new(u64::from(verified.sign_count));
        let aad = cross_surface_aad(prepared, "destination_prf")?.canonical_bytes()?;
        let prf = pair.destination_recipient.take().ok_or_else(replay)?.open(
            &request.encrypted_new_prf,
            CROSS_DESTINATION_INFO,
            &aad,
        )?;
        if prf.expose_to_backend().len() != 32 {
            return Err(protocol(
                ProtocolErrorCode::BackendInvalidRequest,
                "destination credential PRF must be 32 bytes",
            ));
        }
        let key = credential_wrap_key(&prf, &prepared.wallet_id, &credential.credential_id)?;
        let unlocked = pair.unlocked.take().ok_or_else(replay)?;
        let wallet = self.wallet(&prepared.wallet_id)?;
        let before = self.custody_snapshot();
        let result = (|| {
            wallet.add_credential(&unlocked, credential.credential_id.clone(), &key)?;
            self.register_existing_credential(prepared.wallet_id.clone(), credential)?;
            if let (Some(id), Some(counter)) = (&pair.source_credential_id, pair.source_sign_count)
            {
                self.advance_counter(id, counter);
            }
            let receipt_digest = canonical_digest(&CustodyReceiptPreimage {
                ceremony_id: &pair.pairing.pairing_id,
                ceremony_kind: CeremonyKind::CredentialAdd,
                operation_id: &pair.pairing.operation_id,
                public_binding_digest: &pair.pairing.exact_terms_digest,
                completed_at_ms: now_ms,
            })?;
            let credential_summaries = self
                .credentials
                .lock()
                .values()
                .filter(|bound| bound.wallet_id == prepared.wallet_id)
                .map(|bound| CredentialSummary {
                    credential_id: bound.credential.credential_id.clone(),
                    surface: Some(bound.credential.surface.clone()),
                    rp_id: bound.credential.rp_id.clone(),
                    active: true,
                })
                .collect();
            let mut result = CustodyResult {
                surface: Some(pair.pairing.destination_surface.clone()),
                credential_authority_generation: Some(
                    prepared.credential_authority_generation.clone(),
                ),
                ceremony_kind: CeremonyKind::CredentialAdd,
                custody_operation_id: pair.pairing.operation_id.clone(),
                public_status: CeremonyState::Succeeded,
                wallet_id: Some(prepared.wallet_id.clone()),
                public_key_refs: Vec::new(),
                credential_summaries,
                initial_policy: None,
                receipt_digest,
                encrypted_browser_result: None,
                signer_key_id: self.signer_key_id.clone(),
                signer_signature: Base64UrlBytes::from_bytes(&[]),
            };
            result.signer_signature = self.sign_receipt(&result.unsigned_canonical_bytes()?);
            let after = self.custody_snapshot();
            let status = CeremonyPublicStatus {
                ceremony_id: pair.pairing.pairing_id.clone(),
                ceremony_kind: CeremonyKind::CredentialAdd,
                operation_id: pair.pairing.operation_id.clone(),
                state: CeremonyState::Succeeded,
                expires_at_ms: pair.pairing.expires_at_ms.clone(),
                ceremony_url: None,
                receipt_digest: Some(result.receipt_digest.clone()),
            };
            self.engine
                .commit_custody_snapshot_with_effect(CustodySnapshotCommit {
                    result: &result,
                    wallets: &after.0,
                    credentials: &after.1,
                    committed_at_ms: now_ms,
                    status: &status,
                    committed_allocations: &[],
                    effect: CeremonyDatabaseEffect::None,
                })?;
            Ok::<_, ProtocolError>(result)
        })();
        if result.is_err() {
            self.restore_custody_snapshot(before)?;
        }
        if result.is_ok() {
            pair.capability = None;
            pair.handoff = None;
        } else if pair.destination_recipient.is_none() || pair.unlocked.is_none() {
            pairs.remove(&request.pairing_id);
        }
        result
    }

    /// Record that the paired destination already holds one of the wallet's
    /// passkeys on its surface, so WebAuthn refused to create another.
    ///
    /// Only the authorized destination tab holds the handoff capability, so it
    /// alone can end the pairing this way. Nothing is enrolled: the unlocked
    /// wallet material is dropped with the pairing and the durable outcome is
    /// the terminal `ALREADY_REGISTERED` status. A retry after that commit
    /// answers with the same status.
    pub fn cross_surface_already_registered(
        &self,
        request: CrossSurfaceAlreadyRegisteredRequest,
        now_ms: u64,
    ) -> Result<CeremonyPublicStatus, ProtocolError> {
        use subtle::ConstantTimeEq as _;
        let _guard = self.custody_completion_barrier.lock();
        let mut pairs = self.cross_surface.lock();
        let Some(pair) = pairs.get(&request.pairing_id) else {
            return match self.engine.ceremony_public_status(&request.operation_id)? {
                Some(status)
                    if status.state == CeremonyState::AlreadyRegistered
                        && status.ceremony_id == request.pairing_id =>
                {
                    Ok(status)
                }
                _ => Err(replay()),
            };
        };
        if pair.pairing.operation_id != request.operation_id {
            return Err(operation_conflict());
        }
        if now_ms >= pair.pairing.expires_at_ms.get() {
            return Err(replay());
        }
        if self
            .engine
            .custody_receipt(&request.operation_id)?
            .is_some()
        {
            return Err(committed_conflict());
        }
        let prepared = pair.prepared.as_ref().ok_or_else(replay)?;
        if prepared.destination_existing_credentials.is_empty() {
            return Err(protocol(
                ProtocolErrorCode::OperationIdConflict,
                "the destination surface has no existing wallet passkey to match",
            ));
        }
        let capability = pair.capability.as_ref().ok_or_else(replay)?;
        if request.capability.decode().len() != 32
            || request
                .capability
                .decode()
                .ct_eq(&capability[..])
                .unwrap_u8()
                != 1
        {
            return Err(protocol(
                ProtocolErrorCode::UnauthenticatedPeer,
                "destination handoff capability is invalid",
            ));
        }
        let status = CeremonyPublicStatus {
            ceremony_id: pair.pairing.pairing_id.clone(),
            ceremony_kind: CeremonyKind::CredentialAdd,
            operation_id: pair.pairing.operation_id.clone(),
            state: CeremonyState::AlreadyRegistered,
            expires_at_ms: pair.pairing.expires_at_ms.clone(),
            ceremony_url: None,
            receipt_digest: None,
        };
        self.engine.persist_ceremony_public_status(&status)?;
        pairs.remove(&request.pairing_id);
        Ok(status)
    }

    pub fn expire_cross_surface_pairs(&self, now_ms: u64) {
        self.cross_surface
            .lock()
            .retain(|_, pair| pair.pairing.expires_at_ms.get() > now_ms && pair.attempts < 5);
    }

    pub fn clear_cross_surface_pairs(&self) {
        self.cross_surface.lock().clear();
    }

    /// Broker reports externally observed readiness over the authenticated
    /// Broker-to-Signer edge. It cannot create an origin or change desired mode.
    pub fn report_effective(
        &self,
        report: SurfaceEffectiveReport,
    ) -> Result<SurfaceStatus, ProtocolError> {
        let _guard = self.custody_completion_barrier.lock();
        let persisted = self.engine.load_surface_status()?;
        let current = persisted.clone().unwrap_or_else(default_surface_status);
        if report.desired_revision != current.desired_revision {
            return Err(operation_conflict());
        }
        let mut next = current.clone();
        let remote_id = Token::new("remote")?;
        let remote = next
            .surfaces
            .iter_mut()
            .find(|descriptor| descriptor.identity.surface_id == remote_id);
        match current.desired_mode {
            ExposureMode::RemoteEnabled => {
                if report.remote_closed || !report.remote_tls_ready || !report.remote_routing_ready
                {
                    if let Some(descriptor) = remote
                        && descriptor.lifecycle != SurfaceLifecycle::Disabled
                    {
                        descriptor.lifecycle = SurfaceLifecycle::Disabled;
                        descriptor.lifecycle_revision =
                            DecimalU64::new(descriptor.lifecycle_revision.get() + 1);
                    }
                    next.effective_mode = ExposureMode::LocalhostOnly;
                } else {
                    let descriptor = remote.ok_or_else(|| {
                        protocol(
                            ProtocolErrorCode::ServiceUnavailable,
                            "remote surface is not provisioned",
                        )
                    })?;
                    if descriptor.lifecycle == SurfaceLifecycle::Tombstoned {
                        return Err(protocol(
                            ProtocolErrorCode::UnauthenticatedPeer,
                            "remote surface is retired",
                        ));
                    }
                    if descriptor.lifecycle != SurfaceLifecycle::Active {
                        descriptor.lifecycle = SurfaceLifecycle::Active;
                        descriptor.lifecycle_revision =
                            DecimalU64::new(descriptor.lifecycle_revision.get() + 1);
                    }
                    next.effective_mode = ExposureMode::RemoteEnabled;
                }
            }
            ExposureMode::LocalhostOnly => {
                if !report.remote_closed {
                    return Err(protocol(
                        ProtocolErrorCode::ServiceUnavailable,
                        "remote listener and tunnel closure is not acknowledged",
                    ));
                }
                if let Some(descriptor) = remote {
                    descriptor.lifecycle = SurfaceLifecycle::Disabled;
                    if current.effective_mode != ExposureMode::LocalhostOnly {
                        descriptor.lifecycle_revision =
                            DecimalU64::new(descriptor.lifecycle_revision.get() + 1);
                    }
                }
                next.effective_mode = ExposureMode::LocalhostOnly;
            }
        }
        next.effective_revision = next.desired_revision.clone();
        next.remote_tls_ready = report.remote_tls_ready;
        next.remote_routing_ready = report.remote_routing_ready;
        if next != current {
            self.engine
                .commit_surface_status(persisted.as_ref(), &next, "surface.effective")?;
        }
        Ok(next)
    }

    /// Called only after local administrator authentication. The local guard
    /// and the custody completion lock serialize wallet-set/credential changes
    /// with the remote disable preflight.
    pub fn set_exposure_mode(&self, mode: ExposureMode) -> Result<SurfaceStatus, ProtocolError> {
        let _guard = self.custody_completion_barrier.lock();
        let persisted = self.engine.load_surface_status()?;
        let current = persisted.clone().unwrap_or_else(default_surface_status);
        if current.desired_mode == mode {
            return Ok(current);
        }
        let mut next = current.clone();
        match mode {
            ExposureMode::LocalhostOnly => {
                let local = bloom_signer_api::legacy_local_surface();
                let credentials = self.credentials.lock();
                let blocked = self
                    .engine
                    .active_wallet_ids()?
                    .into_iter()
                    .filter(|wallet_id| {
                        !credentials.values().any(|bound| {
                            &bound.wallet_id == wallet_id && bound.credential.surface == local
                        })
                    })
                    .map(|wallet_id| wallet_id.to_string())
                    .collect::<Vec<_>>();
                if !blocked.is_empty() {
                    return Err(protocol(
                        ProtocolErrorCode::ApprovalRearmRequired,
                        format!(
                            "enroll local credentials before disabling remote access: {}",
                            blocked.join(", ")
                        ),
                    ));
                }
                if let Some(remote) = next
                    .surfaces
                    .iter_mut()
                    .find(|surface| surface.identity.surface_id.as_str() == "remote")
                {
                    remote.lifecycle = SurfaceLifecycle::Disabled;
                    remote.lifecycle_revision =
                        DecimalU64::new(remote.lifecycle_revision.get() + 1);
                }
            }
            ExposureMode::RemoteEnabled => {
                if !next.surfaces.iter().any(|surface| {
                    surface.identity.surface_id.as_str() == "remote"
                        && surface.lifecycle != SurfaceLifecycle::Tombstoned
                }) {
                    return Err(protocol(
                        ProtocolErrorCode::ServiceUnavailable,
                        "relay assignment and remote surface are not provisioned",
                    ));
                }
            }
        }
        next.desired_mode = mode;
        next.desired_revision = DecimalU64::new(current.desired_revision.get() + 1);
        next.remote_tls_ready = false;
        next.remote_routing_ready = false;
        self.engine
            .commit_surface_status(persisted.as_ref(), &next, "surface.desired")?;
        Ok(next)
    }

    fn require_surface(
        &self,
        reference: &SurfaceRef,
        enrollment: bool,
    ) -> Result<SurfaceDescriptor, ProtocolError> {
        let surfaces = self.surface_status()?;
        let descriptor = surfaces
            .surfaces
            .iter()
            .find(|descriptor| descriptor.identity.surface_id == reference.surface_id)
            .ok_or_else(|| {
                protocol(
                    ProtocolErrorCode::UnauthenticatedPeer,
                    "ceremony surface is not installed",
                )
            })?;
        if descriptor.reference() != *reference
            || !matches!(descriptor.lifecycle, SurfaceLifecycle::Active)
                && (enrollment || descriptor.lifecycle != SurfaceLifecycle::AuthenticationOnly)
        {
            return Err(protocol(
                ProtocolErrorCode::UnauthenticatedPeer,
                "ceremony surface is ineligible",
            ));
        }
        Ok(descriptor.clone())
    }

    /// Sets how long newly minted ceremonies stay open, up to
    /// [`MAXIMUM_CEREMONY_TTL_MS`].
    ///
    /// Custody ceremonies are minted from this window alone. An approval
    /// ceremony is minted from `min(now + window, terms expiry)`, so it never
    /// outlives the authority it activates — but a window longer than the
    /// default does lengthen approval ceremonies whose terms outlast the
    /// default, up to those terms.
    pub fn with_ceremony_ttl_ms(mut self, ttl_ms: u64) -> Result<Self, ProtocolError> {
        if ttl_ms == 0 || ttl_ms > MAXIMUM_CEREMONY_TTL_MS {
            return Err(protocol(
                ProtocolErrorCode::MalformedFrame,
                format!(
                    "ceremony_ttl_ms must be between 1 and {MAXIMUM_CEREMONY_TTL_MS} milliseconds"
                ),
            ));
        }
        self.ceremony_ttl_ms = ttl_ms;
        Ok(self)
    }

    pub fn register_existing_credential(
        &self,
        wallet_id: Token,
        credential: WebAuthnCredential,
    ) -> Result<(), ProtocolError> {
        let surface = self.require_surface(&credential.surface, false)?;
        if surface.identity.rp_id != credential.rp_id {
            return Err(protocol(
                ProtocolErrorCode::UnauthenticatedPeer,
                "credential RP does not match its Signer-owned surface",
            ));
        }
        let key = credential.credential_id.encoded().to_owned();
        let mut credentials = self.credentials.lock();
        if credentials.contains_key(&key) {
            return Err(protocol(
                ProtocolErrorCode::OperationIdConflict,
                "credential ID is already registered",
            ));
        }
        credentials.insert(
            key,
            BoundCredential {
                wallet_id,
                credential,
            },
        );
        Ok(())
    }

    pub fn prepare_approval(
        &self,
        request: CeremonyPrepareRequest,
        now_ms: u64,
    ) -> Result<PreparedApprovalCeremony, ProtocolError> {
        self.require_surface(&request.surface, false)?;
        request.terms.validate()?;
        self.engine
            .validate_petal_scope_for_approval(&request.terms, now_ms)?;
        if request.terms.approval_digest()? != request.terms.approval_id()? {
            return Err(protocol(
                ProtocolErrorCode::SelectorMismatch,
                "approval digest construction is inconsistent",
            ));
        }
        if !self
            .engine
            .backend_registry()
            .key_is_registered(&request.terms.key_ref)?
        {
            return Err(protocol(
                ProtocolErrorCode::KeyrefMismatch,
                "approval key is not registered",
            ));
        }
        let capabilities = self
            .engine
            .backend_registry()
            .get(
                &request.terms.key_ref.backend,
                &request.terms.key_ref.backend_instance,
            )?
            .capabilities();
        if request.terms.allowed_crypto_suites.is_empty()
            || request
                .terms
                .allowed_crypto_suites
                .iter()
                .any(|suite| !capabilities.supported_crypto_suites.contains(suite))
        {
            return Err(protocol(
                ProtocolErrorCode::SuiteNotAllowed,
                "approval contains a suite unsupported by the exact backend",
            ));
        }
        if let Some(bloom_signer_api::DerivationRef::Bip39Multicurve { profile, .. }) =
            &request.terms.key_ref.derivation
        {
            if request
                .terms
                .allowed_crypto_suites
                .iter()
                .any(|suite| !profile.allowed_crypto_suites().contains(suite))
            {
                return Err(protocol(
                    ProtocolErrorCode::SuiteNotAllowed,
                    "approval contains a suite unsupported by the key's derivation profile",
                ));
            }
        }
        let request_digest = canonical_digest(&request)?;
        if let Some(existing) = self.pending.lock().get(&request.activation_operation_id) {
            if existing.request_digest != request_digest {
                tracing::warn!(
                    event = "signer.ceremony_retry_conflict",
                    operation_id = request.activation_operation_id.as_str(),
                    ceremony_kind = "sealed_approval",
                    "Signer rejected a conflicting ceremony retry"
                );
                return Err(operation_conflict());
            }
            if let PendingContribution::Approval(contribution) = &existing.contribution {
                tracing::info!(
                    event = "signer.ceremony_recovered",
                    operation_id = request.activation_operation_id.as_str(),
                    ceremony_kind = "sealed_approval",
                    outcome = "pending_retry",
                    "Signer recovered a pending ceremony"
                );
                return Ok(PreparedApprovalCeremony {
                    contribution: contribution.clone(),
                    challenges: existing.challenges.clone(),
                    webauthn_options: self
                        .options_for_approval(&request.terms.wallet_id, &request.surface),
                });
            }
            return Err(kind_mismatch());
        }
        self.require_unopened_operation_id(&request.activation_operation_id)?;
        self.require_no_live_wallet_session(&request.terms.wallet_id)?;

        let ceremony_id = random_digest();
        let signer_nonce = random_digest();
        let recipient = (!matches!(
            &request.terms.activation_mode,
            ActivationMode::BackendManaged
        ))
        .then(HpkeRecipient::generate);
        let mut contribution = SignerCeremonyContribution {
            surface: request.surface.clone(),
            credential_authority_generation: DecimalU64::new(
                self.authority_generation(Some(&request.terms.wallet_id)),
            ),
            ceremony_id: ceremony_id.clone(),
            signer_nonce: signer_nonce.clone(),
            approval_digest: request.terms.approval_digest()?,
            review_manifest_digest: request.review_manifest_digest.clone(),
            key_ref: request.terms.key_ref.clone(),
            allowed_crypto_suites: request.terms.allowed_crypto_suites.clone(),
            activation_mode: request.terms.activation_mode.clone(),
            wallet_revocation_epoch: request.terms.wallet_revocation_epoch.clone(),
            required_user_verification: true,
            ephemeral_encryption_public_key: recipient
                .as_ref()
                .map(|recipient| recipient.public_key().clone()),
            // A browser ceremony cannot outlive the authority it activates.
            // In particular, Solana exact-message approvals are bounded by the
            // recent blockhash lifetime, which is normally much shorter than
            // the configured browser ceremony window.
            expires_at_ms: DecimalU64::new(
                now_ms
                    .saturating_add(self.ceremony_ttl_ms)
                    .min(request.terms.expires_at_ms.get()),
            ),
            signer_key_id: self.signer_key_id.clone(),
            signer_signature: Base64UrlBytes::from_bytes(&[]),
        };
        contribution.signer_signature =
            self.sign_contribution(&contribution.unsigned_canonical_bytes()?);
        let challenge = CeremonyChallenge {
            surface: request.surface.clone(),
            schema: Token::new("bloom.ceremony.challenge.v1")?,
            ceremony_id,
            ceremony_kind: CeremonyKind::SealedApproval,
            operation_id: request.activation_operation_id.clone(),
            signer_nonce,
            review_manifest_digest: request.review_manifest_digest.clone(),
            signer_contribution_digest: contribution.digest()?,
            exact_terms_digest: request.terms.approval_digest()?,
            phase: CeremonyPhase::Approve,
        };
        let prepared = PreparedApprovalCeremony {
            contribution: contribution.clone(),
            challenges: vec![challenge.clone()],
            webauthn_options: self.options_for_approval(&request.terms.wallet_id, &request.surface),
        };
        self.pending.lock().insert(
            request.activation_operation_id.clone(),
            PendingCeremony {
                request_digest,
                request: PendingRequest::Approval(Box::new(request)),
                contribution: PendingContribution::Approval(contribution),
                challenges: vec![challenge],
                hpke_recipient: recipient,
                registration: None,
                credential_creation: None,
                legacy_migration: None,
                private_recovery_generation: None,
            },
        );
        tracing::info!(
            event = "signer.ceremony_prepared",
            operation_id = prepared.challenges[0].operation_id.as_str(),
            ceremony_kind = "sealed_approval",
            "Signer prepared a ceremony"
        );
        Ok(prepared)
    }

    pub fn prepare_custody(
        &self,
        request: CustodyPrepareRequest,
        now_ms: u64,
    ) -> Result<PreparedCustodyCeremony, ProtocolError> {
        self.require_surface(
            &request.surface,
            matches!(
                request.ceremony_kind,
                CeremonyKind::WalletRegistration
                    | CeremonyKind::WalletImport
                    | CeremonyKind::WalletRecovery
                    | CeremonyKind::CredentialAdd
                    | CeremonyKind::CredentialReplace
            ),
        )?;
        if matches!(
            request.ceremony_kind,
            CeremonyKind::SealedApproval
                | CeremonyKind::CardAdd
                | CeremonyKind::CardDelete
                | CeremonyKind::CardCheckout
        ) {
            return Err(kind_mismatch());
        }
        if request.browser_output_recipient_key.is_some() {
            return Err(protocol(
                ProtocolErrorCode::BackendInvalidRequest,
                "Browser output recipient keys are bound from the authenticated browser session",
            ));
        }
        request.validate_wallet_creation_binding()?;
        request.validate_legacy_passkey_migration_binding()?;
        request.validate_petal_key_scope_binding()?;
        self.validate_seed_profile_and_allocation(&request)?;
        if let Some(scope) = &request.petal_key_scope {
            self.engine
                .require_enrolled_parent_key(&scope.wallet_id, &scope.parent_key_ref)?;
        }
        let request_digest = canonical_digest(&request)?;
        if let Some(existing) = self.pending.lock().get(&request.custody_operation_id) {
            if existing.request_digest != request_digest {
                tracing::warn!(
                    event = "signer.ceremony_retry_conflict",
                    operation_id = request.custody_operation_id.as_str(),
                    ceremony_kind = ceremony_kind_name(request.ceremony_kind),
                    "Signer rejected a conflicting ceremony retry"
                );
                return Err(operation_conflict());
            }
            if let PendingContribution::Custody(contribution) = &existing.contribution {
                tracing::info!(
                    event = "signer.ceremony_recovered",
                    operation_id = request.custody_operation_id.as_str(),
                    ceremony_kind = ceremony_kind_name(request.ceremony_kind),
                    outcome = "pending_retry",
                    "Signer recovered a pending ceremony"
                );
                return Ok(PreparedCustodyCeremony {
                    contribution: contribution.clone(),
                    challenges: existing.challenges.clone(),
                    webauthn_options: self.options_for_pending(existing),
                    verification_credentials: self.verification_credentials_for_pending(existing),
                });
            }
            return Err(kind_mismatch());
        }
        self.require_unopened_operation_id(&request.custody_operation_id)?;
        if let Some(wallet_id) = &request.wallet_id
            && request.ceremony_kind != CeremonyKind::WalletRecovery
        {
            self.require_no_live_wallet_session(wallet_id)?;
        }

        let ceremony_id = random_digest();
        let signer_nonce = random_digest();
        let recipient = HpkeRecipient::generate();
        let legacy_migration =
            if request.expected_input_class.as_str() == LEGACY_PASSKEY_INPUT_CLASS {
                if request.ceremony_kind != CeremonyKind::WalletImport {
                    return Err(kind_mismatch());
                }
                let store = self.legacy_migrations.as_ref().ok_or_else(|| {
                    protocol(
                        ProtocolErrorCode::ServiceUnavailable,
                        "legacy passkey migration staging is unavailable",
                    )
                })?;
                let prepared = store.load(&request.custody_operation_id)?;
                if prepared.receipt.exact_terms_digest != request.exact_terms_digest
                    || request.legacy_passkey_migration.as_ref()
                        != Some(&prepared.receipt.public_terms()?)
                {
                    return Err(operation_conflict());
                }
                self.require_no_live_wallet_session(&prepared.receipt.wallet_name)?;
                if self
                    .wallets
                    .lock()
                    .contains_key(&prepared.receipt.wallet_name)
                    || self
                        .credentials
                        .lock()
                        .contains_key(prepared.credential.credential_id.encoded())
                {
                    return Err(protocol(
                        ProtocolErrorCode::OperationIdConflict,
                        "legacy wallet or passkey credential is already enrolled",
                    ));
                }
                Some(prepared)
            } else {
                None
            };
        let registration = if matches!(
            request.ceremony_kind,
            CeremonyKind::WalletRegistration | CeremonyKind::WalletImport
        ) {
            if request.key_ref.is_some() {
                return Err(protocol(
                    ProtocolErrorCode::KeyrefMismatch,
                    "registration and wallet import derive their root KeyRef inside Signer",
                ));
            }
            let wallet_id = legacy_migration
                .as_ref()
                .map(|legacy| legacy.receipt.wallet_name.clone())
                .or_else(|| request.wallet_id.clone())
                .ok_or_else(|| {
                    protocol(
                        ProtocolErrorCode::MalformedFrame,
                        "registration and wallet import require an authoritative wallet ID",
                    )
                })?;
            self.require_no_live_wallet_session(&wallet_id)?;
            if self.wallets.lock().contains_key(&wallet_id) {
                return Err(protocol(
                    ProtocolErrorCode::OperationIdConflict,
                    "wallet ID is already enrolled",
                ));
            }
            Some(RegistrationSecrets::generate(wallet_id)?)
        } else {
            None
        };
        let mut registration = registration;
        if let (Some(registration), Some(legacy)) =
            (registration.as_mut(), legacy_migration.as_ref())
        {
            registration.user_handle = legacy.credential.user_handle.clone();
            registration.prf_salt = legacy.credential.prf_salt.clone();
        }
        let credential_creation = if matches!(
            request.ceremony_kind,
            CeremonyKind::CredentialAdd
                | CeremonyKind::CredentialReplace
                | CeremonyKind::WalletRecovery
        ) {
            Some(self.new_credential_creation(
                if request.ceremony_kind == CeremonyKind::WalletRecovery {
                    None
                } else {
                    request.wallet_id.as_ref()
                },
                &request.surface,
            ))
        } else {
            None
        };
        let effective_wallet_id = registration
            .as_ref()
            .map(|registration| registration.wallet_id.clone())
            .or_else(|| request.wallet_id.clone());
        let private_generation = self.authority_generation(effective_wallet_id.as_ref());
        let mut contribution = CustodySignerContribution {
            surface: request.surface.clone(),
            credential_authority_generation: DecimalU64::new(
                if request.ceremony_kind == CeremonyKind::WalletRecovery {
                    0
                } else {
                    private_generation
                },
            ),
            ceremony_id: ceremony_id.clone(),
            ceremony_kind: request.ceremony_kind,
            custody_operation_id: request.custody_operation_id.clone(),
            signer_nonce: signer_nonce.clone(),
            review_manifest_digest: request.exact_terms_digest.clone(),
            wallet_id: effective_wallet_id,
            key_ref: request.key_ref.clone(),
            expected_input_class: request.expected_input_class.clone(),
            required_user_verification: true,
            hpke_recipient_key: recipient.public_key().clone(),
            browser_output_recipient_key: request.browser_output_recipient_key.clone(),
            petal_key_scope: request.petal_key_scope.clone(),
            wallet_seed_profile: request.wallet_seed_profile,
            expires_at_ms: DecimalU64::new(now_ms.saturating_add(self.ceremony_ttl_ms)),
            signer_key_id: self.signer_key_id.clone(),
            signer_signature: Base64UrlBytes::from_bytes(&[]),
        };
        contribution.signer_signature =
            self.sign_contribution(&contribution.unsigned_canonical_bytes()?);
        let phases = required_phases(request.ceremony_kind, legacy_migration.is_some());
        let challenges = phases
            .into_iter()
            .map(|phase| CeremonyChallenge {
                surface: request.surface.clone(),
                schema: Token::new("bloom.ceremony.challenge.v1").expect("static protocol token"),
                ceremony_id: ceremony_id.clone(),
                ceremony_kind: request.ceremony_kind,
                operation_id: request.custody_operation_id.clone(),
                signer_nonce: signer_nonce.clone(),
                review_manifest_digest: request.exact_terms_digest.clone(),
                signer_contribution_digest: contribution
                    .digest()
                    .expect("serializable contribution"),
                exact_terms_digest: request.exact_terms_digest.clone(),
                phase,
            })
            .collect::<Vec<_>>();
        let webauthn_options = legacy_migration
            .as_ref()
            .map(|legacy| CeremonyWebAuthnOptions {
                allowed_credentials: vec![CredentialPrfInput {
                    credential_id: legacy.credential.credential_id.clone(),
                    prf_salt: legacy.credential.prf_salt.clone(),
                }],
                registration_user_handle: None,
                registration_prf_salt: None,
            })
            .or_else(|| {
                registration
                    .as_ref()
                    .map(|registration| CeremonyWebAuthnOptions {
                        allowed_credentials: Vec::new(),
                        registration_user_handle: Some(registration.user_handle.clone()),
                        registration_prf_salt: Some(registration.prf_salt.clone()),
                    })
            })
            .or_else(|| {
                credential_creation.as_ref().map(|creation| {
                    let mut options = if request.ceremony_kind == CeremonyKind::WalletRecovery {
                        CeremonyWebAuthnOptions {
                            allowed_credentials: Vec::new(),
                            registration_user_handle: None,
                            registration_prf_salt: None,
                        }
                    } else {
                        self.options_for_wallet(request.wallet_id.as_ref(), &request.surface)
                    };
                    options.registration_user_handle = Some(creation.user_handle.clone());
                    options.registration_prf_salt = Some(creation.prf_salt.clone());
                    options
                })
            })
            .unwrap_or_else(|| {
                self.options_for_wallet(request.wallet_id.as_ref(), &request.surface)
            });
        let verification_credentials = legacy_migration
            .as_ref()
            .map(|legacy| vec![legacy.credential.clone()])
            .unwrap_or_else(|| {
                contribution
                    .wallet_id
                    .as_ref()
                    .map(|wallet_id| {
                        webauthn_options
                            .allowed_credentials
                            .iter()
                            .filter_map(|allowed| {
                                self.credential(wallet_id, &allowed.credential_id).ok()
                            })
                            .collect()
                    })
                    .unwrap_or_default()
            });
        let prepared = PreparedCustodyCeremony {
            contribution: contribution.clone(),
            challenges: challenges.clone(),
            webauthn_options,
            verification_credentials,
        };
        self.pending.lock().insert(
            request.custody_operation_id.clone(),
            PendingCeremony {
                request_digest,
                request: PendingRequest::Custody(Box::new(request)),
                contribution: PendingContribution::Custody(contribution),
                challenges,
                hpke_recipient: Some(recipient),
                registration,
                credential_creation,
                legacy_migration,
                private_recovery_generation: (prepared.contribution.ceremony_kind
                    == CeremonyKind::WalletRecovery)
                    .then_some(private_generation),
            },
        );
        tracing::info!(
            event = "signer.ceremony_prepared",
            operation_id = prepared.contribution.custody_operation_id.as_str(),
            ceremony_kind = ceremony_kind_name(prepared.contribution.ceremony_kind),
            "Signer prepared a ceremony"
        );
        Ok(prepared)
    }

    pub fn prepare_policy_update(
        &self,
        request: PolicyUpdateCeremonyPrepareRequest,
        now_ms: u64,
    ) -> Result<PreparedCustodyCeremony, ProtocolError> {
        self.engine.validate_policy_ceremony_prepare(&request)?;
        let request_digest = canonical_digest(&request)?;
        if let Some(existing) = self.pending.lock().get(&request.update.operation_id) {
            if existing.request_digest != request_digest {
                return Err(operation_conflict());
            }
            if let (PendingRequest::PolicyUpdate(_), PendingContribution::Custody(contribution)) =
                (&existing.request, &existing.contribution)
            {
                return Ok(PreparedCustodyCeremony {
                    contribution: contribution.clone(),
                    challenges: existing.challenges.clone(),
                    webauthn_options: self.options_for_pending(existing),
                    verification_credentials: self.verification_credentials_for_pending(existing),
                });
            }
            return Err(kind_mismatch());
        }
        self.prepare_custody(request.custody.clone(), now_ms)?;
        let mut pending = self.pending.lock();
        let entry = pending
            .get_mut(&request.update.operation_id)
            .ok_or_else(replay)?;
        entry.request_digest = request_digest;
        entry.request = PendingRequest::PolicyUpdate(Box::new(request));
        let review_manifest_digest = match &entry.request {
            PendingRequest::PolicyUpdate(policy) => policy
                .broker_validation_receipt
                .review_manifest_digest
                .clone(),
            _ => return Err(kind_mismatch()),
        };
        let contribution = match &mut entry.contribution {
            PendingContribution::Custody(contribution) => contribution,
            _ => return Err(kind_mismatch()),
        };
        contribution.review_manifest_digest = review_manifest_digest;
        contribution.signer_signature = Base64UrlBytes::from_bytes(&[]);
        contribution.signer_signature =
            self.sign_contribution(&contribution.unsigned_canonical_bytes()?);
        let contribution_digest = contribution.digest()?;
        for challenge in &mut entry.challenges {
            challenge.review_manifest_digest = contribution.review_manifest_digest.clone();
            challenge.signer_contribution_digest = contribution_digest.clone();
        }
        Ok(PreparedCustodyCeremony {
            contribution: contribution.clone(),
            challenges: entry.challenges.clone(),
            webauthn_options: self.options_for_pending(entry),
            verification_credentials: self.verification_credentials_for_pending(entry),
        })
    }

    pub fn bind_custody_output_recipient(
        &self,
        operation_id: &OperationId,
        recipient_key: Base64UrlBytes,
        now_ms: u64,
    ) -> Result<PreparedCustodyCeremony, ProtocolError> {
        if recipient_key.decode().len() != 32 {
            return Err(protocol(
                ProtocolErrorCode::BackendInvalidRequest,
                "Browser HPKE recipient key must contain 32 bytes",
            ));
        }
        seal_to_recipient(
            &recipient_key,
            CUSTODY_OUTPUT_INFO,
            b"bloom-output-recipient-validation/v1",
            b"",
        )?;
        let mut pending_map = self.pending.lock();
        let pending = pending_map.get_mut(operation_id).ok_or_else(replay)?;
        let (request, contribution) = match (&mut pending.request, &mut pending.contribution) {
            (PendingRequest::Custody(request), PendingContribution::Custody(contribution)) => {
                (request, contribution)
            }
            _ => return Err(kind_mismatch()),
        };
        if !matches!(
            request.ceremony_kind,
            CeremonyKind::WalletRegistration
                | CeremonyKind::WalletImport
                | CeremonyKind::WalletRecovery
                | CeremonyKind::WalletExport
                | CeremonyKind::KeyDerive
        ) || contribution.expires_at_ms.get() <= now_ms
        {
            return Err(kind_mismatch());
        }
        if let Some(existing) = &contribution.browser_output_recipient_key {
            if existing != &recipient_key {
                return Err(operation_conflict());
            }
            return Ok(PreparedCustodyCeremony {
                contribution: contribution.clone(),
                challenges: pending.challenges.clone(),
                webauthn_options: self.options_for_pending(pending),
                verification_credentials: self.verification_credentials_for_pending(pending),
            });
        }
        request.browser_output_recipient_key = Some(recipient_key.clone());
        contribution.browser_output_recipient_key = Some(recipient_key);
        contribution.signer_signature = Base64UrlBytes::from_bytes(&[]);
        contribution.signer_signature =
            self.sign_contribution(&contribution.unsigned_canonical_bytes()?);
        let contribution_digest = contribution.digest()?;
        pending.challenges =
            required_phases(request.ceremony_kind, pending.legacy_migration.is_some())
                .into_iter()
                .map(|phase| CeremonyChallenge {
                    surface: contribution.surface.clone(),
                    schema: Token::new("bloom.ceremony.challenge.v1")
                        .expect("static protocol token"),
                    ceremony_id: contribution.ceremony_id.clone(),
                    ceremony_kind: contribution.ceremony_kind,
                    operation_id: operation_id.clone(),
                    signer_nonce: contribution.signer_nonce.clone(),
                    review_manifest_digest: contribution.review_manifest_digest.clone(),
                    signer_contribution_digest: contribution_digest.clone(),
                    exact_terms_digest: request.exact_terms_digest.clone(),
                    phase,
                })
                .collect();
        Ok(PreparedCustodyCeremony {
            contribution: contribution.clone(),
            challenges: pending.challenges.clone(),
            webauthn_options: self.options_for_pending(pending),
            verification_credentials: self.verification_credentials_for_pending(pending),
        })
    }

    pub async fn complete_approval(
        &self,
        request: CeremonyCompleteRequest,
        now_ms: u64,
    ) -> Result<SignerActivationReceipt, ProtocolError> {
        let _completion_barrier = self.approval_completion_barrier.lock().await;
        if let Some(CompletedCeremony::Approval(receipt)) =
            self.completed.lock().get(&request.activation_operation_id)
        {
            tracing::info!(
                event = "signer.ceremony_recovered",
                operation_id = request.activation_operation_id.as_str(),
                ceremony_kind = "sealed_approval",
                outcome = "completed_retry",
                "Signer recovered a completed ceremony"
            );
            return Ok(receipt.as_ref().clone());
        }
        if let Some(receipt) = self
            .engine
            .activation_receipt(&request.activation_operation_id)?
        {
            if receipt.ceremony_id != request.contribution.ceremony_id
                || receipt.approval_digest != request.contribution.approval_digest
            {
                tracing::warn!(
                    event = "signer.ceremony_retry_conflict",
                    operation_id = request.activation_operation_id.as_str(),
                    ceremony_kind = "sealed_approval",
                    "Signer rejected a conflicting completed ceremony retry"
                );
                return Err(operation_conflict());
            }
            tracing::info!(
                event = "signer.ceremony_recovered",
                operation_id = request.activation_operation_id.as_str(),
                ceremony_kind = "sealed_approval",
                outcome = "durable_receipt",
                "Signer recovered a durable ceremony receipt"
            );
            return Ok(receipt);
        }
        let operation_id = request.activation_operation_id.clone();
        let mut pending = self
            .pending
            .lock()
            .remove(&operation_id)
            .ok_or_else(replay)?;
        match self
            .apply_approval_completion(request, now_ms, &mut pending)
            .await
        {
            Ok(receipt) => Ok(receipt),
            Err(error) => {
                self.terminalize_consumed_ceremony(&operation_id, &pending.contribution, now_ms);
                Err(error)
            }
        }
    }

    async fn apply_approval_completion(
        &self,
        request: CeremonyCompleteRequest,
        now_ms: u64,
        pending: &mut PendingCeremony,
    ) -> Result<SignerActivationReceipt, ProtocolError> {
        let (prepare, contribution) = match (&pending.request, &pending.contribution) {
            (PendingRequest::Approval(prepare), PendingContribution::Approval(contribution)) => {
                (prepare, contribution)
            }
            _ => return Err(kind_mismatch()),
        };
        if contribution != &request.contribution
            || contribution.expires_at_ms.get() <= now_ms
            || contribution.credential_authority_generation.get()
                != self.authority_generation(Some(&prepare.terms.wallet_id))
            || !self.verify_contribution(
                &contribution.unsigned_canonical_bytes()?,
                &contribution.signer_signature,
            )
        {
            return Err(replay());
        }
        let surface = self.require_surface(&prepare.surface, false)?;
        let verify_webauthn_assertion = |assertion: &WebAuthnAssertion,
                                         credential: &WebAuthnCredential,
                                         challenge: &[u8],
                                         uv: bool| {
            if credential.surface != prepare.surface {
                return Err(protocol(
                    ProtocolErrorCode::UnauthenticatedPeer,
                    "credential surface mismatch",
                ));
            }
            verify_webauthn_assertion_for_origin(
                assertion,
                credential,
                challenge,
                uv,
                &self.verification_origin(&surface)?,
                surface.identity.rp_id.as_str(),
            )
        };
        let assertion = match &request.proof {
            WebAuthnCeremonyProof::Assertion { assertion } => assertion,
            _ => return Err(kind_mismatch()),
        };
        let bound = self.bound_credential(&assertion.credential_id, &prepare.terms.wallet_id)?;
        let verified = verify_webauthn_assertion(
            assertion,
            &bound.credential,
            &pending.challenges[0].canonical_bytes()?,
            true,
        )?;

        if !matches!(
            &prepare.terms.activation_mode,
            ActivationMode::BackendManaged
        ) {
            let envelope = request.encrypted_local_prf.as_ref().ok_or_else(|| {
                protocol(
                    ProtocolErrorCode::BackendInvalidRequest,
                    "local activation requires encrypted PRF output",
                )
            })?;
            let aad = LocalPrfHpkeAad {
                surface: contribution.surface.clone(),
                ceremony_id: contribution.ceremony_id.clone(),
                signer_nonce: contribution.signer_nonce.clone(),
                approval_id: prepare.terms.approval_id()?,
                approval_digest: contribution.approval_digest.clone(),
                review_manifest_digest: contribution.review_manifest_digest.clone(),
                key_ref: contribution.key_ref.clone(),
                allowed_crypto_suites: contribution.allowed_crypto_suites.clone(),
                credential_id: assertion.credential_id.clone(),
                activation_mode: contribution.activation_mode.clone(),
                wallet_revocation_epoch: contribution.wallet_revocation_epoch.clone(),
            }
            .canonical_bytes()?;
            let secret = pending.hpke_recipient.take().ok_or_else(replay)?.open(
                envelope,
                LOCAL_PRF_INFO,
                &aad,
            )?;
            let credential_key =
                credential_wrap_key(&secret, &prepare.terms.wallet_id, &assertion.credential_id)?;
            let backend_activation_secret = self
                .wallet(&prepare.terms.wallet_id)?
                .unlock_with_credential(&assertion.credential_id, &credential_key)?
                .local_backend_activation_secret()?;
            self.engine
                .backend_registry()
                .activate_key(&prepare.terms.key_ref, backend_activation_secret)
                .await?;
        } else if request.encrypted_local_prf.is_some() {
            return Err(protocol(
                ProtocolErrorCode::BackendInvalidRequest,
                "backend-managed activation rejects a local PRF envelope",
            ));
        }

        let mut receipt = SignerActivationReceipt {
            surface: Some(contribution.surface.clone()),
            credential_authority_generation: Some(
                contribution.credential_authority_generation.clone(),
            ),
            activation_operation_id: request.activation_operation_id.clone(),
            ceremony_id: contribution.ceremony_id.clone(),
            approval_id: prepare.terms.approval_id()?,
            approval_digest: contribution.approval_digest.clone(),
            review_manifest_digest: contribution.review_manifest_digest.clone(),
            key_ref: contribution.key_ref.clone(),
            allowed_crypto_suites: contribution.allowed_crypto_suites.clone(),
            activation_mode: contribution.activation_mode.clone(),
            wallet_revocation_epoch: contribution.wallet_revocation_epoch.clone(),
            replaced_approval_id: prepare.replacement_approval_id.clone(),
            activated_at_ms: DecimalU64::new(now_ms),
            expires_at_ms: prepare.terms.expires_at_ms.clone(),
            signer_key_id: self.signer_key_id.clone(),
            signer_signature: Base64UrlBytes::from_bytes(&[]),
        };
        receipt.signer_signature = self.sign_receipt(&approval_receipt_bytes(&receipt)?);
        self.engine.activate_approval_from_ceremony(
            &prepare.terms,
            &receipt,
            VerifiedCeremonyActivation(()),
        )?;
        self.advance_counter(&verified.credential_id, verified.sign_count);
        self.completed.lock().insert(
            request.activation_operation_id,
            CompletedCeremony::Approval(Box::new(receipt.clone())),
        );
        tracing::info!(
            event = "signer.ceremony_terminal",
            operation_id = receipt.activation_operation_id.as_str(),
            ceremony_kind = "sealed_approval",
            state = "completed",
            "Signer committed a terminal ceremony outcome"
        );
        Ok(receipt)
    }

    pub fn complete_custody(
        &self,
        request: CustodyCompleteRequest,
        now_ms: u64,
    ) -> Result<CustodyResult, ProtocolError> {
        self.complete_custody_inner(request, now_ms, false)
    }

    pub fn complete_policy_update(
        &self,
        request: PolicyUpdateCeremonyCompleteRequest,
        now_ms: u64,
    ) -> Result<CustodyResult, ProtocolError> {
        self.complete_custody_inner(request.custody, now_ms, true)
    }

    fn complete_custody_inner(
        &self,
        request: CustodyCompleteRequest,
        now_ms: u64,
        policy_update: bool,
    ) -> Result<CustodyResult, ProtocolError> {
        if policy_update != (request.ceremony_kind == CeremonyKind::PolicyUpdate) {
            return Err(kind_mismatch());
        }
        let _completion_barrier = self.custody_completion_barrier.lock();
        if let Some(CompletedCeremony::Custody { result, .. }) =
            self.completed.lock().get(&request.custody_operation_id)
        {
            if result.ceremony_kind == CeremonyKind::WalletRecovery
                && !self
                    .engine
                    .recovery_result_delivery_valid(&request.custody_operation_id, now_ms)?
            {
                return Err(protocol(
                    ProtocolErrorCode::ApprovalNotFound,
                    "recovery result delivery window ended",
                ));
            }
            tracing::info!(
                event = "signer.ceremony_recovered",
                operation_id = request.custody_operation_id.as_str(),
                ceremony_kind = ceremony_kind_name(request.ceremony_kind),
                outcome = "completed_retry",
                "Signer recovered a completed ceremony"
            );
            return Ok((**result).clone());
        }
        if let Some(result) = self.engine.custody_receipt(&request.custody_operation_id)? {
            if result.ceremony_kind == CeremonyKind::WalletRecovery
                && !self
                    .engine
                    .recovery_result_delivery_valid(&request.custody_operation_id, now_ms)?
            {
                return Err(protocol(
                    ProtocolErrorCode::ApprovalNotFound,
                    "recovery result delivery window ended",
                ));
            }
            if result.ceremony_kind != request.ceremony_kind {
                tracing::warn!(
                    event = "signer.ceremony_retry_conflict",
                    operation_id = request.custody_operation_id.as_str(),
                    ceremony_kind = ceremony_kind_name(request.ceremony_kind),
                    "Signer rejected a conflicting completed ceremony retry"
                );
                return Err(operation_conflict());
            }
            tracing::info!(
                event = "signer.ceremony_recovered",
                operation_id = request.custody_operation_id.as_str(),
                ceremony_kind = ceremony_kind_name(request.ceremony_kind),
                outcome = "durable_receipt",
                "Signer recovered a durable ceremony receipt"
            );
            return Ok(result);
        }
        let operation_id = request.custody_operation_id.clone();
        let mut pending = self
            .pending
            .lock()
            .remove(&operation_id)
            .ok_or_else(replay)?;
        match self.apply_custody_completion(request, now_ms, policy_update, &mut pending) {
            Ok(result) => Ok(result),
            Err(error) => {
                self.terminalize_consumed_ceremony(&operation_id, &pending.contribution, now_ms);
                Err(error)
            }
        }
    }

    /// Complete a custody ceremony whose single-use pending record has already
    /// been consumed by the caller.
    ///
    /// Every exit from here is terminal for that record: the caller either
    /// commits a receipt or durably terminalizes the ceremony, so a rejected
    /// proof never leaves the operation merely absent.
    fn apply_custody_completion(
        &self,
        request: CustodyCompleteRequest,
        now_ms: u64,
        policy_update: bool,
        pending: &mut PendingCeremony,
    ) -> Result<CustodyResult, ProtocolError> {
        let (prepare, policy_prepare, contribution) =
            match (&pending.request, &pending.contribution) {
                (PendingRequest::Custody(prepare), PendingContribution::Custody(contribution)) => {
                    (prepare.as_ref(), None, contribution)
                }
                (
                    PendingRequest::PolicyUpdate(policy),
                    PendingContribution::Custody(contribution),
                ) => (&policy.custody, Some(policy.as_ref()), contribution),
                _ => return Err(kind_mismatch()),
            };
        if policy_update != policy_prepare.is_some() {
            return Err(kind_mismatch());
        }
        if request.ceremony_kind != prepare.ceremony_kind
            || request.ceremony_id != contribution.ceremony_id
            || contribution.expires_at_ms.get() <= now_ms
            || request.public_binding_digest != prepare.exact_terms_digest
            || (if prepare.ceremony_kind == CeremonyKind::WalletRecovery {
                pending.private_recovery_generation.ok_or_else(replay)?
            } else {
                contribution.credential_authority_generation.get()
            }) != self.authority_generation(contribution.wallet_id.as_ref())
            || !self.verify_contribution(
                &contribution.unsigned_canonical_bytes()?,
                &contribution.signer_signature,
            )
        {
            return Err(kind_mismatch());
        }
        if prepare.petal_key_scope.is_some() {
            contribution.validate_petal_key_scope_binding(prepare)?;
        }
        let before = self.custody_snapshot();
        let apply_outcome = match self.verify_custody_proof_and_apply(
            prepare,
            contribution,
            &pending.challenges,
            &request,
            policy_prepare,
            now_ms,
            CustodyApplyContext {
                recipient: pending.hpke_recipient.take(),
                registration: pending.registration.take(),
                credential_creation: pending.credential_creation.take(),
                legacy_migration: pending.legacy_migration.take(),
            },
        ) {
            Ok(output) => output,
            Err(error) => {
                self.restore_custody_snapshot(before)?;
                return Err(error);
            }
        };
        let receipt_digest = canonical_digest(&CustodyReceiptPreimage {
            ceremony_id: &contribution.ceremony_id,
            ceremony_kind: contribution.ceremony_kind,
            operation_id: &contribution.custody_operation_id,
            public_binding_digest: &request.public_binding_digest,
            completed_at_ms: now_ms,
        })?;
        let encrypted_browser_result = apply_outcome
            .sensitive_output
            .map(|plaintext| {
                let recipient = contribution
                    .browser_output_recipient_key
                    .as_ref()
                    .ok_or_else(|| {
                        protocol(
                            ProtocolErrorCode::BackendInvalidRequest,
                            "sensitive custody output requires a Browser recipient key",
                        )
                    })?;
                let aad = CustodyOutputHpkeAad {
                    surface: contribution.surface.clone(),
                    ceremony_id: contribution.ceremony_id.clone(),
                    ceremony_kind: contribution.ceremony_kind,
                    custody_operation_id: contribution.custody_operation_id.clone(),
                    signer_contribution_digest: contribution.digest()?,
                    public_binding_digest: request.public_binding_digest.clone(),
                }
                .canonical_bytes()?;
                seal_to_recipient(recipient, CUSTODY_OUTPUT_INFO, &aad, &plaintext)
            })
            .transpose();
        let encrypted_browser_result = match encrypted_browser_result {
            Ok(result) => result,
            Err(error) => {
                return Err(self.rollback_failed_custody_apply(
                    &apply_outcome.derived_keys,
                    apply_outcome.rollback_provisioned_backend.as_ref(),
                    before,
                    now_ms,
                    error,
                ));
            }
        };
        let wallet_id = contribution.wallet_id.clone();
        let credential_summaries = wallet_id
            .as_ref()
            .map(|wallet_id| {
                self.credentials
                    .lock()
                    .values()
                    .filter(|bound| &bound.wallet_id == wallet_id)
                    .map(|bound| CredentialSummary {
                        credential_id: bound.credential.credential_id.clone(),
                        surface: Some(bound.credential.surface.clone()),
                        rp_id: bound.credential.rp_id.clone(),
                        active: true,
                    })
                    .collect()
            })
            .unwrap_or_default();
        let initial_policy = match &apply_outcome.database_effect {
            CeremonyDatabaseEffect::InitialPolicy { snapshot, .. } => Some(snapshot.clone()),
            _ => None,
        };
        let mut result = CustodyResult {
            surface: Some(contribution.surface.clone()),
            credential_authority_generation: Some(DecimalU64::new(
                self.authority_generation(wallet_id.as_ref()),
            )),
            ceremony_kind: request.ceremony_kind,
            custody_operation_id: request.custody_operation_id.clone(),
            public_status: request
                .ceremony_kind
                .successful_terminal_state()
                .ok_or_else(kind_mismatch)?,
            wallet_id,
            public_key_refs: apply_outcome.public_key_refs,
            credential_summaries,
            initial_policy,
            receipt_digest,
            encrypted_browser_result,
            signer_key_id: self.signer_key_id.clone(),
            signer_signature: Base64UrlBytes::from_bytes(&[]),
        };
        result.signer_signature = self.sign_receipt(&result.unsigned_canonical_bytes()?);
        let after = self.custody_snapshot();
        let durable_status = CeremonyPublicStatus {
            ceremony_id: contribution.ceremony_id.clone(),
            ceremony_kind: request.ceremony_kind,
            operation_id: request.custody_operation_id.clone(),
            state: result.public_status,
            expires_at_ms: contribution.expires_at_ms.clone(),
            ceremony_url: None,
            receipt_digest: Some(result.receipt_digest.clone()),
        };
        // Commit only BIP-39 allocation rows actually produced by this apply.
        // Deriving candidate child IDs from the receipt ID would let an
        // unrelated custody operation alias an incomplete child's ID.
        let committed_allocations: Vec<_> = apply_outcome
            .derived_keys
            .iter()
            .filter_map(|derived| match &derived.key_ref.derivation {
                Some(DerivationRef::Bip39Multicurve {
                    wallet_seed_ref, ..
                }) => Some((wallet_seed_ref.clone(), derived.operation_id.clone())),
                _ => None,
            })
            .collect();
        if let Err(error) = self
            .engine
            .commit_custody_snapshot_with_effect(CustodySnapshotCommit {
                result: &result,
                wallets: &after.0,
                credentials: &after.1,
                committed_at_ms: now_ms,
                status: &durable_status,
                committed_allocations: &committed_allocations,
                effect: apply_outcome.database_effect,
            })
        {
            return Err(self.rollback_failed_custody_apply(
                &apply_outcome.derived_keys,
                apply_outcome.rollback_provisioned_backend.as_ref(),
                before,
                now_ms,
                error,
            ));
        }
        #[cfg(feature = "local")]
        if result.ceremony_kind == CeremonyKind::WalletDelete
            && let Some(wallet_id) = &result.wallet_id
        {
            self.engine
                .backend_registry()
                .remove_local_wallet_backend_instance(wallet_id);
        }
        for derived in &apply_outcome.derived_keys {
            #[cfg(feature = "local")]
            self.engine
                .backend_registry()
                .finalize_local_derived_key(&derived.key_ref, &derived.operation_id)?;
            #[cfg(not(feature = "local"))]
            let _ = derived;
        }
        if apply_outcome.consume_legacy_migration {
            self.legacy_migrations
                .as_ref()
                .ok_or_else(kind_mismatch)?
                .consume(&request.custody_operation_id)?;
        }
        self.completed.lock().insert(
            request.custody_operation_id,
            CompletedCeremony::Custody {
                result: Box::new(result.clone()),
                ceremony_id: contribution.ceremony_id.clone(),
                expires_at_ms: contribution.expires_at_ms.clone(),
            },
        );
        tracing::info!(
            event = "signer.ceremony_terminal",
            operation_id = result.custody_operation_id.as_str(),
            ceremony_kind = ceremony_kind_name(result.ceremony_kind),
            state = ceremony_state_name(result.public_status),
            "Signer committed a terminal ceremony outcome"
        );
        Ok(result)
    }

    pub fn cancel(&self, operation_id: &OperationId) -> Result<(), ProtocolError> {
        if self.completed.lock().contains_key(operation_id) {
            return Err(committed_conflict());
        }
        {
            // Pairings live separately from ordinary pending ceremonies. Fence
            // completion and durably cancel before dropping any unlocked material.
            let _guard = self.custody_completion_barrier.lock();
            let mut pairs = self.cross_surface.lock();
            if let Some((id, pair)) = pairs
                .iter()
                .find(|(_, pair)| &pair.pairing.operation_id == operation_id)
            {
                if self.engine.custody_receipt(operation_id)?.is_some() {
                    return Err(committed_conflict());
                }
                let id = id.clone();
                self.engine
                    .persist_ceremony_public_status(&CeremonyPublicStatus {
                        ceremony_id: id.clone(),
                        ceremony_kind: CeremonyKind::CredentialAdd,
                        operation_id: operation_id.clone(),
                        state: CeremonyState::Cancelled,
                        expires_at_ms: pair.pairing.expires_at_ms.clone(),
                        ceremony_url: None,
                        receipt_digest: None,
                    })?;
                pairs.remove(&id);
                return Ok(());
            }
        }
        let Some(pending) = self.pending.lock().remove(operation_id) else {
            return self.cancel_consumed_ceremony(operation_id);
        };
        let status = pending_public_status(
            operation_id,
            &pending.contribution,
            CeremonyState::Cancelled,
        );
        self.engine.persist_ceremony_public_status(&status)?;
        Ok(())
    }

    /// Answer cancellation for a ceremony whose pending record is gone.
    ///
    /// Completion consumes that record before it can validate the user's proof,
    /// so the ordinary cleanup a peer performs after a rejected proof arrives
    /// here. Reporting `ApprovalNotFound` left the peer unable to distinguish
    /// "already failed closed" from "unknown", and a peer that treats the error
    /// as fatal abandons its own session mid-flight, so a ceremony that already
    /// reached a durable non-successful terminal answers idempotently. A
    /// committed ceremony still refuses.
    fn cancel_consumed_ceremony(&self, operation_id: &OperationId) -> Result<(), ProtocolError> {
        if self.engine.activation_receipt(operation_id)?.is_some()
            || self.engine.custody_receipt(operation_id)?.is_some()
        {
            return Err(committed_conflict());
        }
        match self.engine.ceremony_public_status(operation_id)? {
            Some(status) => match status.state {
                CeremonyState::Cancelled
                | CeremonyState::Expired
                | CeremonyState::Failed
                | CeremonyState::AlreadyRegistered => Ok(()),
                _ => Err(committed_conflict()),
            },
            None => Err(protocol(
                ProtocolErrorCode::ApprovalNotFound,
                "ceremony not found",
            )),
        }
    }

    /// Refuse to prepare an operation ID that already reached a durable
    /// outcome.
    ///
    /// Preparation is the only way back into `pending`, and `pending` is what
    /// `status` reports first. Without this a terminal ceremony is reopenable:
    /// the operation ID whose rejected proof left a `FAILED` row could be
    /// prepared again, reverting the reported state to `Pending`, granting the
    /// fail-closed ceremony a second attempt, and letting its completion
    /// overwrite the durable terminal row. A committed receipt is equally
    /// closed — replaying it belongs to `complete`, which returns the existing
    /// receipt rather than arming a fresh ceremony.
    fn require_unopened_operation_id(
        &self,
        operation_id: &OperationId,
    ) -> Result<(), ProtocolError> {
        if self.engine.activation_receipt(operation_id)?.is_some()
            || self.engine.custody_receipt(operation_id)?.is_some()
            || self.engine.ceremony_public_status(operation_id)?.is_some()
        {
            return Err(terminal_conflict());
        }
        Ok(())
    }

    /// Record the durable terminal state of a consumed ceremony that produced
    /// no receipt.
    ///
    /// Signer removes the pending record before it can verify the WebAuthn
    /// proof, which is what keeps completion single-use. Without this the
    /// rejected ceremony became invisible instead of terminal: status,
    /// cancellation and reconciliation all reported it absent, and the peer
    /// holding the live session had nothing to converge on.
    ///
    /// Best effort by design. The caller's answer is the proof rejection, so a
    /// storage failure here is reported on the operator's channel rather than
    /// replacing the structured authentication error.
    fn terminalize_consumed_ceremony(
        &self,
        operation_id: &OperationId,
        contribution: &PendingContribution,
        now_ms: u64,
    ) {
        // `apply_custody_completion` has a small amount of cleanup after its
        // durable commit; never let that later error overwrite a committed
        // receipt's successful public status.
        if self
            .engine
            .activation_receipt(operation_id)
            .ok()
            .flatten()
            .is_some()
            || self
                .engine
                .custody_receipt(operation_id)
                .ok()
                .flatten()
                .is_some()
        {
            return;
        }
        let mut status = pending_public_status(operation_id, contribution, CeremonyState::Failed);
        if status.expires_at_ms.get() <= now_ms {
            status.state = CeremonyState::Expired;
        }
        if let Err(error) = self.engine.persist_ceremony_public_status(&status) {
            tracing::warn!(
                event = "signer.ceremony_terminalization_failed",
                operation_id = operation_id.as_str(),
                ceremony_state = ceremony_state_name(status.state),
                error_code = error.code.as_str(),
                "Signer could not persist a rejected ceremony's terminal state"
            );
        } else {
            tracing::warn!(
                event = "signer.ceremony_terminal",
                operation_id = operation_id.as_str(),
                ceremony_kind = match contribution {
                    PendingContribution::Approval(_) => "sealed_approval",
                    PendingContribution::Custody(contribution) => {
                        ceremony_kind_name(contribution.ceremony_kind)
                    }
                },
                state = ceremony_state_name(status.state),
                "Signer committed a rejected ceremony's terminal outcome"
            );
        }
    }

    pub fn status(
        &self,
        operation_id: &OperationId,
    ) -> Result<SignerCeremonyStatus, ProtocolError> {
        if let Some(completed) = self.completed.lock().get(operation_id) {
            return Ok(match completed {
                CompletedCeremony::Approval(receipt) => {
                    SignerCeremonyStatus::CompletedApproval(Box::new((**receipt).clone()))
                }
                CompletedCeremony::Custody { result, .. } => {
                    SignerCeremonyStatus::CompletedCustody(result.clone())
                }
            });
        }
        if let Some(receipt) = self.engine.activation_receipt(operation_id)? {
            return Ok(SignerCeremonyStatus::CompletedApproval(Box::new(receipt)));
        }
        if let Some(result) = self.engine.custody_receipt(operation_id)? {
            return Ok(SignerCeremonyStatus::CompletedCustody(Box::new(result)));
        }
        if self.pending.lock().contains_key(operation_id) {
            return Ok(SignerCeremonyStatus::Pending);
        }
        // A ceremony that failed closed, expired or was cancelled keeps only a
        // durable public status, so reporting `Missing` here would tell a peer
        // reconciling its own live session that Signer never saw the operation.
        Ok(match self.engine.ceremony_public_status(operation_id)? {
            Some(status) => SignerCeremonyStatus::Terminal(status.state),
            None => SignerCeremonyStatus::Missing,
        })
    }

    pub fn status_at(
        &self,
        operation_id: &OperationId,
        now_ms: u64,
    ) -> Result<SignerCeremonyStatus, ProtocolError> {
        let status = self.status(operation_id)?;
        if let SignerCeremonyStatus::CompletedCustody(result) = &status
            && result.ceremony_kind == CeremonyKind::WalletRecovery
            && !self
                .engine
                .recovery_result_delivery_valid(operation_id, now_ms)?
        {
            return Ok(SignerCeremonyStatus::Terminal(CeremonyState::Succeeded));
        }
        Ok(status)
    }

    pub fn public_status(
        &self,
        operation_id: &OperationId,
    ) -> Result<CeremonyPublicStatus, ProtocolError> {
        if let Some(completed) = self.completed.lock().get(operation_id) {
            return match completed {
                CompletedCeremony::Approval(receipt) => Ok(CeremonyPublicStatus {
                    ceremony_id: receipt.ceremony_id.clone(),
                    ceremony_kind: CeremonyKind::SealedApproval,
                    operation_id: operation_id.clone(),
                    state: CeremonyState::Succeeded,
                    expires_at_ms: receipt.expires_at_ms.clone(),
                    ceremony_url: None,
                    receipt_digest: Some(canonical_digest(receipt.as_ref())?),
                }),
                CompletedCeremony::Custody {
                    result,
                    ceremony_id,
                    expires_at_ms,
                } => Ok(CeremonyPublicStatus {
                    ceremony_id: ceremony_id.clone(),
                    ceremony_kind: result.ceremony_kind,
                    operation_id: operation_id.clone(),
                    state: result.public_status,
                    expires_at_ms: expires_at_ms.clone(),
                    ceremony_url: None,
                    receipt_digest: Some(result.receipt_digest.clone()),
                }),
            };
        }
        if let Some(pending) = self.pending.lock().get(operation_id) {
            return Ok(match &pending.contribution {
                PendingContribution::Approval(contribution) => CeremonyPublicStatus {
                    ceremony_id: contribution.ceremony_id.clone(),
                    ceremony_kind: CeremonyKind::SealedApproval,
                    operation_id: operation_id.clone(),
                    state: CeremonyState::AwaitingUser,
                    expires_at_ms: contribution.expires_at_ms.clone(),
                    ceremony_url: None,
                    receipt_digest: None,
                },
                PendingContribution::Custody(contribution) => CeremonyPublicStatus {
                    ceremony_id: contribution.ceremony_id.clone(),
                    ceremony_kind: contribution.ceremony_kind,
                    operation_id: operation_id.clone(),
                    state: CeremonyState::AwaitingUser,
                    expires_at_ms: contribution.expires_at_ms.clone(),
                    ceremony_url: None,
                    receipt_digest: None,
                },
            });
        }
        if let Some(status) = self.engine.ceremony_public_status(operation_id)? {
            return Ok(status);
        }
        Err(protocol(
            ProtocolErrorCode::ApprovalNotFound,
            "ceremony not found",
        ))
    }

    pub fn credential(
        &self,
        wallet_id: &Token,
        credential_id: &Base64UrlBytes,
    ) -> Result<WebAuthnCredential, ProtocolError> {
        Ok(self.bound_credential(credential_id, wallet_id)?.credential)
    }

    #[allow(clippy::too_many_arguments)]
    fn verify_custody_proof_and_apply(
        &self,
        prepare: &CustodyPrepareRequest,
        contribution: &CustodySignerContribution,
        challenges: &[CeremonyChallenge],
        complete: &CustodyCompleteRequest,
        policy_prepare: Option<&PolicyUpdateCeremonyPrepareRequest>,
        now_ms: u64,
        mut context: CustodyApplyContext,
    ) -> Result<CustodyApplyOutcome, ProtocolError> {
        let surface = self.require_surface(
            &prepare.surface,
            matches!(
                prepare.ceremony_kind,
                CeremonyKind::WalletRegistration
                    | CeremonyKind::WalletImport
                    | CeremonyKind::WalletRecovery
                    | CeremonyKind::CredentialAdd
                    | CeremonyKind::CredentialReplace
            ),
        )?;
        let verify_webauthn_assertion = |assertion: &WebAuthnAssertion,
                                         credential: &WebAuthnCredential,
                                         challenge: &[u8],
                                         uv: bool| {
            if credential.surface != prepare.surface {
                return Err(protocol(
                    ProtocolErrorCode::UnauthenticatedPeer,
                    "credential surface mismatch",
                ));
            }
            verify_webauthn_assertion_for_origin(
                assertion,
                credential,
                challenge,
                uv,
                &self.verification_origin(&surface)?,
                surface.identity.rp_id.as_str(),
            )
        };
        let verify_webauthn_attestation =
            |attestation: &WebAuthnAttestation,
             challenge: &[u8],
             user_handle: Base64UrlBytes,
             prf_salt: Base64UrlBytes| {
                verify_webauthn_attestation_for_origin(
                    attestation,
                    challenge,
                    user_handle,
                    prf_salt,
                    &self.verification_origin(&surface)?,
                    surface.identity.rp_id.as_str(),
                )
            };
        let mut sensitive_output = None;
        let mut database_effect = CeremonyDatabaseEffect::None;
        let mut derived_keys = Vec::new();
        let mut rollback_provisioned_backend = None;
        let mut public_key_refs = Vec::new();
        let mut consume_legacy_migration = false;
        let effect = match prepare.ceremony_kind {
            CeremonyKind::WalletRegistration | CeremonyKind::WalletImport => {
                let registration = context.registration.take().ok_or_else(kind_mismatch)?;
                let (credential, root, prf) = if let Some(legacy) = context.legacy_migration.take()
                {
                    let assertion = assertion_only(&complete.proof)?;
                    let verified = verify_webauthn_assertion(
                        assertion,
                        &legacy.credential,
                        &challenges[0].canonical_bytes()?,
                        true,
                    )?;
                    if verified
                        .user_handle
                        .as_ref()
                        .is_some_and(|handle| handle != &legacy.credential.user_handle)
                    {
                        return Err(protocol(
                            ProtocolErrorCode::UnauthenticatedPeer,
                            "legacy passkey user handle does not match the staged credential",
                        ));
                    }
                    let input = self.decrypt_custody_input(
                        prepare,
                        contribution,
                        complete,
                        context.recipient.take(),
                        Some(&legacy.credential.credential_id),
                    )?;
                    let input: LegacyPasskeyPrfInput =
                        serde_json::from_slice(input.expose_to_backend()).map_err(malformed)?;
                    let prf = SecretBytes::new(input.credential_prf.decode());
                    let root = self
                        .legacy_migrations
                        .as_ref()
                        .ok_or_else(kind_mismatch)?
                        .decrypt_root(&prepare.custody_operation_id, &prf)?;
                    let mut credential = legacy.credential;
                    credential.sign_count = DecimalU64::new(u64::from(verified.sign_count));
                    consume_legacy_migration = true;
                    (credential, root, prf)
                } else {
                    let (attestation, prf_assertion) = match &complete.proof {
                        WebAuthnCeremonyProof::Registration {
                            attestation,
                            prf_assertion,
                        } => (attestation, prf_assertion),
                        _ => return Err(kind_mismatch()),
                    };
                    let mut credential = verify_webauthn_attestation(
                        attestation,
                        &challenges[0].canonical_bytes()?,
                        registration.user_handle.clone(),
                        registration.prf_salt.clone(),
                    )?;
                    credential.surface = prepare.surface.clone();
                    if let Some(assertion) = prf_assertion {
                        let verified = verify_webauthn_assertion(
                            assertion,
                            &credential,
                            &challenges[1].canonical_bytes()?,
                            true,
                        )?;
                        credential.sign_count = DecimalU64::new(u64::from(verified.sign_count));
                    }
                    let input = self.decrypt_custody_input(
                        prepare,
                        contribution,
                        complete,
                        context.recipient.take(),
                        Some(&credential.credential_id),
                    )?;
                    let is_bip39 = prepare.wallet_seed_profile
                        == Some(bloom_signer_api::WalletSeedProfile::Bip39MulticurveV1);
                    let (root, prf) = if prepare.ceremony_kind == CeremonyKind::WalletImport {
                        if is_bip39 {
                            let import: Bip39MnemonicImportInput =
                                serde_json::from_slice(input.expose_to_backend())
                                    .map_err(malformed)?;
                            // Strict NFKD + checksum via the reference parser;
                            // v1 imports accept every valid English length.
                            // The input schema has no passphrase field.
                            let parsed = bloom_signer_derive::parse_mnemonic(&import.mnemonic)
                                .map_err(|cause| {
                                    protocol(ProtocolErrorCode::MalformedFrame, cause.to_string())
                                })?;
                            (
                                SecretBytes::new(parsed.entropy().to_vec()),
                                SecretBytes::new(import.credential_prf.decode()),
                            )
                        } else {
                            let import: RawWalletImportInput =
                                serde_json::from_slice(input.expose_to_backend())
                                    .map_err(malformed)?;
                            let raw_private_key = import.raw_private_key.decode();
                            if raw_private_key.len() != 32 {
                                return Err(protocol(
                                    ProtocolErrorCode::BackendInvalidRequest,
                                    "raw secp256k1 private key must contain exactly 32 bytes",
                                ));
                            }
                            (
                                SecretBytes::new(raw_private_key),
                                SecretBytes::new(import.credential_prf.decode()),
                            )
                        }
                    } else {
                        (registration.root, input)
                    };
                    (credential, root, prf)
                };
                let backend_seed = root.expose_to_backend().to_vec();
                let credential_key =
                    credential_wrap_key(&prf, &registration.wallet_id, &credential.credential_id)?;
                let is_bip39 = prepare.wallet_seed_profile
                    == Some(bloom_signer_api::WalletSeedProfile::Bip39MulticurveV1);
                let wallet = Arc::new(if is_bip39 {
                    WalletCustody::register_bip39(
                        registration.wallet_id.clone(),
                        root,
                        registration.policy_seed,
                        registration.wkek,
                        credential.credential_id.clone(),
                        credential_key,
                    )?
                } else {
                    WalletCustody::register_imported_secp256k1(
                        registration.wallet_id.clone(),
                        root,
                        registration.policy_seed,
                        registration.wkek,
                        credential.credential_id.clone(),
                        credential_key,
                    )?
                });
                let unlock_key =
                    credential_wrap_key(&prf, &registration.wallet_id, &credential.credential_id)?;
                let unlocked =
                    wallet.unlock_with_credential(&credential.credential_id, &unlock_key)?;
                let backend_activation_secret = unlocked
                    .local_backend_activation_secret()?
                    .expose_to_backend()
                    .to_vec();
                let initial_policy = bloom_signer_api::CanonicalWalletPolicy {
                    wallet_id: registration.wallet_id.clone(),
                    maximum_approval_lifetime_ms: 30 * 24 * 60 * 60 * 1_000,
                    allowed_petal_packages: Vec::new(),
                    allowed_destinations: Vec::new(),
                    required_verifiers: Vec::new(),
                };
                database_effect = self.engine.prepare_initial_policy_effect(
                    &registration.wallet_id,
                    Base64UrlBytes::from_bytes(
                        &serde_jcs::to_vec(&initial_policy).map_err(malformed)?,
                    ),
                    Token::new("wallet-policy-key-v1").expect("static token"),
                    &unlocked,
                )?;
                if contribution.browser_output_recipient_key.is_some() {
                    let recovery_key =
                        recovery_wrap_key(&registration.recovery_secret, &registration.wallet_id)?;
                    wallet.set_recovery(
                        &unlocked,
                        registration.recovery_id.clone(),
                        &recovery_key,
                    )?;
                    sensitive_output = Some(Zeroizing::new(
                        serde_jcs::to_vec(&RegistrationRecoveryOutput {
                            recovery_id: registration.recovery_id,
                            recovery_secret: registration.recovery_secret,
                        })
                        .map_err(malformed)?,
                    ));
                }
                {
                    let mut wallets = self.wallets.lock();
                    if wallets.contains_key(&registration.wallet_id) {
                        return Err(protocol(
                            ProtocolErrorCode::OperationIdConflict,
                            "wallet ID is already enrolled",
                        ));
                    }
                    wallets.insert(registration.wallet_id.clone(), wallet);
                }
                self.register_existing_credential(registration.wallet_id.clone(), credential)?;
                #[cfg(feature = "local")]
                {
                    if is_bip39 {
                        let _initial_record = self
                            .engine
                            .backend_registry()
                            .provision_bip39_wallet_backend(
                                &registration.wallet_id,
                                SecretBytes::new(backend_seed),
                                SecretBytes::new(backend_activation_secret),
                                self.signing_key.verifying_key(),
                            )?;
                        let mut provisioned_backend = ProvisionedLocalBackendRollback::new(
                            self.engine.backend_registry().as_ref(),
                            registration.wallet_id.clone(),
                        );
                        // D1: allocate the canonical initial EVM account
                        // m/44'/60'/0'/0/0, Solana child m/44'/501'/0'/0', and
                        // Bitcoin child m/84'/0'/0'/0/0 inside the same apply.
                        // The root is never a signable KeyRef, so all three
                        // public_key_refs are allocated here.
                        let requests = [
                            bloom_signer_api::DerivedAccountRequest {
                                derivation_profile:
                                    bloom_signer_api::DerivationProfile::Bip44EvmSecp256k1V1,
                                requested_role: Token::new("primary-evm").expect("static token"),
                                account: None,
                            },
                            bloom_signer_api::DerivedAccountRequest {
                                derivation_profile:
                                    bloom_signer_api::DerivationProfile::Bip44SolanaSlip10Ed25519V1,
                                requested_role: Token::new("solana-account").expect("static token"),
                                account: None,
                            },
                            bloom_signer_api::DerivedAccountRequest {
                                derivation_profile:
                                    bloom_signer_api::DerivationProfile::Bip84BitcoinSecp256k1V1,
                                requested_role: Token::new("bitcoin-account")
                                    .expect("static token"),
                                account: None,
                            },
                        ];
                        let children = self.engine.allocate_bip39_accounts(
                            &registration.wallet_id,
                            &prepare.custody_operation_id,
                            &requests,
                            &unlocked,
                            now_ms,
                        )?;
                        // Capture the enrollment with the post-allocation
                        // backend record so a restart re-registers the children.
                        let encrypted_record = self
                            .engine
                            .backend_registry()
                            .local_encrypted_backup(&children[0].key_ref)?;
                        let backup: bloom_signer_backend_local::EncryptedLocalBackup =
                            serde_json::from_slice(&encrypted_record.decode())
                                .map_err(malformed)?;
                        let enrollment = crate::engine::BackendEnrollmentBackup {
                            backend: Token::new("local").expect("static token"),
                            backend_instance: registration.wallet_id.clone(),
                            encrypted_record,
                            pinned_keys: backup.derivation_registry,
                        };
                        let CeremonyDatabaseEffect::InitialPolicy {
                            backend_enrollment, ..
                        } = &mut database_effect
                        else {
                            return Err(kind_mismatch());
                        };
                        *backend_enrollment = Some(enrollment);
                        rollback_provisioned_backend = Some(children[0].key_ref.clone());
                        public_key_refs = children.iter().map(|key| key.key_ref.clone()).collect();
                        derived_keys = children
                            .iter()
                            .map(|key| DerivedKeyCommit {
                                key_ref: key.key_ref.clone(),
                                operation_id: key.operation_id.clone(),
                            })
                            .collect();
                        provisioned_backend.disarm();
                    } else {
                        let (root_key_ref, encrypted_record) = self
                            .engine
                            .backend_registry()
                            .provision_imported_secp256k1_wallet_backend(
                                &registration.wallet_id,
                                SecretBytes::new(backend_seed),
                                SecretBytes::new(backend_activation_secret),
                                self.signing_key.verifying_key(),
                            )?;
                        let mut provisioned_backend = ProvisionedLocalBackendRollback::new(
                            self.engine.backend_registry().as_ref(),
                            registration.wallet_id.clone(),
                        );
                        let enrollment = crate::engine::BackendEnrollmentBackup {
                            backend: root_key_ref.backend.clone(),
                            backend_instance: root_key_ref.backend_instance.clone(),
                            encrypted_record,
                            pinned_keys: vec![root_key_ref.clone()],
                        };
                        let CeremonyDatabaseEffect::InitialPolicy {
                            backend_enrollment, ..
                        } = &mut database_effect
                        else {
                            return Err(kind_mismatch());
                        };
                        *backend_enrollment = Some(enrollment);
                        public_key_refs = vec![root_key_ref.clone()];
                        rollback_provisioned_backend = Some(root_key_ref);
                        provisioned_backend.disarm();
                    }
                }
                #[cfg(not(feature = "local"))]
                {
                    let _ = (backend_seed, backend_activation_secret);
                    return Err(protocol(
                        ProtocolErrorCode::BackendUnsupported,
                        "no wallet-provisioning backend is compiled",
                    ));
                }
                Ok(())
            }
            CeremonyKind::CredentialAdd | CeremonyKind::CredentialReplace => {
                let wallet_id = prepare.wallet_id.as_ref().ok_or_else(kind_mismatch)?;
                let (authority, attestation, prf_assertion) = match &complete.proof {
                    WebAuthnCeremonyProof::AuthorityCredentialChange {
                        authority_assertion,
                        new_credential_attestation,
                        new_credential_prf_assertion,
                    } => (
                        authority_assertion,
                        new_credential_attestation,
                        new_credential_prf_assertion,
                    ),
                    _ => return Err(kind_mismatch()),
                };
                let authority_bound = self.bound_credential(&authority.credential_id, wallet_id)?;
                let authority_verified = verify_webauthn_assertion(
                    authority,
                    &authority_bound.credential,
                    &challenges[0].canonical_bytes()?,
                    true,
                )?;
                let new_credential = verify_webauthn_attestation(
                    attestation,
                    &challenges[1].canonical_bytes()?,
                    authority_bound.credential.user_handle.clone(),
                    context
                        .credential_creation
                        .as_ref()
                        .map(|creation| creation.prf_salt.clone())
                        .ok_or_else(kind_mismatch)?,
                )?;
                let mut new_credential = new_credential;
                new_credential.surface = prepare.surface.clone();
                if let Some(assertion) = prf_assertion {
                    let verified = verify_webauthn_assertion(
                        assertion,
                        &new_credential,
                        &challenges[2].canonical_bytes()?,
                        true,
                    )?;
                    new_credential.sign_count = DecimalU64::new(u64::from(verified.sign_count));
                }
                let input = self.decrypt_custody_input(
                    prepare,
                    contribution,
                    complete,
                    context.recipient.take(),
                    Some(&new_credential.credential_id),
                )?;
                let secrets: CredentialChangeInput =
                    serde_json::from_slice(input.expose_to_backend()).map_err(malformed)?;
                let old_key = credential_wrap_key(
                    &SecretBytes::new(secrets.authority_prf.decode()),
                    wallet_id,
                    &authority.credential_id,
                )?;
                let new_key = credential_wrap_key(
                    &SecretBytes::new(secrets.new_credential_prf.decode()),
                    wallet_id,
                    &new_credential.credential_id,
                )?;
                let wallet = self.wallet(wallet_id)?;
                let unlocked = wallet.unlock_with_credential(&authority.credential_id, &old_key)?;
                wallet.add_credential(&unlocked, new_credential.credential_id.clone(), &new_key)?;
                self.register_existing_credential(wallet_id.clone(), new_credential)?;
                self.advance_counter(
                    &authority_verified.credential_id,
                    authority_verified.sign_count,
                );
                if prepare.ceremony_kind == CeremonyKind::CredentialReplace {
                    wallet.revoke_credential(&authority.credential_id)?;
                    self.credentials
                        .lock()
                        .remove(authority.credential_id.encoded());
                }
                Ok(())
            }
            CeremonyKind::CredentialRemove => {
                let wallet_id = prepare.wallet_id.as_ref().ok_or_else(kind_mismatch)?;
                let assertion = assertion_only(&complete.proof)?;
                let bound = self.bound_credential(&assertion.credential_id, wallet_id)?;
                let verified = verify_webauthn_assertion(
                    assertion,
                    &bound.credential,
                    &challenges[0].canonical_bytes()?,
                    true,
                )?;
                let target = prepare.key_ref.as_ref().ok_or_else(|| {
                    protocol(
                        ProtocolErrorCode::BackendInvalidRequest,
                        "credential removal must bind its target in typed terms",
                    )
                })?;
                let target_id = Base64UrlBytes::parse(target.locator.clone())?;
                self.wallet(wallet_id)?.revoke_credential(&target_id)?;
                self.advance_counter(&verified.credential_id, verified.sign_count);
                self.credentials.lock().remove(target_id.encoded());
                Ok(())
            }
            CeremonyKind::WalletRecovery => {
                let wallet_id = prepare.wallet_id.as_ref().ok_or_else(kind_mismatch)?;
                let creation = context
                    .credential_creation
                    .as_ref()
                    .ok_or_else(kind_mismatch)?;
                let (attestation, prf_assertion) = match &complete.proof {
                    WebAuthnCeremonyProof::RecoveryCredentialChange {
                        new_credential_attestation,
                        new_credential_prf_assertion,
                    } => (new_credential_attestation, new_credential_prf_assertion),
                    _ => return Err(kind_mismatch()),
                };
                let mut new_credential = verify_webauthn_attestation(
                    attestation,
                    &challenges[0].canonical_bytes()?,
                    creation.user_handle.clone(),
                    creation.prf_salt.clone(),
                )?;
                new_credential.surface = prepare.surface.clone();
                if let Some(assertion) = prf_assertion {
                    let verified = verify_webauthn_assertion(
                        assertion,
                        &new_credential,
                        &challenges[1].canonical_bytes()?,
                        true,
                    )?;
                    new_credential.sign_count = DecimalU64::new(u64::from(verified.sign_count));
                }
                let input = self.decrypt_custody_input(
                    prepare,
                    contribution,
                    complete,
                    context.recipient.take(),
                    Some(&new_credential.credential_id),
                )?;
                let secrets: RecoveryInput =
                    serde_json::from_slice(input.expose_to_backend()).map_err(malformed)?;
                let recovery_key = recovery_wrap_key(&secrets.recovery_secret, wallet_id)?;
                let wallet = self.wallet(wallet_id)?;
                let unlocked = wallet.unlock_with_recovery(&secrets.recovery_id, &recovery_key)?;
                let credential_key = credential_wrap_key(
                    &SecretBytes::new(secrets.new_credential_prf.decode()),
                    wallet_id,
                    &new_credential.credential_id,
                )?;
                if contribution.browser_output_recipient_key.is_none() {
                    return Err(protocol(
                        ProtocolErrorCode::BackendInvalidRequest,
                        "recovery requires a bound Browser result recipient",
                    ));
                }
                let replacement_recovery_id =
                    Token::new(format!("recovery-{}", &random_digest().as_str()[..24]))?;
                let replacement_recovery_secret = SecretBytes::new(random_32().to_vec());
                let replacement_recovery_key = recovery_wrap_key(
                    &Base64UrlBytes::from_bytes(replacement_recovery_secret.expose_to_backend()),
                    wallet_id,
                )?;
                wallet.recover_replace_credentials(
                    &unlocked,
                    new_credential.credential_id.clone(),
                    &credential_key,
                    replacement_recovery_id.clone(),
                    &replacement_recovery_key,
                )?;
                self.credentials
                    .lock()
                    .retain(|_, bound| &bound.wallet_id != wallet_id);
                self.register_existing_credential(wallet_id.clone(), new_credential)?;
                sensitive_output = Some(Zeroizing::new(
                    serde_jcs::to_vec(&RegistrationRecoveryOutput {
                        recovery_id: replacement_recovery_id,
                        recovery_secret: Base64UrlBytes::from_bytes(
                            replacement_recovery_secret.expose_to_backend(),
                        ),
                    })
                    .map_err(malformed)?,
                ));
                Ok(())
            }
            CeremonyKind::WalletExport
            | CeremonyKind::WalletDelete
            | CeremonyKind::BackendEnrollment
            | CeremonyKind::KeyDerive
            | CeremonyKind::AccountAllocate
            | CeremonyKind::AccountRetire
            | CeremonyKind::PolicyUpdate => {
                let wallet_id = prepare.wallet_id.as_ref().ok_or_else(kind_mismatch)?;
                let assertion = assertion_only(&complete.proof)?;
                let bound = self.bound_credential(&assertion.credential_id, wallet_id)?;
                let verified = verify_webauthn_assertion(
                    assertion,
                    &bound.credential,
                    &challenges[0].canonical_bytes()?,
                    true,
                )?;
                let encrypted = self.decrypt_custody_input(
                    prepare,
                    contribution,
                    complete,
                    context.recipient.take(),
                    Some(&assertion.credential_id),
                )?;
                let input: GenericCustodyInput =
                    serde_json::from_slice(encrypted.expose_to_backend()).map_err(malformed)?;
                let credential_key = credential_wrap_key(
                    &SecretBytes::new(input.credential_prf.decode()),
                    wallet_id,
                    &assertion.credential_id,
                )?;
                let unlocked = self
                    .wallet(wallet_id)?
                    .unlock_with_credential(&assertion.credential_id, &credential_key)?;
                let generic = if prepare.ceremony_kind == CeremonyKind::PolicyUpdate {
                    if !matches!(input.effect, GenericCustodyEffect::PolicyUpdate) {
                        return Err(kind_mismatch());
                    }
                    let (_, database_effect) = self.engine.prepare_policy_update_effect(
                        policy_prepare.ok_or_else(kind_mismatch)?,
                        &unlocked,
                        VerifiedCeremonyActivation(()),
                    )?;
                    GenericCustodyOutcome {
                        sensitive_output: None,
                        database_effect,
                        derived_keys: Vec::new(),
                        public_key_refs: Vec::new(),
                    }
                } else {
                    if policy_prepare.is_some() {
                        return Err(kind_mismatch());
                    }
                    self.apply_generic_custody_effect(prepare, input.effect, &unlocked, now_ms)?
                };
                sensitive_output = generic.sensitive_output;
                database_effect = generic.database_effect;
                derived_keys = generic.derived_keys;
                public_key_refs = generic.public_key_refs;
                self.advance_counter(&verified.credential_id, verified.sign_count);
                Ok(())
            }
            CeremonyKind::SealedApproval
            | CeremonyKind::CardAdd
            | CeremonyKind::CardDelete
            | CeremonyKind::CardCheckout => Err(kind_mismatch()),
        };
        effect?;
        Ok(CustodyApplyOutcome {
            sensitive_output,
            database_effect,
            derived_keys,
            rollback_provisioned_backend,
            public_key_refs,
            consume_legacy_migration,
        })
    }

    fn apply_generic_custody_effect(
        &self,
        prepare: &CustodyPrepareRequest,
        effect: GenericCustodyEffect,
        unlocked: &UnlockedWallet,
        now_ms: u64,
    ) -> Result<GenericCustodyOutcome, ProtocolError> {
        let wallet_id = prepare.wallet_id.as_ref().ok_or_else(kind_mismatch)?;
        match (prepare.ceremony_kind, effect) {
            (CeremonyKind::WalletExport, GenericCustodyEffect::WalletExport { format }) => {
                match format.unwrap_or(WalletExportFormat::LegacyBackup) {
                    WalletExportFormat::LegacyBackup => {
                        let export = WalletExportBundle {
                            wallet: self.wallet(wallet_id)?.backup(),
                            credentials: self
                                .credentials
                                .lock()
                                .values()
                                .filter(|bound| &bound.wallet_id == wallet_id)
                                .map(|bound| bound.credential.clone())
                                .collect(),
                        };
                        Ok(GenericCustodyOutcome {
                            sensitive_output: Some(Zeroizing::new(
                                serde_jcs::to_vec(&export).map_err(malformed)?,
                            )),
                            database_effect: CeremonyDatabaseEffect::None,
                            derived_keys: Vec::new(),
                            public_key_refs: Vec::new(),
                        })
                    }
                    WalletExportFormat::Bip39Mnemonic => {
                        // The words exist only in the sealed sensitive output,
                        // bound to the custody output recipient; they never
                        // enter public fields, audit, or logs.
                        let mnemonic = self
                            .wallet(wallet_id)?
                            .export_mnemonic(unlocked)
                            .map_err(|_| kind_mismatch())?;
                        Ok(GenericCustodyOutcome {
                            sensitive_output: Some(Zeroizing::new(mnemonic.as_bytes().to_vec())),
                            database_effect: CeremonyDatabaseEffect::None,
                            derived_keys: Vec::new(),
                            public_key_refs: Vec::new(),
                        })
                    }
                }
            }
            (CeremonyKind::WalletDelete, GenericCustodyEffect::WalletDelete) => {
                self.wallets.lock().remove(wallet_id);
                self.credentials
                    .lock()
                    .retain(|_, bound| &bound.wallet_id != wallet_id);
                Ok(GenericCustodyOutcome {
                    sensitive_output: None,
                    database_effect: CeremonyDatabaseEffect::None,
                    derived_keys: Vec::new(),
                    public_key_refs: Vec::new(),
                })
            }
            (CeremonyKind::BackendEnrollment, GenericCustodyEffect::BackendEnrollment) => {
                let key_ref = prepare.key_ref.as_ref().ok_or_else(kind_mismatch)?;
                if !self.engine.backend_registry().key_is_registered(key_ref)? {
                    return Err(protocol(
                        ProtocolErrorCode::KeyrefMismatch,
                        "backend enrollment key is not pinned by the selected backend",
                    ));
                }
                Ok(GenericCustodyOutcome {
                    sensitive_output: None,
                    database_effect: CeremonyDatabaseEffect::EnrollKey {
                        key_ref: key_ref.clone(),
                        petal_scope: None,
                    },
                    derived_keys: Vec::new(),
                    public_key_refs: vec![key_ref.clone()],
                })
            }
            (
                CeremonyKind::KeyDerive,
                GenericCustodyEffect::KeyDerive {
                    namespace_id,
                    grant,
                    authority_signature,
                },
            ) => {
                let root = prepare.key_ref.as_ref().ok_or_else(kind_mismatch)?;
                #[cfg(feature = "local")]
                {
                    if let Some(scope) = &prepare.petal_key_scope {
                        if namespace_id.is_some()
                            || grant.is_some()
                            || authority_signature.is_some()
                        {
                            return Err(protocol(
                                ProtocolErrorCode::BackendInvalidRequest,
                                "Petal key derivation parameters are owned by Signer",
                            ));
                        }
                        // Activate from this ceremony's own credential PRF.
                        //
                        // A Petal session is created by a KeyDerive followed by
                        // a SealedApproval that registers the derived key with
                        // the venue. Only the second activates the local
                        // backend, and they cannot be reordered because the
                        // approval registers the address this step mints. Every
                        // other activating ceremony arms the backend itself;
                        // KeyDerive was added later and never did, so on a
                        // Signer with no owner ceremony since boot this failed
                        // outright.
                        //
                        // Scoped deliberately to this branch. The enclosing
                        // block also serves WalletExport, WalletDelete,
                        // BackendEnrollment and PolicyUpdate; arming there would
                        // make all of them activation vectors.
                        self.engine.backend_registry().activate_key_blocking(
                            root,
                            unlocked.local_backend_activation_secret()?,
                        )?;
                        self.engine
                            .record_backend_activation(&scope.wallet_id, root)?;
                        // Still checked: activation can legitimately fail, and
                        // the distinct error keeps that case diagnosable.
                        self.engine
                            .require_activated_parent_key(&scope.wallet_id, root)?;
                        return self.apply_petal_key_derivation(root, scope);
                    }
                    let namespace_id = namespace_id.ok_or_else(kind_mismatch)?;
                    let grant = grant.ok_or_else(kind_mismatch)?;
                    let authority_signature = authority_signature.ok_or_else(kind_mismatch)?;
                    let description = self.engine.backend_registry().allocate_local_derived_key(
                        root,
                        &namespace_id,
                        bloom_signer_backend_local::DerivationGrant {
                            authority_kind: grant.authority_kind,
                            namespace_id: grant.namespace_id,
                            canonical_prefix: grant.canonical_prefix,
                            starting_index: grant.starting_index,
                            maximum_children: grant.maximum_children,
                        },
                        authority_signature,
                        &prepare.custody_operation_id,
                    )?;
                    let derived_key_ref = description.key_ref.clone();
                    Ok(GenericCustodyOutcome {
                        sensitive_output: Some(Zeroizing::new(
                            serde_jcs::to_vec(&description).map_err(malformed)?,
                        )),
                        database_effect: CeremonyDatabaseEffect::EnrollKey {
                            key_ref: description.key_ref.clone(),
                            petal_scope: None,
                        },
                        derived_keys: vec![DerivedKeyCommit {
                            key_ref: derived_key_ref,
                            operation_id: prepare.custody_operation_id.clone(),
                        }],
                        public_key_refs: vec![description.key_ref],
                    })
                }
                #[cfg(not(feature = "local"))]
                {
                    let _ = (root, namespace_id, grant, authority_signature);
                    Err(protocol(
                        ProtocolErrorCode::BackendUnsupported,
                        "no derivation backend is compiled",
                    ))
                }
            }
            (CeremonyKind::PolicyUpdate, GenericCustodyEffect::PolicyUpdate) => {
                Err(kind_mismatch())
            }
            (CeremonyKind::AccountAllocate, GenericCustodyEffect::AccountAllocate) => {
                let requests = prepare.derivation_requests.clone();
                if requests.is_empty() {
                    return Err(kind_mismatch());
                }
                let allocated = self.engine.allocate_bip39_accounts(
                    wallet_id,
                    &prepare.custody_operation_id,
                    &requests,
                    unlocked,
                    now_ms,
                )?;
                let derived_keys: Vec<_> = allocated
                    .iter()
                    .map(|key| DerivedKeyCommit {
                        key_ref: key.key_ref.clone(),
                        operation_id: key.operation_id.clone(),
                    })
                    .collect();
                for key in &allocated {
                    if let Err(cause) = self
                        .engine
                        .refresh_backend_enrollment(wallet_id, &key.key_ref)
                    {
                        return match self.rollback_derived_keys(&derived_keys, now_ms) {
                            Ok(()) => Err(cause),
                            Err(rollback) => Err(protocol(
                                ProtocolErrorCode::ServiceUnavailable,
                                format!(
                                    "BIP-39 account enrollment refresh failed ({cause}); fail-closed rollback also failed ({rollback})"
                                ),
                            )),
                        };
                    }
                }
                // The child descriptors are public and projected on the read
                // side from the registry entries; nothing secret leaves here.
                Ok(GenericCustodyOutcome {
                    sensitive_output: None,
                    database_effect: CeremonyDatabaseEffect::None,
                    derived_keys,
                    public_key_refs: allocated.into_iter().map(|key| key.key_ref).collect(),
                })
            }
            (CeremonyKind::AccountRetire, GenericCustodyEffect::AccountRetire) => {
                let key_ref = prepare.key_ref.as_ref().ok_or_else(kind_mismatch)?;
                self.engine
                    .retire_bip39_account(wallet_id, key_ref, now_ms)?;
                self.engine.refresh_backend_enrollment(wallet_id, key_ref)?;
                Ok(GenericCustodyOutcome {
                    sensitive_output: None,
                    database_effect: CeremonyDatabaseEffect::None,
                    derived_keys: Vec::new(),
                    public_key_refs: Vec::new(),
                })
            }
            _ => Err(kind_mismatch()),
        }
    }

    #[cfg(feature = "local")]
    fn apply_petal_key_derivation(
        &self,
        root: &bloom_signer_api::KeyRef,
        scope: &PetalKeyScope,
    ) -> Result<GenericCustodyOutcome, ProtocolError> {
        let (namespace_id, canonical_prefix) = match root.key_spec {
            bloom_signer_api::KeySpec::Secp256k1 => {
                if let Some(bloom_signer_api::DerivationRef::Bip39Multicurve { profile, .. }) =
                    &root.derivation
                {
                    if *profile != bloom_signer_api::DerivationProfile::Bip44EvmSecp256k1V1 {
                        return Err(protocol(
                            ProtocolErrorCode::BackendInvalidRequest,
                            "secp256k1 Petal keys require an EVM account parent",
                        ));
                    }
                }
                (
                    Token::new(PETAL_SUBKEY_NAMESPACE).expect("static token"),
                    PETAL_SUBKEY_PREFIX.to_owned(),
                )
            }
            bloom_signer_api::KeySpec::Ed25519 => {
                let Some(bloom_signer_api::DerivationRef::Bip39Multicurve {
                    profile: bloom_signer_api::DerivationProfile::Bip44SolanaSlip10Ed25519V1,
                    path,
                    ..
                }) = &root.derivation
                else {
                    return Err(protocol(
                        ProtocolErrorCode::BackendInvalidRequest,
                        "Ed25519 Petal keys require a registered Solana account parent",
                    ));
                };
                let components = path.split('/').collect::<Vec<_>>();
                if components.len() != 5
                    || components[0] != "m"
                    || components[1] != "44'"
                    || components[2] != "501'"
                    || components[3]
                        .strip_suffix('\'')
                        .and_then(|value| value.parse::<u32>().ok())
                        .is_none()
                    || components[4] != "0'"
                {
                    return Err(protocol(
                        ProtocolErrorCode::BackendInvalidRequest,
                        "Ed25519 Petal parent has a noncanonical Solana account path",
                    ));
                }
                (
                    Token::new(format!(
                        "petal-ed25519-{}",
                        &root.public_key_fingerprint.as_str()[..32]
                    ))
                    .map_err(malformed)?,
                    format!("{path}/{PETAL_ED25519_BRANCH}'"),
                )
            }
        };
        let grant = bloom_signer_backend_local::DerivationGrant {
            authority_kind: Token::new("ceremony").expect("static token"),
            namespace_id: namespace_id.clone(),
            canonical_prefix,
            starting_index: DecimalU64::new(0),
            maximum_children: DecimalU64::new(0x8000_0000),
        };
        let mut authority_message = DERIVATION_AUTHORITY_DOMAIN.to_vec();
        authority_message.extend_from_slice(&serde_jcs::to_vec(&grant).map_err(malformed)?);
        let authority_signature =
            Base64UrlBytes::from_bytes(&self.signing_key.sign(&authority_message).to_bytes());
        self.engine
            .backend_registry()
            .configure_local_derivation_namespace(
                root,
                grant.clone(),
                authority_signature.clone(),
            )?;
        let description = self.engine.backend_registry().allocate_local_derived_key(
            root,
            &namespace_id,
            grant,
            authority_signature,
            &scope.custody_operation_id,
        )?;
        let derived_key_ref = description.key_ref.clone();
        Ok(GenericCustodyOutcome {
            sensitive_output: None,
            database_effect: CeremonyDatabaseEffect::EnrollKey {
                key_ref: description.key_ref.clone(),
                petal_scope: Some(scope.clone()),
            },
            derived_keys: vec![DerivedKeyCommit {
                key_ref: derived_key_ref,
                operation_id: scope.custody_operation_id.clone(),
            }],
            public_key_refs: vec![description.key_ref],
        })
    }

    fn rollback_derived_keys(
        &self,
        derived: &[DerivedKeyCommit],
        now_ms: u64,
    ) -> Result<(), ProtocolError> {
        if derived.is_empty() {
            return Ok(());
        }
        #[cfg(feature = "local")]
        {
            let mut first_error = None;
            for derived in derived {
                if let Err(error) = self
                    .engine
                    .tombstone_failed_bip39_account(&derived.key_ref, now_ms)
                {
                    first_error.get_or_insert(error);
                }
                if let Err(error) = self
                    .engine
                    .backend_registry()
                    .rollback_local_derived_key(&derived.key_ref)
                {
                    first_error.get_or_insert(error);
                }
            }
            match first_error {
                Some(error) => Err(error),
                None => Ok(()),
            }
        }
        #[cfg(not(feature = "local"))]
        {
            let _ = now_ms;
            Err(protocol(
                ProtocolErrorCode::ServiceUnavailable,
                "derived-key rollback backend is unavailable",
            ))
        }
    }

    fn rollback_provisioned_backend(&self, key_ref: Option<&bloom_signer_api::KeyRef>) {
        let Some(key_ref) = key_ref else {
            return;
        };
        #[cfg(feature = "local")]
        self.engine
            .backend_registry()
            .remove_local_wallet_backend(key_ref);
    }

    fn rollback_failed_custody_apply(
        &self,
        derived: &[DerivedKeyCommit],
        provisioned_backend: Option<&bloom_signer_api::KeyRef>,
        before: CustodySnapshot,
        now_ms: u64,
        cause: ProtocolError,
    ) -> ProtocolError {
        let rollback = self.rollback_derived_keys(derived, now_ms);
        self.rollback_provisioned_backend(provisioned_backend);
        let restore = self.restore_custody_snapshot(before);
        match (rollback, restore) {
            (Ok(()), Ok(())) => cause,
            (rollback, restore) => {
                let failures = [
                    rollback
                        .err()
                        .map(|error| format!("derived-key rollback: {error}")),
                    restore
                        .err()
                        .map(|error| format!("custody snapshot restore: {error}")),
                ]
                .into_iter()
                .flatten()
                .collect::<Vec<_>>()
                .join("; ");
                protocol(
                    ProtocolErrorCode::ServiceUnavailable,
                    format!(
                        "custody apply failed ({cause}); fail-closed cleanup failed ({failures})"
                    ),
                )
            }
        }
    }

    fn decrypt_custody_input(
        &self,
        prepare: &CustodyPrepareRequest,
        contribution: &CustodySignerContribution,
        complete: &CustodyCompleteRequest,
        recipient: Option<HpkeRecipient>,
        credential_id: Option<&Base64UrlBytes>,
    ) -> Result<SecretBytes, ProtocolError> {
        let envelope = complete.encrypted_input.as_ref().ok_or_else(|| {
            protocol(
                ProtocolErrorCode::BackendInvalidRequest,
                "custody workflow requires encrypted input",
            )
        })?;
        let aad = CustodyHpkeAad {
            surface: contribution.surface.clone(),
            ceremony_id: contribution.ceremony_id.clone(),
            ceremony_kind: contribution.ceremony_kind,
            custody_operation_id: contribution.custody_operation_id.clone(),
            signer_nonce: contribution.signer_nonce.clone(),
            signer_contribution_digest: contribution.digest()?,
            wallet_id: contribution.wallet_id.clone(),
            key_ref: contribution.key_ref.clone(),
            credential_id: credential_id.cloned(),
            expected_input_class: prepare.expected_input_class.clone(),
        }
        .canonical_bytes()?;
        recipient
            .ok_or_else(replay)?
            .open(envelope, CUSTODY_INPUT_INFO, &aad)
    }

    fn bound_credential(
        &self,
        credential_id: &Base64UrlBytes,
        wallet_id: &Token,
    ) -> Result<BoundCredential, ProtocolError> {
        self.credentials
            .lock()
            .get(credential_id.encoded())
            .filter(|bound| &bound.wallet_id == wallet_id)
            .cloned()
            .ok_or_else(|| {
                protocol(
                    ProtocolErrorCode::UnauthenticatedPeer,
                    "credential is not bound to the requested wallet",
                )
            })
    }

    fn advance_counter(&self, credential_id: &Base64UrlBytes, sign_count: u32) {
        if let Some(bound) = self.credentials.lock().get_mut(credential_id.encoded()) {
            bound.credential.sign_count = DecimalU64::new(u64::from(sign_count));
        }
    }

    fn wallet(&self, wallet_id: &Token) -> Result<Arc<WalletCustody>, ProtocolError> {
        self.wallets.lock().get(wallet_id).cloned().ok_or_else(|| {
            protocol(
                ProtocolErrorCode::ApprovalNotFound,
                "wallet custody state is unavailable",
            )
        })
    }

    fn custody_snapshot(&self) -> CustodySnapshot {
        let wallets = self
            .wallets
            .lock()
            .values()
            .map(|wallet| wallet.backup())
            .collect();
        let credentials = self
            .credentials
            .lock()
            .values()
            .map(|bound| (bound.wallet_id.clone(), bound.credential.clone()))
            .collect();
        (wallets, credentials)
    }

    fn restore_custody_snapshot(&self, snapshot: CustodySnapshot) -> Result<(), ProtocolError> {
        let wallets = snapshot
            .0
            .into_iter()
            .map(|backup| {
                Ok((
                    backup.wallet_id.clone(),
                    Arc::new(WalletCustody::restore(backup)?),
                ))
            })
            .collect::<Result<BTreeMap<_, _>, ProtocolError>>()?;
        let credentials = snapshot
            .1
            .into_iter()
            .map(|(wallet_id, credential)| {
                (
                    credential.credential_id.encoded().to_owned(),
                    BoundCredential {
                        wallet_id,
                        credential,
                    },
                )
            })
            .collect();
        *self.wallets.lock() = wallets;
        *self.credentials.lock() = credentials;
        Ok(())
    }

    fn require_no_live_wallet_session(&self, wallet_id: &Token) -> Result<(), ProtocolError> {
        if self
            .pending
            .lock()
            .values()
            .any(|pending| match &pending.request {
                PendingRequest::Approval(request) => &request.terms.wallet_id == wallet_id,
                PendingRequest::Custody(request) => request.wallet_id.as_ref() == Some(wallet_id),
                PendingRequest::PolicyUpdate(request) => &request.update.wallet_id == wallet_id,
            })
        {
            // A time-based bound like the Broker's own: the wallet admits
            // one creation once its live ceremony ends. `QUOTA_EXCEEDED`
            // would read as request exhaustion to every caller above.
            return Err(protocol(
                ProtocolErrorCode::CeremonyRateLimited,
                "wallet already has a live ceremony",
            ));
        }
        Ok(())
    }

    fn authority_generation(&self, wallet_id: Option<&Token>) -> u64 {
        wallet_id
            .and_then(|id| self.wallets.lock().get(id).cloned())
            .map_or(0, |wallet| wallet.credential_authority_generation())
    }

    fn options_for_approval(
        &self,
        wallet_id: &Token,
        surface: &SurfaceRef,
    ) -> CeremonyWebAuthnOptions {
        self.options_for_wallet(Some(wallet_id), surface)
    }

    fn options_for_wallet(
        &self,
        wallet_id: Option<&Token>,
        surface: &SurfaceRef,
    ) -> CeremonyWebAuthnOptions {
        let allowed_credentials = wallet_id
            .map(|wallet_id| {
                self.credentials
                    .lock()
                    .values()
                    .filter(|bound| {
                        &bound.wallet_id == wallet_id && &bound.credential.surface == surface
                    })
                    .map(|bound| CredentialPrfInput {
                        credential_id: bound.credential.credential_id.clone(),
                        prf_salt: bound.credential.prf_salt.clone(),
                    })
                    .collect()
            })
            .unwrap_or_default();
        CeremonyWebAuthnOptions {
            allowed_credentials,
            registration_user_handle: None,
            registration_prf_salt: None,
        }
    }

    fn options_for_pending(&self, pending: &PendingCeremony) -> CeremonyWebAuthnOptions {
        if matches!(&pending.request, PendingRequest::Custody(request)
            if request.ceremony_kind == CeremonyKind::WalletRecovery)
        {
            return CeremonyWebAuthnOptions {
                allowed_credentials: Vec::new(),
                registration_user_handle: pending
                    .credential_creation
                    .as_ref()
                    .map(|creation| creation.user_handle.clone()),
                registration_prf_salt: pending
                    .credential_creation
                    .as_ref()
                    .map(|creation| creation.prf_salt.clone()),
            };
        }
        pending
            .legacy_migration
            .as_ref()
            .map(|legacy| CeremonyWebAuthnOptions {
                allowed_credentials: vec![CredentialPrfInput {
                    credential_id: legacy.credential.credential_id.clone(),
                    prf_salt: legacy.credential.prf_salt.clone(),
                }],
                registration_user_handle: None,
                registration_prf_salt: None,
            })
            .or_else(|| {
                pending
                    .registration
                    .as_ref()
                    .map(|registration| CeremonyWebAuthnOptions {
                        allowed_credentials: Vec::new(),
                        registration_user_handle: Some(registration.user_handle.clone()),
                        registration_prf_salt: Some(registration.prf_salt.clone()),
                    })
            })
            .or_else(|| {
                pending.credential_creation.as_ref().map(|creation| {
                    let mut options = match &pending.request {
                        PendingRequest::Approval(request) => self
                            .options_for_wallet(Some(&request.terms.wallet_id), &request.surface),
                        PendingRequest::Custody(request) => {
                            self.options_for_wallet(request.wallet_id.as_ref(), &request.surface)
                        }
                        PendingRequest::PolicyUpdate(request) => self.options_for_wallet(
                            Some(&request.update.wallet_id),
                            &request.custody.surface,
                        ),
                    };
                    options.registration_user_handle = Some(creation.user_handle.clone());
                    options.registration_prf_salt = Some(creation.prf_salt.clone());
                    options
                })
            })
            .unwrap_or_else(|| match &pending.request {
                PendingRequest::Approval(request) => {
                    self.options_for_wallet(Some(&request.terms.wallet_id), &request.surface)
                }
                PendingRequest::Custody(request) => {
                    self.options_for_wallet(request.wallet_id.as_ref(), &request.surface)
                }
                PendingRequest::PolicyUpdate(request) => self
                    .options_for_wallet(Some(&request.update.wallet_id), &request.custody.surface),
            })
    }

    fn verification_credentials_for_pending(
        &self,
        pending: &PendingCeremony,
    ) -> Vec<WebAuthnCredential> {
        if matches!(&pending.request, PendingRequest::Custody(request)
            if request.ceremony_kind == CeremonyKind::WalletRecovery)
        {
            return Vec::new();
        }
        if let Some(legacy) = &pending.legacy_migration {
            return vec![legacy.credential.clone()];
        }
        let options = self.options_for_pending(pending);
        let wallet_id = match &pending.request {
            PendingRequest::Approval(request) => Some(&request.terms.wallet_id),
            PendingRequest::Custody(request) => request.wallet_id.as_ref(),
            PendingRequest::PolicyUpdate(request) => Some(&request.update.wallet_id),
        };
        let Some(wallet_id) = wallet_id else {
            return Vec::new();
        };
        options
            .allowed_credentials
            .into_iter()
            .filter_map(|allowed| self.credential(wallet_id, &allowed.credential_id).ok())
            .collect()
    }

    fn new_credential_creation(
        &self,
        wallet_id: Option<&Token>,
        surface: &SurfaceRef,
    ) -> CredentialCreation {
        let existing_user_handle = wallet_id.and_then(|wallet_id| {
            self.credentials
                .lock()
                .values()
                .find(|bound| &bound.wallet_id == wallet_id && &bound.credential.surface == surface)
                .map(|bound| bound.credential.user_handle.clone())
        });
        CredentialCreation {
            user_handle: existing_user_handle
                .unwrap_or_else(|| Base64UrlBytes::from_bytes(&random_32())),
            prf_salt: Base64UrlBytes::from_bytes(&random_32()),
        }
    }

    fn validate_seed_profile_and_allocation(
        &self,
        request: &CustodyPrepareRequest,
    ) -> Result<(), ProtocolError> {
        // wallet_seed_profile is legal only for wallet creation ceremonies.
        if request.wallet_seed_profile.is_some()
            && !matches!(
                request.ceremony_kind,
                CeremonyKind::WalletRegistration | CeremonyKind::WalletImport
            )
        {
            return Err(protocol(
                ProtocolErrorCode::CeremonyKindMismatch,
                "wallet_seed_profile is valid only for registration and import",
            ));
        }
        // New wallets are always BIP-39; the imported-scalar profile exists
        // only to import an existing private key, never to create one.
        if request.ceremony_kind == CeremonyKind::WalletRegistration
            && request.wallet_seed_profile
                != Some(bloom_signer_api::WalletSeedProfile::Bip39MulticurveV1)
        {
            return Err(protocol(
                ProtocolErrorCode::CeremonyKindMismatch,
                "wallet registration requires the bip39-multicurve-v1 seed profile",
            ));
        }
        // An omitted profile on import is legal only for the legacy passkey
        // migration (validated separately); an ordinary import must name its
        // profile explicitly.
        if request.ceremony_kind == CeremonyKind::WalletImport
            && request.wallet_seed_profile.is_none()
            && request.legacy_passkey_migration.is_none()
        {
            return Err(protocol(
                ProtocolErrorCode::MalformedFrame,
                "wallet import requires an explicit seed profile",
            ));
        }
        // A seed profile and a legacy passkey migration are mutually exclusive:
        // the migration decrypts a single secp256k1 scalar, while the seed
        // profile selects a BIP-39 derivation tree. Both present would let a
        // crafted request register the decrypted scalar as if it were BIP-39
        // entropy under a different derivation tree than the migration receipt
        // authorized.
        reject_seed_profile_with_migration(request)?;
        // Derivation requests are legal only for AccountAllocate, which needs
        // exactly one shape of them plus an authoritative wallet ID.
        request.validate_derivation_requests()?;
        if request.ceremony_kind == CeremonyKind::AccountRetire && request.key_ref.is_none() {
            return Err(protocol(
                ProtocolErrorCode::MalformedFrame,
                "AccountRetire requires the derived-account KeyRef",
            ));
        }
        // A bip39 wallet can only be provisioned on the local derivation
        // backend. Reject the prepare early (and cleanly) when that backend is
        // not compiled into this Signer artifact.
        if request.wallet_seed_profile
            == Some(bloom_signer_api::WalletSeedProfile::Bip39MulticurveV1)
        {
            #[cfg(not(feature = "local"))]
            {
                return Err(protocol(
                    ProtocolErrorCode::BackendUnsupported,
                    "bip39 wallets require the local derivation backend",
                ));
            }
        }
        Ok(())
    }

    fn sign_contribution(&self, unsigned: &[u8]) -> Base64UrlBytes {
        let message = [CONTRIBUTION_DOMAIN, unsigned].concat();
        Base64UrlBytes::from_bytes(&self.signing_key.sign(&message).to_bytes())
    }

    fn verify_contribution(&self, unsigned: &[u8], signature: &Base64UrlBytes) -> bool {
        use ed25519_dalek::{Signature, Verifier as _};
        let Ok(signature) = Signature::from_slice(&signature.decode()) else {
            return false;
        };
        self.signing_key
            .verifying_key()
            .verify(&[CONTRIBUTION_DOMAIN, unsigned].concat(), &signature)
            .is_ok()
    }

    fn sign_receipt(&self, unsigned: &[u8]) -> Base64UrlBytes {
        Base64UrlBytes::from_bytes(
            &self
                .signing_key
                .sign(&[RECEIPT_DOMAIN, unsigned].concat())
                .to_bytes(),
        )
    }
}

impl RegistrationSecrets {
    fn generate(wallet_id: Token) -> Result<Self, ProtocolError> {
        let mut root = vec![0_u8; 32];
        let mut policy_seed = vec![0_u8; 32];
        let mut wkek = vec![0_u8; 32];
        let mut user_handle = vec![0_u8; 32];
        let mut prf_salt = vec![0_u8; 32];
        let mut recovery_secret = vec![0_u8; 32];
        SysRng
            .try_fill_bytes(&mut root)
            .expect("OS randomness unavailable");
        SysRng
            .try_fill_bytes(&mut policy_seed)
            .expect("OS randomness unavailable");
        SysRng
            .try_fill_bytes(&mut wkek)
            .expect("OS randomness unavailable");
        SysRng
            .try_fill_bytes(&mut user_handle)
            .expect("OS randomness unavailable");
        SysRng
            .try_fill_bytes(&mut prf_salt)
            .expect("OS randomness unavailable");
        SysRng
            .try_fill_bytes(&mut recovery_secret)
            .expect("OS randomness unavailable");
        Ok(Self {
            wallet_id,
            user_handle: Base64UrlBytes::from_bytes(&user_handle),
            prf_salt: Base64UrlBytes::from_bytes(&prf_salt),
            root: SecretBytes::new(root),
            policy_seed: SecretBytes::new(policy_seed),
            wkek: SecretBytes::new(wkek),
            recovery_id: Token::new(format!("recovery-{}", &random_digest().as_str()[..24]))?,
            recovery_secret: Base64UrlBytes::from_bytes(&recovery_secret),
        })
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawWalletImportInput {
    raw_private_key: Base64UrlBytes,
    credential_prf: Base64UrlBytes,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Bip39MnemonicImportInput {
    credential_prf: Base64UrlBytes,
    mnemonic: Zeroizing<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LegacyPasskeyPrfInput {
    credential_prf: Base64UrlBytes,
}

#[derive(Serialize)]
#[serde(deny_unknown_fields)]
struct RegistrationRecoveryOutput {
    recovery_id: Token,
    recovery_secret: Base64UrlBytes,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CredentialChangeInput {
    authority_prf: Base64UrlBytes,
    new_credential_prf: Base64UrlBytes,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RecoveryInput {
    recovery_id: Token,
    recovery_secret: Base64UrlBytes,
    new_credential_prf: Base64UrlBytes,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GenericCustodyInput {
    credential_prf: Base64UrlBytes,
    effect: GenericCustodyEffect,
}

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum GenericCustodyEffect {
    WalletExport {
        #[serde(default)]
        format: Option<WalletExportFormat>,
    },
    WalletDelete,
    BackendEnrollment,
    KeyDerive {
        #[serde(default)]
        namespace_id: Option<Token>,
        #[serde(default)]
        grant: Option<DerivationGrantInput>,
        #[serde(default)]
        authority_signature: Option<Base64UrlBytes>,
    },
    AccountAllocate,
    AccountRetire,
    PolicyUpdate,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
enum WalletExportFormat {
    LegacyBackup,
    Bip39Mnemonic,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DerivationGrantInput {
    authority_kind: Token,
    namespace_id: Token,
    canonical_prefix: String,
    starting_index: DecimalU64,
    maximum_children: DecimalU64,
}

#[derive(Serialize)]
#[serde(deny_unknown_fields)]
struct WalletExportBundle {
    wallet: WalletCustodyBackup,
    credentials: Vec<WebAuthnCredential>,
}

#[derive(Serialize)]
struct CustodyReceiptPreimage<'a> {
    ceremony_id: &'a Digest32,
    ceremony_kind: CeremonyKind,
    operation_id: &'a OperationId,
    public_binding_digest: &'a Digest32,
    completed_at_ms: u64,
}

fn required_phases(kind: CeremonyKind, legacy_passkey_import: bool) -> Vec<CeremonyPhase> {
    if legacy_passkey_import {
        return vec![CeremonyPhase::Approve];
    }
    match kind {
        CeremonyKind::WalletRegistration
        | CeremonyKind::WalletImport
        | CeremonyKind::WalletRecovery => {
            vec![CeremonyPhase::RegisterCredential, CeremonyPhase::ConfirmPrf]
        }
        CeremonyKind::CredentialAdd | CeremonyKind::CredentialReplace => vec![
            CeremonyPhase::Approve,
            CeremonyPhase::RegisterCredential,
            CeremonyPhase::ConfirmPrf,
        ],
        _ => vec![CeremonyPhase::Approve],
    }
}

fn assertion_only(
    proof: &WebAuthnCeremonyProof,
) -> Result<&bloom_signer_api::WebAuthnAssertion, ProtocolError> {
    match proof {
        WebAuthnCeremonyProof::Assertion { assertion } => Ok(assertion),
        _ => Err(kind_mismatch()),
    }
}

fn credential_wrap_key(
    prf: &SecretBytes,
    wallet_id: &Token,
    credential_id: &Base64UrlBytes,
) -> Result<SecretBytes, ProtocolError> {
    #[derive(Serialize)]
    struct Salt<'a> {
        wallet_id: &'a Token,
        credential_id: &'a Base64UrlBytes,
    }
    let salt: [u8; 32] = Sha256::digest(
        serde_jcs::to_vec(&Salt {
            wallet_id,
            credential_id,
        })
        .map_err(malformed)?,
    )
    .into();
    let mut key = vec![0_u8; 32];
    Hkdf::<Sha256>::new(Some(&salt), prf.expose_to_backend())
        .expand(WRAP_INFO, &mut key)
        .map_err(|_| protocol(ProtocolErrorCode::BackendInvalidRequest, "PRF HKDF failed"))?;
    Ok(SecretBytes::new(key))
}

fn recovery_wrap_key(
    recovery_secret: &Base64UrlBytes,
    wallet_id: &Token,
) -> Result<SecretBytes, ProtocolError> {
    let mut key = vec![0_u8; 32];
    Hkdf::<Sha256>::new(
        Some(wallet_id.as_str().as_bytes()),
        &recovery_secret.decode(),
    )
    .expand(b"bloom-recovery-wallet-wrap/v1", &mut key)
    .map_err(|_| {
        protocol(
            ProtocolErrorCode::BackendInvalidRequest,
            "recovery HKDF failed",
        )
    })?;
    Ok(SecretBytes::new(key))
}

fn approval_receipt_bytes(receipt: &SignerActivationReceipt) -> Result<Vec<u8>, ProtocolError> {
    receipt.unsigned_canonical_bytes().map_err(malformed)
}

fn canonical_digest(value: &impl Serialize) -> Result<Digest32, ProtocolError> {
    Ok(Digest32::from_bytes(
        Sha256::digest(serde_jcs::to_vec(value).map_err(malformed)?).into(),
    ))
}

fn random_digest() -> Digest32 {
    Digest32::from_bytes(random_32())
}

fn cross_surface_aad(
    prepared: &CrossSurfaceSourcePrepared,
    phase: &str,
) -> Result<CrossSurfaceHpkeAad, ProtocolError> {
    Ok(CrossSurfaceHpkeAad {
        pairing_id: prepared.pairing.pairing_id.clone(),
        operation_id: prepared.pairing.operation_id.clone(),
        wallet_id: prepared.wallet_id.clone(),
        source_surface: prepared.source_surface.clone(),
        destination_surface: prepared.pairing.destination_surface.clone(),
        exact_terms_digest: prepared.pairing.exact_terms_digest.clone(),
        destination_challenge: prepared.pairing.destination_challenge.clone(),
        phase: Token::new(phase)?,
    })
}

fn random_32() -> [u8; 32] {
    let mut bytes = [0_u8; 32];
    SysRng
        .try_fill_bytes(&mut bytes)
        .expect("OS randomness unavailable");
    bytes
}

fn pending_public_status(
    operation_id: &OperationId,
    contribution: &PendingContribution,
    state: CeremonyState,
) -> CeremonyPublicStatus {
    let (ceremony_id, ceremony_kind, expires_at_ms) = match contribution {
        PendingContribution::Approval(contribution) => (
            contribution.ceremony_id.clone(),
            CeremonyKind::SealedApproval,
            contribution.expires_at_ms.clone(),
        ),
        PendingContribution::Custody(contribution) => (
            contribution.ceremony_id.clone(),
            contribution.ceremony_kind,
            contribution.expires_at_ms.clone(),
        ),
    };
    CeremonyPublicStatus {
        ceremony_id,
        ceremony_kind,
        operation_id: operation_id.clone(),
        state,
        expires_at_ms,
        ceremony_url: None,
        receipt_digest: None,
    }
}

fn committed_conflict() -> ProtocolError {
    protocol(
        ProtocolErrorCode::OperationIdConflict,
        "committed ceremony cannot be cancelled",
    )
}

fn replay() -> ProtocolError {
    protocol(
        ProtocolErrorCode::CeremonyReplay,
        "ceremony is absent, expired, or already consumed",
    )
}

fn terminal_conflict() -> ProtocolError {
    protocol(
        ProtocolErrorCode::OperationIdConflict,
        "ceremony operation ID already reached a durable terminal state or receipt",
    )
}

fn operation_conflict() -> ProtocolError {
    protocol(
        ProtocolErrorCode::OperationIdConflict,
        "ceremony operation ID was reused with different stable input",
    )
}

fn kind_mismatch() -> ProtocolError {
    protocol(
        ProtocolErrorCode::CeremonyKindMismatch,
        "ceremony proof or durable effect kind does not match preparation",
    )
}

fn malformed(error: impl std::fmt::Display) -> ProtocolError {
    protocol(ProtocolErrorCode::MalformedFrame, error.to_string())
}

fn protocol(code: ProtocolErrorCode, message: impl Into<String>) -> ProtocolError {
    ProtocolError::new(code, message)
}

/// A wallet import cannot combine a seed profile with a legacy passkey
/// migration: the former selects a BIP-39 derivation tree, the latter
/// decrypts a single secp256k1 scalar from the legacy envelope. Treating both
/// as present would register the scalar as if it were BIP-39 entropy under a
/// different tree than the migration receipt authorized.
fn reject_seed_profile_with_migration(
    request: &CustodyPrepareRequest,
) -> Result<(), ProtocolError> {
    if request.wallet_seed_profile.is_some() && request.legacy_passkey_migration.is_some() {
        return Err(protocol(
            ProtocolErrorCode::MalformedFrame,
            "wallet import cannot combine a seed profile with a legacy passkey migration",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use bloom_signer_api::{Digest32, Token};

    #[test]
    fn complete_card_rechecks_surface_before_consuming_the_operation() {
        let key = SigningKey::from_bytes(&[7; 32]);
        let engine = Arc::new(
            SignerEngine::open_in_memory(
                Token::new("broker").unwrap(),
                key.verifying_key(),
                key.verifying_key(),
                Token::new("revoke").unwrap(),
                key.clone(),
                crate::engine::SignerAuditKeys {
                    current_key_id: Token::new("audit").unwrap(),
                    current_signing_key: SigningKey::from_bytes(&[14; 32]),
                    historical_verifying_keys: BTreeMap::new(),
                },
                Arc::new(crate::registry::BackendRegistry::from_compiled(Vec::new()).unwrap()),
            )
            .unwrap(),
        );
        let service =
            SignerCeremonyService::new(engine.clone(), Token::new("ceremony").unwrap(), key)
                .unwrap();
        let operation_id = OperationId::from_bytes([8; 32]);
        let prepared = service
            .prepare_card(
                bloom_signer_api::CardPrepareRequest {
                    operation_id: operation_id.clone(),
                    surface: bloom_signer_api::legacy_local_surface(),
                    effect: bloom_signer_api::CardEffect::Add {
                        card_id: Token::new("test").unwrap(),
                        label: "Test".into(),
                    },
                },
                1000,
            )
            .unwrap();
        let persisted = engine.load_surface_status().unwrap();
        let original = service.surface_status().unwrap();
        let mut disabled = original.clone();
        disabled.surfaces[0].lifecycle = SurfaceLifecycle::Disabled;
        engine
            .commit_surface_status(persisted.as_ref(), &disabled, "test.disable")
            .unwrap();
        let empty = Base64UrlBytes::from_bytes(&[]);
        let request = CustodyCompleteRequest {
            ceremony_kind: prepared.contribution.ceremony_kind,
            custody_operation_id: operation_id.clone(),
            ceremony_id: prepared.contribution.ceremony_id,
            proof: WebAuthnCeremonyProof::Assertion {
                assertion: bloom_signer_api::WebAuthnAssertion {
                    credential_id: empty.clone(),
                    authenticator_data: empty.clone(),
                    client_data_json: empty.clone(),
                    signature: empty,
                    user_handle: None,
                },
            },
            encrypted_input: None,
            public_binding_digest: prepared.contribution.review_manifest_digest,
        };
        assert_eq!(
            service
                .complete_card(request.clone(), 1001)
                .unwrap_err()
                .code,
            ProtocolErrorCode::UnauthenticatedPeer
        );
        assert_eq!(
            service.cards.status(&operation_id, 1001).unwrap().state,
            bloom_signer_api::CardOperationState::Prepared
        );
        engine
            .commit_surface_status(Some(&disabled), &original, "test.enable")
            .unwrap();
        // Once eligible again, the invalid proof reaches custody and consumes it.
        assert!(service.complete_card(request, 1002).is_err());
        assert_ne!(
            service.cards.status(&operation_id, 1002).unwrap().state,
            bloom_signer_api::CardOperationState::Prepared
        );
    }

    fn migration() -> bloom_signer_api::LegacyPasskeyMigrationPublic {
        bloom_signer_api::LegacyPasskeyMigrationPublic {
            schema: Token::new("bloom.legacy_passkey_migration_receipt.v1").unwrap(),
            wallet_name: Token::new("legacy-wallet").unwrap(),
            address: "0x0000000000000000000000000000000000000000".into(),
            public_key_fingerprint: Digest32::from_bytes([1; 32]),
            credential_id_fingerprint: Digest32::from_bytes([2; 32]),
            legacy_format_version: 1,
            bundle_digest: Digest32::from_bytes([3; 32]),
            policy_mode: Token::new("restrictive_current_policy").unwrap(),
        }
    }

    fn import_request() -> CustodyPrepareRequest {
        CustodyPrepareRequest {
            surface: bloom_signer_api::legacy_local_surface(),
            ceremony_kind: CeremonyKind::WalletImport,
            custody_operation_id: OperationId::from_bytes([9; 32]),
            wallet_id: Some(Token::new("wallet").unwrap()),
            key_ref: None,
            exact_terms_digest: Digest32::from_bytes([4; 32]),
            expected_input_class: Token::new("none").unwrap(),
            browser_output_recipient_key: None,
            petal_key_scope: None,
            legacy_passkey_migration: None,
            derivation_requests: Vec::new(),
            wallet_seed_profile: None,
        }
    }

    #[test]
    fn seed_profile_and_legacy_migration_are_mutually_exclusive() {
        let mut request = import_request();
        request.legacy_passkey_migration = Some(migration());
        assert!(reject_seed_profile_with_migration(&request).is_ok());

        request.wallet_seed_profile = Some(bloom_signer_api::WalletSeedProfile::Bip39MulticurveV1);
        let error = reject_seed_profile_with_migration(&request).unwrap_err();
        assert_eq!(error.code, ProtocolErrorCode::MalformedFrame);

        // A seed profile alone (no migration) is fine.
        let mut mnemonic_only = import_request();
        mnemonic_only.wallet_seed_profile =
            Some(bloom_signer_api::WalletSeedProfile::Bip39MulticurveV1);
        assert!(reject_seed_profile_with_migration(&mnemonic_only).is_ok());
    }
}
