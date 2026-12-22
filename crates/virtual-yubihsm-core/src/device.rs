mod administration;
mod asymmetric;
mod authorization;
mod session_objects;
mod symmetric;
mod wrapped_objects;
mod wrapping;
use wrapped_objects::*;

use crate::object::StoredObjectRecord;
use crate::{
    Algorithm, AuthenticationKeyMaterial, Capability, CapabilitySet, CommandCode, DeviceError,
    FirmwareProfile, Frame, ObjectInfo, ObjectKey, ObjectMaterial, ObjectRecord, ObjectType,
    Result, SessionAuthorization, SessionObjectCommand,
    request::*,
    session::{
        AUTHENTICATION_ALGORITHM_AES128_YUBICO, AUTHENTICATION_ALGORITHM_EC_P256, CHALLENGE_LENGTH,
        P256_PUBLIC_KEY_LENGTH, SecureSession, SessionEntry, random_secret_key,
        secure_response_data_fits, secure_response_fits,
    },
    session_object::{
        FLAG_DERIVE, FLAG_READABLE, FLAG_VERIFY, SessionObject, SessionObjectKind, SessionObjects,
    },
    wire::{Reader as WireReader, decode as decode_request},
};
use ciborium::Value as CborValue;
use const_oid::ObjectIdentifier;
use der::{
    Decode, Encode, Sequence,
    asn1::{BitString, OctetString},
};
use serde::{Deserialize, Serialize};
use software_key_core::{
    certificate_signing::{CertificateSignature, CertificateSigner, subject_public_key_info},
    counter_kdf::cmac_counter_kdf,
    digest::{HashAlgorithm, x963_kdf},
    hybrid_kem::{HybridKemPrivateKey, hybrid_kem_encapsulate},
    rsa_signing::RsaHashAlgorithm,
    secure_channel::yubico_password_kdf,
    software_key_agreement::{MontgomeryCurve, SoftwareMontgomeryKey, derive_with_signing_key},
    software_signing::{
        EcCurve, EdwardsCurve, KeyKind, SignatureScheme, SoftwarePublicKey, SoftwareSigningKey,
    },
    software_symmetric::{
        AES_BLOCK_SIZE, AES_CCM_NONCE_SIZE, AES_CCM_TAG_SIZE, aes_cmac, decrypt_aes_cbc,
        decrypt_aes_ccm, decrypt_aes_ecb, decrypt_yubico_otp_aead, encrypt_aes_cbc,
        encrypt_aes_ccm, encrypt_aes_ecb, encrypt_yubico_otp_aead, unwrap_aes_kwp, wrap_aes_kwp,
    },
};
use spki::{AlgorithmIdentifierOwned, SubjectPublicKeyInfoOwned};
use std::{collections::BTreeMap, io::Cursor};
use std::{
    str::FromStr,
    time::{Duration, Instant},
};
use subtle::ConstantTimeEq;
use x509_cert::{
    builder::{Builder, CertificateBuilder, profile::BuilderProfile},
    certificate::TbsCertificate,
    ext::{
        Extension, ToExtension,
        pkix::{BasicConstraints, KeyUsage, KeyUsages},
    },
    name::Name,
    serial_number::SerialNumber,
    time::Validity,
};
use zeroize::Zeroizing;

const MAX_OBJECTS: usize = 256;
const STORAGE_PAGES: usize = 1024;
const STORAGE_PAGE_SIZE: usize = 126;
const MAX_SESSIONS: u8 = 16;
const SESSION_INACTIVITY_TIMEOUT: Duration = Duration::from_secs(30);
const DEFAULT_AUTHENTICATION_ALGORITHM: u8 = AUTHENTICATION_ALGORITHM_AES128_YUBICO;
const OPAQUE_DATA_ALGORITHM: u8 = 30;
const PERSISTENT_STATE_SCHEMA: &str = "virtual-yubihsm-state";
const PERSISTENT_STATE_VERSION: u16 = 3;
const WRAPPED_OBJECT_SCHEMA: &str = "virtual-yubihsm-object";
const WRAPPED_OBJECT_VERSION: u8 = 1;
const WRAPPED_MATERIAL_SECRET: u8 = 0;
const WRAPPED_MATERIAL_PKCS8: u8 = 1;
const WRAPPED_MATERIAL_OPAQUE: u8 = 2;
const WRAPPED_MATERIAL_PUBLIC: u8 = 3;
const WRAPPED_MATERIAL_AUTHENTICATION_SYMMETRIC: u8 = 4;
const WRAPPED_MATERIAL_AUTHENTICATION_ASYMMETRIC: u8 = 5;
const WRAPPED_MATERIAL_OTP_AEAD: u8 = 6;
const OPTION_FORCE_AUDIT: u8 = 0x01;
const OPTION_COMMAND_AUDIT: u8 = 0x03;
const OPTION_ALGORITHM_TOGGLE: u8 = 0x04;
const OPTION_FIPS_MODE: u8 = 0x05;
const OPTION_OFF: u8 = 0;
const OPTION_ON: u8 = 1;
const OPTION_FIX: u8 = 2;

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct DeviceConfig {
    /// Disable the simulated hardware object and page limits explicitly.
    #[serde(default)]
    pub unlimited_storage: bool,
    pub version: [u8; 3],
    pub serial: u32,
    pub log_capacity: u8,
    pub algorithms: Vec<u8>,
    pub part_number: [u8; 13],
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
struct DeviceOptions {
    force_audit: u8,
    command_audit: BTreeMap<u8, u8>,
    algorithm_toggle: BTreeMap<u8, u8>,
    fips_mode: u8,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
struct AuditEntry {
    number: u16,
    command: u8,
    length: u16,
    session_key: u16,
    target_key: u16,
    second_key: u16,
    result: u8,
    systick: u32,
    digest: [u8; 16],
}

impl AuditEntry {
    fn encode(&self, output: &mut Vec<u8>) {
        output.extend_from_slice(&self.number.to_be_bytes());
        output.push(self.command);
        output.extend_from_slice(&self.length.to_be_bytes());
        output.extend_from_slice(&self.session_key.to_be_bytes());
        output.extend_from_slice(&self.target_key.to_be_bytes());
        output.extend_from_slice(&self.second_key.to_be_bytes());
        output.push(self.result);
        output.extend_from_slice(&self.systick.to_be_bytes());
        output.extend_from_slice(&self.digest);
    }
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
struct AuditState {
    entries: Vec<AuditEntry>,
    next_number: u16,
    systick: u32,
    previous_digest: [u8; 16],
    unlogged_boot: u16,
    unlogged_authentication: u16,
}

#[derive(Clone, Deserialize, Serialize)]
struct PersistentState {
    schema: String,
    version: u16,
    config: DeviceConfig,
    objects: Vec<StoredObjectRecord>,
    device_static_private: [u8; 32],
    state_epoch: u64,
    sequence_history: SequenceHistory,
    options: DeviceOptions,
    audit: AuditState,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
struct SequenceHistory {
    entries: BTreeMap<u16, u64>,
}

impl SequenceHistory {
    fn validate(&self) -> bool {
        self.entries.keys().all(|id| *id != 0 && *id != u16::MAX)
    }

    fn generation(&self, id: u16) -> Option<u64> {
        self.entries.get(&id).copied()
    }

    fn record(&mut self, id: u16, generation: u64) {
        self.entries.insert(id, generation);
    }

    fn clear(&mut self) {
        self.entries.clear();
    }
}

struct AttestationProfile {
    subject: Name,
    issuer: Name,
    key_agreement: bool,
    key_encipherment: bool,
    template_extensions: Vec<Extension>,
    metadata_extensions: Vec<Extension>,
}

impl BuilderProfile for AttestationProfile {
    fn get_issuer(&self, _subject: &Name) -> Name {
        self.issuer.clone()
    }

    fn get_subject(&self) -> Name {
        self.subject.clone()
    }

    fn build_extensions(
        &self,
        _subject_key: spki::SubjectPublicKeyInfoRef<'_>,
        _issuer_key: spki::SubjectPublicKeyInfoRef<'_>,
        tbs: &TbsCertificate,
    ) -> x509_cert::builder::Result<Vec<Extension>> {
        let mut extensions = self.template_extensions.clone();
        if extensions.is_empty() {
            extensions.push(
                BasicConstraints {
                    ca: false,
                    path_len_constraint: None,
                }
                .to_extension(tbs.subject(), &extensions)?,
            );
            let mut usages = KeyUsages::DigitalSignature.into();
            if self.key_agreement {
                usages |= KeyUsages::KeyAgreement;
            }
            if self.key_encipherment {
                usages |= KeyUsages::KeyEncipherment;
            }
            extensions.push(KeyUsage(usages).to_extension(tbs.subject(), &extensions)?);
        }
        extensions.extend(self.metadata_extensions.clone());
        Ok(extensions)
    }
}

impl Default for DeviceConfig {
    fn default() -> Self {
        Self {
            unlimited_storage: false,
            version: [2, 5, 0],
            serial: 12_345_678,
            log_capacity: 62,
            algorithms: Algorithm::OFFICIAL
                .into_iter()
                .chain([
                    Algorithm::X25519,
                    Algorithm::X448,
                    Algorithm::Ed448,
                    Algorithm::MlDsa44,
                    Algorithm::MlDsa65,
                    Algorithm::MlDsa87,
                    Algorithm::MlKem512,
                    Algorithm::MlKem768,
                    Algorithm::MlKem1024,
                    Algorithm::HybridMlKem768P256,
                    Algorithm::HybridMlKem768X25519,
                    Algorithm::HybridMlKem1024P384,
                    Algorithm::CompositeMlDsa44P256,
                    Algorithm::CompositeMlDsa65P384,
                    Algorithm::CompositeMlDsa87P384,
                    Algorithm::CompositeMlDsa44Ed25519,
                ])
                .filter(|algorithm| algorithm.supported_by_firmware())
                .map(|algorithm| algorithm as u8)
                .collect(),
            part_number: *b"78CLUFX5000P\0",
        }
    }
}

pub struct Device {
    config: DeviceConfig,
    objects: BTreeMap<ObjectKey, ObjectRecord>,
    sessions: BTreeMap<u8, SessionEntry>,
    device_static_private: SoftwareSigningKey,
    state_epoch: u64,
    sequence_history: SequenceHistory,
    options: DeviceOptions,
    audit: AuditState,
    persistent_change: bool,
}

impl std::fmt::Debug for Device {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Device")
            .field("serial", &self.config.serial)
            .field("objects", &self.objects.len())
            .field("sessions", &self.sessions.len())
            .finish_non_exhaustive()
    }
}

impl Device {
    pub fn factory_default(config: DeviceConfig) -> Self {
        Self::factory_default_with_device_static_private(
            config,
            random_device_static_private().expect("operating-system random source unavailable"),
        )
        .expect("generated P-256 device key is invalid")
    }

    /// Construct a device with an explicitly supplied P-256 static key.
    ///
    /// This is primarily useful for persisted device identities and
    /// deterministic compatibility fixtures. The key is copied into
    /// zeroizing device storage and is never exposed again.
    pub fn factory_default_with_device_static_private(
        config: DeviceConfig,
        device_static_private: [u8; 32],
    ) -> Result<Self> {
        let device_static_private = SoftwareSigningKey::from_serialized_for_kind(
            KeyKind::Ec(EcCurve::P256),
            &device_static_private,
        )
        .map_err(|_| DeviceError::InvalidData)?;
        let mut device = Self {
            config,
            objects: BTreeMap::new(),
            sessions: BTreeMap::new(),
            device_static_private,
            state_epoch: 0,
            sequence_history: SequenceHistory::default(),
            options: DeviceOptions::default(),
            audit: AuditState {
                next_number: 1,
                ..AuditState::default()
            },
            persistent_change: false,
        };
        device.install_factory_authentication_key();
        Ok(device)
    }

    /// Process one complete YubiHSM connector message.
    pub fn handle_encoded(&mut self, encoded: &[u8]) -> Vec<u8> {
        let response = match Frame::parse(encoded) {
            Ok(request) => self.handle_frame(request),
            Err(error) => Frame::error(error),
        };
        response.encode()
    }

    /// Process a message while allowing a transport or compatibility fixture
    /// to handle selected decrypted commands. Returning `None` delegates the
    /// command to the built-in device implementation.
    ///
    /// The core always enforces the command's session capability before the
    /// handler runs. A handler which overrides an object command remains
    /// responsible for the selected object's capabilities and domains.
    pub fn handle_encoded_with<F>(&mut self, encoded: &[u8], mut handler: F) -> Vec<u8>
    where
        F: FnMut(SessionAuthorization, &Frame) -> Option<Frame>,
    {
        let response = match Frame::parse(encoded) {
            Ok(request) => self.handle_frame_with(request, &mut handler),
            Err(error) => Frame::error(error),
        };
        response.encode()
    }

    /// Process a message with the built-in implementation and observe the
    /// decrypted command and response. The observer cannot replace device
    /// behavior, so authorization, auditing, and state changes remain owned by
    /// the core. This is intended for transport-adjacent effects such as a
    /// physical activity display.
    pub fn handle_encoded_observing<O>(&mut self, encoded: &[u8], mut observer: O) -> Vec<u8>
    where
        O: FnMut(SessionAuthorization, &Frame, &Frame),
    {
        let response = match Frame::parse(encoded) {
            Ok(request) => self.handle_frame_with_hooks(request, &mut |_, _| None, &mut observer),
            Err(error) => Frame::error(error),
        };
        response.encode()
    }

    /// Process one complete outer protocol frame.
    pub fn handle_frame(&mut self, request: Frame) -> Frame {
        self.handle_frame_with(request, &mut |_, _| None)
    }

    fn handle_frame_with<F>(&mut self, request: Frame, handler: &mut F) -> Frame
    where
        F: FnMut(SessionAuthorization, &Frame) -> Option<Frame>,
    {
        self.handle_frame_with_hooks(request, handler, &mut |_, _, _| {})
    }

    fn handle_frame_with_hooks<F, O>(
        &mut self,
        request: Frame,
        handler: &mut F,
        observer: &mut O,
    ) -> Frame
    where
        F: FnMut(SessionAuthorization, &Frame) -> Option<Frame>,
        O: FnMut(SessionAuthorization, &Frame, &Frame),
    {
        self.expire_inactive_sessions(Instant::now());
        let result = match CommandCode::from_byte(request.command) {
            Some(
                CommandCode::Echo | CommandCode::GetDeviceInfo | CommandCode::GetDevicePublicKey,
            ) => {
                return self.execute_plain(&request);
            }
            Some(CommandCode::CreateSession) => self.create_session(&request),
            Some(CommandCode::AuthenticateSession) => self.authenticate_session(&request),
            Some(CommandCode::SessionMessage) => {
                self.session_message_with(&request, handler, observer)
            }
            Some(_) => Err(DeviceError::InvalidCommand),
            None => Err(DeviceError::InvalidCommand),
        };
        result.unwrap_or_else(Frame::error)
    }

    pub fn session_authorization(
        &self,
        authentication_key_id: u16,
    ) -> Result<SessionAuthorization> {
        let record = self
            .objects
            .get(&ObjectKey {
                object_type: ObjectType::AuthenticationKey,
                id: authentication_key_id,
            })
            .ok_or(DeviceError::ObjectNotFound)?;
        if !matches!(record.material, ObjectMaterial::Authentication(_)) {
            return Err(DeviceError::InvalidData);
        }
        Ok(SessionAuthorization {
            authentication_key_id,
            capabilities: record.info.capabilities,
            delegated_capabilities: record.info.delegated_capabilities,
            domains: record.info.domains,
        })
    }

    pub fn authentication_key_material(
        &self,
        authentication_key_id: u16,
    ) -> Result<&AuthenticationKeyMaterial> {
        match &self
            .objects
            .get(&ObjectKey {
                object_type: ObjectType::AuthenticationKey,
                id: authentication_key_id,
            })
            .ok_or(DeviceError::ObjectNotFound)?
            .material
        {
            ObjectMaterial::Authentication(material) => Ok(material),
            _ => Err(DeviceError::InvalidData),
        }
    }

    /// Handle a command that is valid outside a secure session.
    pub fn execute_plain(&self, request: &Frame) -> Frame {
        let result = self
            .execute_plain_or_authenticated(request)
            .unwrap_or(Err(DeviceError::InvalidCommand));
        match result {
            Ok(data) => Frame::response(request.command, data),
            Err(error) => Frame::error(error),
        }
    }

    /// Commands accepted both directly and inside an authenticated session.
    fn execute_plain_or_authenticated(&self, request: &Frame) -> Option<Result<Vec<u8>>> {
        Some(match CommandCode::from_byte(request.command)? {
            CommandCode::Echo => {
                decode_request::<EchoRequest>(&request.data).map(|request| request.data.to_vec())
            }
            CommandCode::GetDeviceInfo => self.get_device_info(&request.data),
            CommandCode::GetDevicePublicKey => self.get_device_public_key(&request.data),
            _ => return None,
        })
    }

    fn create_session(&mut self, request: &Frame) -> Result<Frame> {
        let decoded = decode_request::<CreateSessionRequest>(&request.data)?;
        let authentication_key_id = decoded.authentication_key_id;
        let authorization = self.session_authorization(authentication_key_id)?;
        let result = (|| {
            let material = self
                .authentication_key_material(authentication_key_id)?
                .clone();
            let sid = (0..MAX_SESSIONS)
                .find(|sid| !self.sessions.contains_key(sid))
                .ok_or(DeviceError::SessionsFull)?;

            match &material {
                AuthenticationKeyMaterial::Symmetric(static_keys) => {
                    if decoded.host_challenge_or_public_key.len() != CHALLENGE_LENGTH {
                        return Err(DeviceError::WrongLength);
                    }
                    let mut card_challenge = [0; CHALLENGE_LENGTH];
                    getrandom::fill(&mut card_challenge).map_err(|_| DeviceError::StorageFailed)?;
                    let (secure, card_cryptogram, expected_host_cryptogram) =
                        SecureSession::begin_symmetric(
                            sid,
                            static_keys,
                            decoded.host_challenge_or_public_key,
                            card_challenge,
                        )?;
                    self.sessions.insert(
                        sid,
                        SessionEntry {
                            authorization,
                            secure,
                            expected_host_cryptogram: Some(expected_host_cryptogram),
                            authenticated: false,
                            last_activity: Instant::now(),
                            objects: SessionObjects::default(),
                        },
                    );
                    let mut response = Vec::with_capacity(1 + CHALLENGE_LENGTH + 8);
                    response.push(sid);
                    response.extend_from_slice(&card_challenge);
                    response.extend_from_slice(&card_cryptogram);
                    Ok(Frame::response(CommandCode::CreateSession as u8, response))
                }
                AuthenticationKeyMaterial::Asymmetric(host_static_public) => {
                    if decoded.host_challenge_or_public_key.len() != P256_PUBLIC_KEY_LENGTH {
                        return Err(DeviceError::WrongLength);
                    }
                    let (secure, device_ephemeral_public, receipt) =
                        SecureSession::begin_asymmetric(
                            sid,
                            &self.device_static_private,
                            host_static_public,
                            decoded.host_challenge_or_public_key,
                        )?;
                    self.sessions.insert(
                        sid,
                        SessionEntry {
                            authorization,
                            secure,
                            expected_host_cryptogram: None,
                            authenticated: true,
                            last_activity: Instant::now(),
                            objects: SessionObjects::default(),
                        },
                    );
                    let mut response = Vec::with_capacity(1 + P256_PUBLIC_KEY_LENGTH + 16);
                    response.push(sid);
                    response.extend_from_slice(&device_ephemeral_public);
                    response.extend_from_slice(&receipt);
                    self.record_unlogged_authentication_if_full();
                    Ok(Frame::response(CommandCode::CreateSession as u8, response))
                }
            }
        })();
        if self.should_audit(CommandCode::CreateSession) {
            let result_code = result
                .as_ref()
                .err()
                .copied()
                .map_or(0, |error| error as u8);
            self.append_audit_entry(
                authorization,
                CommandCode::CreateSession,
                request,
                result_code,
            );
        }
        result
    }

    fn authenticate_session(&mut self, request: &Frame) -> Result<Frame> {
        let sid = decode_request::<AuthenticateSessionRequest>(&request.data)?
            .0
            .session_id;
        let mut entry = self
            .sessions
            .remove(&sid)
            .ok_or(DeviceError::InvalidSession)?;
        let authorization = entry.authorization;
        let result = (|| {
            if entry.authenticated {
                return Err(DeviceError::InvalidSession);
            }
            let expected = entry
                .expected_host_cryptogram
                .take()
                .ok_or(DeviceError::AuthenticationFailed)?;
            entry.secure.authenticate_symmetric(request, &expected)?;
            entry.authenticated = true;
            entry.last_activity = Instant::now();
            self.sessions.insert(sid, entry);
            self.record_unlogged_authentication_if_full();
            Ok(Frame::response(
                CommandCode::AuthenticateSession as u8,
                Vec::new(),
            ))
        })();
        if self.should_audit(CommandCode::AuthenticateSession) {
            let result_code = result
                .as_ref()
                .err()
                .copied()
                .map_or(0, |error| error as u8);
            self.append_audit_entry(
                authorization,
                CommandCode::AuthenticateSession,
                request,
                result_code,
            );
        }
        result
    }

    fn session_message_with<F, O>(
        &mut self,
        request: &Frame,
        handler: &mut F,
        observer: &mut O,
    ) -> Result<Frame>
    where
        F: FnMut(SessionAuthorization, &Frame) -> Option<Frame>,
        O: FnMut(SessionAuthorization, &Frame, &Frame),
    {
        let sid = decode_request::<SessionMessageRequest>(&request.data)?
            .0
            .session_id;
        let mut entry = self
            .sessions
            .remove(&sid)
            .ok_or(DeviceError::InvalidSession)?;
        if !entry.authenticated {
            return Err(DeviceError::InvalidSession);
        }
        let inner = entry.secure.decrypt_request(request)?;
        let authorization_error = CommandCode::from_byte(inner.command)
            .and_then(CommandCode::required_session_capability)
            .and_then(|required| entry.authorization.require_capability(required).err());
        let handled_response = match authorization_error {
            Some(error) => Some(Frame::error(error)),
            None => handler(entry.authorization, &inner),
        };
        let handled_externally = handled_response.is_some();
        let response = handled_response.unwrap_or_else(|| {
            self.execute_inner_with_session(entry.authorization, &inner, Some(&mut entry.objects))
        });
        let response = if secure_response_fits(&response) {
            response
        } else {
            Frame::error(DeviceError::WrongLength)
        };
        observer(entry.authorization, &inner, &response);
        let closes_session = matches!(
            CommandCode::from_byte(inner.command),
            Some(CommandCode::CloseSession)
        ) || (matches!(
            CommandCode::from_byte(inner.command),
            Some(CommandCode::ResetDevice)
        ) && !handled_externally
            && response.command != crate::frame::ERROR_COMMAND);
        let outer = entry.secure.encrypt_response(&response)?;
        if !closes_session {
            // Time spent executing an authenticated command is activity, not
            // idle time. Even a slow key generation gets a full idle window.
            entry.last_activity = Instant::now();
            self.sessions.insert(sid, entry);
        }
        Ok(outer)
    }

    fn get_device_public_key(&self, data: &[u8]) -> Result<Vec<u8>> {
        decode_request::<GetDevicePublicKeyRequest>(data)?;
        let SoftwarePublicKey::Ec {
            uncompressed: mut public,
            ..
        } = self.device_static_private.public_key()
        else {
            return Err(DeviceError::StorageFailed);
        };
        public[0] = AUTHENTICATION_ALGORITHM_EC_P256;
        Ok(public)
    }

    /// Execute an already decrypted session command under a snapshotted
    /// Authentication Key authorization context.
    pub fn execute_inner(&mut self, authorization: SessionAuthorization, request: &Frame) -> Frame {
        self.execute_inner_with_session(authorization, request, None)
    }

    fn execute_inner_with_session(
        &mut self,
        authorization: SessionAuthorization,
        request: &Frame,
        objects: Option<&mut SessionObjects>,
    ) -> Frame {
        let command = CommandCode::from_byte(request.command)
            .filter(|command| command.supported_by_firmware());
        let should_audit = command.is_some_and(|command| self.should_audit(command));
        if command.is_some_and(|command| {
            !command_is_meta(command)
                && !matches!(
                    command,
                    CommandCode::GetLogEntries | CommandCode::SetLogIndex
                )
        }) && self.options.force_audit != OPTION_OFF
            && self.audit.entries.len() >= usize::from(self.config.log_capacity)
        {
            return Frame::error(DeviceError::LogFull);
        }

        let result = self
            .execute_inner_result(authorization, request, objects)
            .and_then(|data| {
                if secure_response_data_fits(data.len()) {
                    Ok(data)
                } else {
                    Err(DeviceError::WrongLength)
                }
            });
        let result_code = result
            .as_ref()
            .err()
            .copied()
            .map_or(0, |error| error as u8);
        if let Some(command) = command {
            if should_audit {
                self.append_audit_entry(authorization, command, request, result_code);
            }
            if result.is_ok() && command_changes_persistent_state(command) {
                self.persistent_change = true;
            }
        }
        match result {
            Ok(data) => Frame::response(request.command, data),
            Err(error) => Frame::error(error),
        }
    }

    pub fn object(&self, key: ObjectKey) -> Option<&ObjectRecord> {
        self.objects.get(&key)
    }

    pub fn objects(&self) -> impl Iterator<Item = &ObjectRecord> {
        self.objects.values()
    }

    /// Install or replace an object as part of trusted device provisioning.
    /// Normal protocol clients must use the authorized PUT/GENERATE commands.
    pub fn provision_object(&mut self, object: ObjectRecord) -> Result<()> {
        let mut object = object;
        object.promote_private_material()?;
        object.validate()?;
        self.check_storage_capacity(&object)?;
        let key = object.info.key();
        self.sequence_history
            .record(key.id, u64::from(object.info.sequence));
        self.objects.insert(key, object);
        self.persistent_change = true;
        Ok(())
    }

    pub fn active_session_count(&self) -> usize {
        self.sessions.len()
    }

    fn expire_inactive_sessions(&mut self, now: Instant) {
        self.sessions.retain(|_, session| {
            now.saturating_duration_since(session.last_activity) < SESSION_INACTIVITY_TIMEOUT
        });
    }

    /// Invalidate every volatile secure session without changing objects.
    pub fn clear_sessions(&mut self) {
        self.sessions.clear();
    }

    /// Encode durable device state. Secure sessions and transport counters are
    /// intentionally excluded, just as they are on a physical power cycle.
    pub fn persistent_state(&self) -> Result<Vec<u8>> {
        let objects = self
            .objects
            .values()
            .map(ObjectRecord::to_stored)
            .collect::<Result<Vec<_>>>()?;
        let device_static_private = self
            .device_static_private
            .serialized()
            .map_err(|_| DeviceError::StorageFailed)?
            .as_slice()
            .try_into()
            .map_err(|_| DeviceError::StorageFailed)?;
        let state = PersistentState {
            schema: PERSISTENT_STATE_SCHEMA.to_owned(),
            version: PERSISTENT_STATE_VERSION,
            config: self.config.clone(),
            objects,
            device_static_private,
            state_epoch: self.state_epoch,
            sequence_history: self.sequence_history.clone(),
            options: self.options.clone(),
            audit: self.audit.clone(),
        };
        let mut output = Vec::new();
        ciborium::into_writer(&state, &mut output).map_err(|_| DeviceError::StorageFailed)?;
        Ok(output)
    }

    /// Restore durable state for the configured serial number. Corrupt,
    /// foreign, or unsupported images are rejected rather than factory-reset.
    pub fn from_persistent_state(config: DeviceConfig, encoded: &[u8]) -> Result<Self> {
        let mut input = Cursor::new(encoded);
        let state: PersistentState =
            ciborium::from_reader(&mut input).map_err(|_| DeviceError::InvalidData)?;
        if input.position() != encoded.len() as u64
            || state.schema != PERSISTENT_STATE_SCHEMA
            || !matches!(state.version, 1 | 2 | PERSISTENT_STATE_VERSION)
            || state.config.serial != config.serial
            || state.audit.entries.len() > usize::from(config.log_capacity)
            || !valid_option_value(state.options.force_audit)
            || !valid_option_value(state.options.fips_mode)
            || state
                .options
                .command_audit
                .values()
                .chain(state.options.algorithm_toggle.values())
                .any(|value| !valid_option_value(*value))
        {
            return Err(DeviceError::InvalidData);
        }
        let device_static_private = SoftwareSigningKey::from_serialized_for_kind(
            KeyKind::Ec(EcCurve::P256),
            &state.device_static_private,
        )
        .map_err(|_| DeviceError::InvalidData)?;
        let stored_version = state.version;
        let sequence_history = state.sequence_history;
        if !sequence_history.validate() {
            return Err(DeviceError::InvalidData);
        }
        let mut objects = BTreeMap::new();
        for stored in state.objects {
            let stored_material_length = stored.material.len();
            let mut object = ObjectRecord::from_stored(stored)?;
            if stored_version < PERSISTENT_STATE_VERSION {
                let previous_length = match stored_version {
                    1 => stored_material_length,
                    2 => version_two_object_length(&object)?,
                    _ => return Err(DeviceError::InvalidData),
                };
                if usize::from(object.info.length) != previous_length {
                    return Err(DeviceError::InvalidData);
                }
                object.normalize_info_length()?;
            }
            object.validate()?;
            let key = object.info.key();
            if objects.insert(key, object).is_some() {
                return Err(DeviceError::InvalidData);
            }
        }
        if !config.unlimited_storage
            && (objects.len() > MAX_OBJECTS
                || objects
                    .values()
                    .map(Self::object_storage_pages)
                    .sum::<usize>()
                    > STORAGE_PAGES)
        {
            return Err(DeviceError::StorageFailed);
        }
        Ok(Self {
            // Device identity and capabilities belong to the running virtual
            // firmware. Durable state supplies objects, options, and audit
            // history, but must not pin an upgraded instance to the firmware
            // configuration that originally created the state file.
            config,
            objects,
            sessions: BTreeMap::new(),
            device_static_private,
            state_epoch: state.state_epoch,
            sequence_history,
            options: state.options,
            audit: state.audit,
            persistent_change: false,
        })
    }

    /// Commit one pending durable transaction and advance its persisted epoch.
    pub fn take_persistent_change(&mut self) -> Result<bool> {
        if !self.persistent_change {
            return Ok(false);
        }
        self.state_epoch = self
            .state_epoch
            .checked_add(1)
            .ok_or(DeviceError::StorageFailed)?;
        self.persistent_change = false;
        Ok(true)
    }

    /// Return the ordering key carried by the next persistent snapshot.
    pub fn state_epoch(&self) -> u64 {
        self.state_epoch
    }

    fn execute_inner_result(
        &mut self,
        authorization: SessionAuthorization,
        request: &Frame,
        session_objects: Option<&mut SessionObjects>,
    ) -> Result<Vec<u8>> {
        if let Some(result) = self.execute_plain_or_authenticated(request) {
            return result;
        }
        let command = CommandCode::from_byte(request.command).ok_or(DeviceError::InvalidCommand)?;
        if !command.supported_by_firmware() {
            return Err(DeviceError::InvalidCommand);
        }
        self.authorize_command_request(authorization, command, &request.data)?;
        match command {
            CommandCode::CloseSession => {
                decode_request::<CloseSessionRequest>(&request.data).map(|_| Vec::new())
            }
            CommandCode::GetStorageInfo => {
                decode_request::<GetStorageInfoRequest>(&request.data)?;
                let (records, pages) = if self.config.unlimited_storage {
                    (u16::MAX as usize, u16::MAX as usize)
                } else {
                    (MAX_OBJECTS, STORAGE_PAGES)
                };
                let used_pages = self.objects.values().map(Self::object_storage_pages).sum();
                Ok([
                    records as u16,
                    records.saturating_sub(self.objects.len()) as u16,
                    pages as u16,
                    pages.saturating_sub(used_pages) as u16,
                    STORAGE_PAGE_SIZE as u16,
                ]
                .into_iter()
                .flat_map(u16::to_be_bytes)
                .collect())
            }
            CommandCode::GetPseudoRandom => {
                let length =
                    usize::from(decode_request::<GetPseudoRandomRequest>(&request.data)?.length);
                let mut output = vec![0; length];
                getrandom::fill(&mut output).map_err(|_| DeviceError::StorageFailed)?;
                Ok(output)
            }
            CommandCode::ListObjects => self.list_objects(authorization, &request.data),
            CommandCode::GetObjectInfo => {
                let key = decode_request::<GetObjectInfoRequest>(&request.data)?.0.key;
                let object = self.objects.get(&key).ok_or(DeviceError::ObjectNotFound)?;
                authorization.require_visible(&object.info)?;
                let mut info = object.info.clone();
                info.capabilities.retain_firmware_supported();
                info.delegated_capabilities.retain_firmware_supported();
                Ok(info.encode().to_vec())
            }
            CommandCode::GetLogEntries => self.get_log_entries(&request.data),
            CommandCode::SetLogIndex => self.set_log_index(&request.data),
            CommandCode::SetOption => self.set_option(&request.data),
            CommandCode::GetOption => self.get_option(&request.data),
            CommandCode::PutAuthenticationKey => {
                self.put_authentication_key(authorization, &request.data)
            }
            CommandCode::ChangeAuthenticationKey => self.change_authentication_key(&request.data),
            CommandCode::PutOpaque => self.put_opaque(authorization, &request.data),
            CommandCode::PutAsymmetricKey => {
                self.put_asymmetric_key(authorization, &request.data, false)
            }
            CommandCode::GenerateAsymmetricKey => {
                self.put_asymmetric_key(authorization, &request.data, true)
            }
            CommandCode::GetPublicKey => self.get_public_key(authorization, &request.data),
            CommandCode::SignAttestationCertificate => {
                self.sign_attestation_certificate(authorization, &request.data)
            }
            CommandCode::SignPkcs1 => self.sign_pkcs1(authorization, &request.data),
            CommandCode::SignPss => self.sign_pss(authorization, &request.data),
            CommandCode::SignEcdsa => self.sign_ecdsa(authorization, &request.data),
            CommandCode::SignEddsa => self.sign_eddsa(authorization, &request.data),
            CommandCode::SignMlDsa => self.sign_ml_dsa(authorization, &request.data),
            CommandCode::SignCompositeMlDsa => {
                self.sign_composite_ml_dsa(authorization, &request.data)
            }
            CommandCode::EncapsulateMlKem => self.encapsulate_ml_kem(authorization, &request.data),
            CommandCode::DecapsulateMlKem => self.decapsulate_ml_kem(authorization, &request.data),
            CommandCode::EncapsulateHybridKem => {
                self.encapsulate_hybrid_kem(authorization, &request.data)
            }
            CommandCode::DecapsulateHybridKem => {
                self.decapsulate_hybrid_kem(authorization, &request.data)
            }
            CommandCode::DeriveEcdh => self.derive_ecdh(authorization, &request.data),
            CommandCode::DeriveEcdhKdf => self.derive_ecdh_kdf(authorization, &request.data),
            CommandCode::SessionObject => self.session_object_command(
                authorization,
                session_objects.ok_or(DeviceError::InvalidSession)?,
                &request.data,
            ),
            CommandCode::DecryptPkcs1 => self.decrypt_pkcs1(authorization, &request.data),
            CommandCode::DecryptOaep => self.decrypt_oaep(authorization, &request.data),
            CommandCode::PutHmacKey => self.put_hmac_key(authorization, &request.data, false),
            CommandCode::GenerateHmacKey => self.put_hmac_key(authorization, &request.data, true),
            CommandCode::SignHmac => self.sign_hmac(authorization, &request.data),
            CommandCode::VerifyHmac => self.verify_hmac(authorization, &request.data),
            CommandCode::PutWrapKey => self.put_wrap_key(authorization, &request.data, false),
            CommandCode::GenerateWrapKey => self.put_wrap_key(authorization, &request.data, true),
            CommandCode::PutPublicWrapKey => self.put_public_wrap_key(authorization, &request.data),
            CommandCode::WrapData => self.wrap_data(authorization, &request.data),
            CommandCode::UnwrapData => self.unwrap_data(authorization, &request.data),
            CommandCode::ExportWrapped => self.export_wrapped(authorization, &request.data),
            CommandCode::ImportWrapped => self.import_wrapped(authorization, &request.data),
            CommandCode::GetRsaWrappedKey => {
                self.export_rsa_wrapped(authorization, &request.data, true)
            }
            CommandCode::PutRsaWrappedKey => self.put_rsa_wrapped_key(authorization, &request.data),
            CommandCode::ExportRsaWrapped => {
                self.export_rsa_wrapped(authorization, &request.data, false)
            }
            CommandCode::ImportRsaWrapped => self.import_rsa_wrapped(authorization, &request.data),
            CommandCode::PutSymmetricKey => {
                self.put_symmetric_key(authorization, &request.data, false)
            }
            CommandCode::GenerateSymmetricKey => {
                self.put_symmetric_key(authorization, &request.data, true)
            }
            CommandCode::EncryptEcb => self.crypt_aes_ecb(authorization, &request.data, true),
            CommandCode::DecryptEcb => self.crypt_aes_ecb(authorization, &request.data, false),
            CommandCode::EncryptCbc => self.crypt_aes_cbc(authorization, &request.data, true),
            CommandCode::DecryptCbc => self.crypt_aes_cbc(authorization, &request.data, false),
            CommandCode::PutOtpAeadKey => {
                self.put_otp_aead_key(authorization, &request.data, false)
            }
            CommandCode::GenerateOtpAeadKey => {
                self.put_otp_aead_key(authorization, &request.data, true)
            }
            CommandCode::CreateOtpAead => self.create_otp_aead(authorization, &request.data),
            CommandCode::RandomizeOtpAead => self.randomize_otp_aead(authorization, &request.data),
            CommandCode::DecryptOtp => self.decrypt_otp(authorization, &request.data),
            CommandCode::RewrapOtpAead => self.rewrap_otp_aead(authorization, &request.data),
            CommandCode::PutTemplate => self.put_template(authorization, &request.data),
            CommandCode::GetTemplate => self.get_template(&request.data),
            CommandCode::GetOpaque => {
                let id = decode_request::<GetOpaqueRequest>(&request.data)?.id;
                let object = self
                    .objects
                    .get(&ObjectKey {
                        object_type: ObjectType::Opaque,
                        id,
                    })
                    .ok_or(DeviceError::ObjectNotFound)?;
                match &object.material {
                    ObjectMaterial::Opaque(data) => Ok(data.clone()),
                    _ => Err(DeviceError::InvalidData),
                }
            }
            CommandCode::DeleteObject => {
                let key = decode_request::<DeleteObjectRequest>(&request.data)?.0.key;
                if key.object_type == ObjectType::AuthenticationKey
                    && key.id == authorization.authentication_key_id
                {
                    // The current session remains valid, but future sessions
                    // cannot use the deleted Authentication Key.
                }
                self.objects.remove(&key);
                Ok(Vec::new())
            }
            CommandCode::ResetDevice => {
                decode_request::<ResetDeviceRequest>(&request.data)?;
                let renewed_device_static_private =
                    SoftwareSigningKey::generate_for_kind(KeyKind::Ec(EcCurve::P256))
                        .map_err(|_| DeviceError::StorageFailed)?;
                self.objects.clear();
                self.sequence_history.clear();
                self.sessions.clear();
                self.device_static_private = renewed_device_static_private;
                self.options = DeviceOptions::default();
                self.audit = AuditState {
                    next_number: 1,
                    ..AuditState::default()
                };
                self.install_factory_authentication_key();
                Ok(Vec::new())
            }
            CommandCode::BlinkDevice => {
                let request = decode_request::<BlinkDeviceRequest>(&request.data)?;
                let _duration = request.duration;
                Ok(Vec::new())
            }
            _ => Err(DeviceError::InvalidCommand),
        }
    }

    fn decrypt_pkcs1(&self, authorization: SessionAuthorization, data: &[u8]) -> Result<Vec<u8>> {
        let request = decode_request::<DecryptPkcs1Request>(data)?;
        if request.ciphertext.is_empty() {
            return Err(DeviceError::WrongLength);
        }
        let object = self.asymmetric_object(authorization, request.id)?;
        rsa_key(object)?
            .decrypt_rsa_pkcs1v15(request.ciphertext)
            .map(|plaintext| plaintext.to_vec())
            .map_err(|_| DeviceError::InvalidData)
    }

    fn decrypt_oaep(&self, authorization: SessionAuthorization, data: &[u8]) -> Result<Vec<u8>> {
        let request = decode_request::<DecryptOaepRequest>(data)?;
        let object = self.asymmetric_object(authorization, request.id)?;
        let modulus_length = rsa_modulus_length(object)?;
        let digest_length = request
            .ciphertext_and_label
            .len()
            .checked_sub(modulus_length)
            .ok_or(DeviceError::WrongLength)?;
        if !matches!(digest_length, 20 | 32 | 48 | 64) {
            return Err(DeviceError::WrongLength);
        }
        let mgf_hash = rsa_mgf_hash(request.mgf_hash)?;
        rsa_key(object)?
            .decrypt_rsa_oaep_digest(
                &request.ciphertext_and_label[..modulus_length],
                &request.ciphertext_and_label[modulus_length..],
                mgf_hash,
            )
            .map(|plaintext| plaintext.to_vec())
            .map_err(|_| DeviceError::InvalidData)
    }

    fn asymmetric_object(
        &self,
        authorization: SessionAuthorization,
        id: u16,
    ) -> Result<&ObjectRecord> {
        let object = self
            .objects
            .get(&ObjectKey {
                object_type: ObjectType::AsymmetricKey,
                id,
            })
            .ok_or(DeviceError::ObjectNotFound)?;
        authorization.require_visible(&object.info)?;
        self.require_algorithm_enabled(object.info.algorithm)?;
        Ok(object)
    }

    fn change_authentication_key(&mut self, data: &[u8]) -> Result<Vec<u8>> {
        let request = decode_request::<ChangeAuthenticationKeyRequest>(data)?;
        let id = request.id;
        let algorithm = request.algorithm;
        self.require_algorithm_enabled(algorithm)?;
        let key_length = authentication_key_length(algorithm)?;
        if request.material.len() != key_length {
            return Err(DeviceError::WrongLength);
        }
        let key = ObjectKey {
            object_type: ObjectType::AuthenticationKey,
            id,
        };
        let material = parse_authentication_key_material(algorithm, request.material)?;
        let mut updated = self
            .objects
            .get(&key)
            .cloned()
            .ok_or(DeviceError::ObjectNotFound)?;
        updated.info.algorithm = algorithm;
        updated.info.length = (key_length + 8) as u16;
        updated.material = ObjectMaterial::Authentication(material);
        self.write_object(updated)?;
        Ok(id.to_be_bytes().to_vec())
    }

    fn resolve_id(&self, object_type: ObjectType, requested: u16) -> Result<u16> {
        if requested == u16::MAX {
            return Err(DeviceError::InvalidId);
        }
        if requested != 0 {
            if self.objects.contains_key(&ObjectKey {
                object_type,
                id: requested,
            }) {
                return Err(DeviceError::ObjectExists);
            }
            return Ok(requested);
        }
        self.random_available_id_with(|| {
            let mut encoded = [0; 2];
            getrandom::fill(&mut encoded).map_err(|_| DeviceError::StorageFailed)?;
            Ok(u16::from_be_bytes(encoded))
        })
    }

    fn random_available_id_with<F>(&self, mut next_id: F) -> Result<u16>
    where
        F: FnMut() -> Result<u16>,
    {
        loop {
            let id = next_id()?;
            if id != 0 && id != u16::MAX && !self.objects.keys().any(|key| key.id == id) {
                return Ok(id);
            }
        }
    }

    fn next_generation(&self, id: u16) -> u64 {
        self.sequence_history
            .generation(id)
            .map_or(0, |generation| generation.wrapping_add(1))
    }

    // Protocol imports require local key validation. Trusted provisioning,
    // persisted-state restoration and ordinary key use do not repeat this work.
    fn write_imported_object(&mut self, mut record: ObjectRecord) -> Result<()> {
        record.promote_private_material()?;
        record.validate()?;
        if let ObjectMaterial::SigningKey(SoftwareSigningKey::Rsa(key)) = &record.material {
            use software_key_core::rsa_private_validation::RsaPrivateValidationError;
            let expected_bits = Algorithm::from_byte(record.info.algorithm)
                .and_then(Algorithm::asymmetric_key_length)
                .ok_or(DeviceError::InvalidData)?
                * 8;
            if key.modulus_bits() != expected_bits {
                return Err(DeviceError::InvalidData);
            }
            // SP 800-56B Rev. 2 §6.4.1.2.2 plus the pair-wise consistency
            // test in §6.4.1.1, before any object/sequence/persistent mutation.
            let validated = key.validate_for_import().map_err(|error| match error {
                RsaPrivateValidationError::InvalidPrivateKey => DeviceError::InvalidData,
                RsaPrivateValidationError::RandomnessUnavailable => DeviceError::StorageFailed,
            })?;
            record.material = ObjectMaterial::SigningKey(SoftwareSigningKey::Rsa(validated));
        }
        self.write_object(record)
    }

    // Charge the device-reported logical length in whole pages. This matches
    // published RSA capacity and keeps storage independent of host encodings.
    fn object_storage_pages(record: &ObjectRecord) -> usize {
        usize::from(record.info.length)
            .div_ceil(STORAGE_PAGE_SIZE)
            .max(1)
    }

    fn check_storage_capacity(&self, replacement: &ObjectRecord) -> Result<()> {
        if self.config.unlimited_storage {
            return Ok(());
        }
        let key = replacement.info.key();
        let previous = self.objects.get(&key);
        let records = self.objects.len() + usize::from(previous.is_none());
        let pages = self
            .objects
            .values()
            .map(Self::object_storage_pages)
            .sum::<usize>()
            - previous.map_or(0, Self::object_storage_pages)
            + Self::object_storage_pages(replacement);
        if records > MAX_OBJECTS || pages > STORAGE_PAGES {
            return Err(DeviceError::StorageFailed);
        }
        Ok(())
    }

    fn write_object(&mut self, mut record: ObjectRecord) -> Result<()> {
        record.promote_private_material()?;
        record.validate()?;
        self.check_storage_capacity(&record)?;
        // Every protocol import path reaches this point after authorization,
        // including wrapped-object imports. Validate before consuming an object
        // generation or changing the store. Persistence reads keep their cheap
        // structural checks; trusted state is not repeatedly primality-tested.
        if record.info.object_type == ObjectType::PublicWrapKey {
            use software_key_core::rsa_public_validation::{
                RsaPublicValidationError, validate_rsa_public_key,
            };
            let algorithm = Algorithm::from_byte(record.info.algorithm)
                .filter(|algorithm| algorithm.is_rsa_key())
                .ok_or(DeviceError::InvalidData)?;
            let ObjectMaterial::Public(modulus) = &record.material else {
                return Err(DeviceError::InvalidData);
            };
            validate_rsa_public_key(
                modulus,
                &[1, 0, 1],
                algorithm
                    .asymmetric_key_length()
                    .ok_or(DeviceError::InvalidData)?
                    * 8,
            )
            .map_err(|error| match error {
                RsaPublicValidationError::InvalidPublicKey => DeviceError::InvalidData,
                RsaPublicValidationError::RandomnessUnavailable => DeviceError::StorageFailed,
            })?;
        }
        let key = record.info.key();
        let generation = self.next_generation(key.id);
        record.info.sequence = generation as u8;
        self.sequence_history.record(key.id, generation);
        self.objects.insert(key, record);
        Ok(())
    }

    fn install_factory_authentication_key(&mut self) {
        let static_keys = yubico_password_kdf(b"password");
        let record = ObjectRecord {
            info: ObjectInfo {
                capabilities: CapabilitySet::ALL,
                id: 1,
                length: 40,
                domains: u16::MAX,
                object_type: ObjectType::AuthenticationKey,
                algorithm: DEFAULT_AUTHENTICATION_ALGORITHM,
                sequence: 0,
                origin: 2,
                label: b"DEFAULT AUTHKEY CHANGE THIS".to_vec(),
                delegated_capabilities: CapabilitySet::ALL,
            },
            material: ObjectMaterial::Authentication(AuthenticationKeyMaterial::Symmetric(
                static_keys.to_vec(),
            )),
        };
        let key = record.info.key();
        self.sequence_history.record(key.id, 0);
        self.objects.insert(key, record);
    }
}

fn version_two_object_length(object: &ObjectRecord) -> Result<usize> {
    let algorithm = Algorithm::from_byte(object.info.algorithm);
    match object.info.object_type {
        ObjectType::AsymmetricKey => match algorithm {
            // Version 2 predated the physical-HSM measurement for Ed25519.
            Some(Algorithm::Ed25519) => Ok(64),
            Some(algorithm) => algorithm
                .asymmetric_object_length()
                .ok_or(DeviceError::InvalidData),
            None => Err(DeviceError::InvalidData),
        },
        ObjectType::WrapKey if algorithm.is_some_and(Algorithm::is_rsa_key) => algorithm
            .and_then(Algorithm::asymmetric_object_length)
            .ok_or(DeviceError::InvalidData),
        _ => Ok(object.material.len()),
    }
}

fn authentication_key_length(algorithm: u8) -> Result<usize> {
    match algorithm {
        AUTHENTICATION_ALGORITHM_AES128_YUBICO => Ok(32),
        AUTHENTICATION_ALGORITHM_EC_P256 => Ok(64),
        _ => Err(DeviceError::InvalidData),
    }
}

fn random_device_static_private() -> Result<[u8; 32]> {
    random_secret_key()?
        .serialized()
        .map_err(|_| DeviceError::StorageFailed)?
        .as_slice()
        .try_into()
        .map_err(|_| DeviceError::StorageFailed)
}

fn parse_authentication_key_material(
    algorithm: u8,
    key: &[u8],
) -> Result<AuthenticationKeyMaterial> {
    match algorithm {
        AUTHENTICATION_ALGORITHM_AES128_YUBICO if key.len() == 32 => {
            Ok(AuthenticationKeyMaterial::Symmetric(key.to_vec()))
        }
        AUTHENTICATION_ALGORITHM_EC_P256 if key.len() == 64 => {
            let encoded = [vec![0x04], key.to_vec()].concat();
            SoftwarePublicKey::Ec {
                curve: EcCurve::P256,
                uncompressed: encoded,
            }
            .validate()
            .map_err(|_| DeviceError::InvalidData)?;
            Ok(AuthenticationKeyMaterial::Asymmetric(key.to_vec()))
        }
        AUTHENTICATION_ALGORITHM_AES128_YUBICO | AUTHENTICATION_ALGORITHM_EC_P256 => {
            Err(DeviceError::WrongLength)
        }
        _ => Err(DeviceError::InvalidData),
    }
}

fn asymmetric_key_algorithm(algorithm: u8) -> Result<(SignatureScheme, usize)> {
    match algorithm {
        47 => Ok((SignatureScheme::EcdsaP224Sha224, 28)),
        12 => Ok((SignatureScheme::EcdsaP256Sha256, 32)),
        13 => Ok((SignatureScheme::EcdsaP384Sha384, 48)),
        14 => Ok((SignatureScheme::EcdsaP521Sha512, 66)),
        15 => Ok((SignatureScheme::EcdsaSecp256k1Sha256, 32)),
        16 => Ok((SignatureScheme::EcdsaBrainpoolP256Sha256, 32)),
        17 => Ok((SignatureScheme::EcdsaBrainpoolP384Sha384, 48)),
        18 => Ok((SignatureScheme::EcdsaBrainpoolP512Sha512, 64)),
        46 => Ok((SignatureScheme::Ed25519, 32)),
        60 => Ok((SignatureScheme::Ed448, 57)),
        _ => Err(DeviceError::InvalidData),
    }
}

fn asymmetric_key_material(
    algorithm: Algorithm,
    generate: bool,
    supplied: &[u8],
) -> Result<ObjectMaterial> {
    let expected_length = algorithm
        .asymmetric_key_length()
        .ok_or(DeviceError::InvalidData)?;
    if let Some(parameters) = algorithm.ml_kem() {
        if generate && !supplied.is_empty()
            || !generate
                && ![
                    64,
                    parameters.expanded_private_key_length(),
                    64 + parameters.expanded_private_key_length(),
                ]
                .contains(&supplied.len())
        {
            return Err(DeviceError::WrongLength);
        }
        let key = if generate {
            software_key_core::post_quantum::MlKemPrivateKey::generate(parameters)
        } else {
            software_key_core::post_quantum::MlKemPrivateKey::from_serialized(parameters, supplied)
        }
        .map_err(|_| DeviceError::InvalidData)?;
        return Ok(ObjectMaterial::MlKemKey(key));
    }
    if let Some(construction) = algorithm.composite_ml_dsa() {
        if generate && !supplied.is_empty() {
            return Err(DeviceError::WrongLength);
        }
        let key = if generate {
            software_key_core::composite_ml_dsa::CompositeMlDsaPrivateKey::generate(construction)
        } else {
            software_key_core::composite_ml_dsa::CompositeMlDsaPrivateKey::from_serialized(
                construction,
                supplied,
            )
        }
        .map_err(|_| DeviceError::InvalidData)?;
        return Ok(ObjectMaterial::CompositeMlDsaKey(key));
    }
    if let Some(construction) = algorithm.hybrid_kem() {
        if generate && !supplied.is_empty() || !generate && supplied.len() != 32 {
            return Err(DeviceError::WrongLength);
        }
        let key = if generate {
            HybridKemPrivateKey::generate(construction)
        } else {
            HybridKemPrivateKey::from_seed_slice(construction, supplied)
        }
        .map_err(|_| DeviceError::InvalidData)?;
        return Ok(ObjectMaterial::HybridKemKey(key));
    }
    if generate && !supplied.is_empty() {
        return Err(DeviceError::WrongLength);
    }
    if matches!(algorithm, Algorithm::X25519 | Algorithm::X448) {
        let curve = if algorithm == Algorithm::X25519 {
            MontgomeryCurve::X25519
        } else {
            MontgomeryCurve::X448
        };
        let key = if generate {
            SoftwareMontgomeryKey::generate(curve).map_err(|_| DeviceError::StorageFailed)?
        } else {
            if supplied.len() != expected_length {
                return Err(DeviceError::WrongLength);
            }
            SoftwareMontgomeryKey::from_serialized(curve, supplied)
                .map_err(|_| DeviceError::InvalidData)?
        };
        return Ok(ObjectMaterial::MontgomeryKey(key));
    }
    if algorithm.is_rsa_key() {
        let key = if generate {
            SoftwareSigningKey::generate_for_kind(KeyKind::Rsa {
                modulus_bits: expected_length * 8,
            })
            .map_err(|_| DeviceError::StorageFailed)?
        } else {
            if supplied.len() != expected_length {
                return Err(DeviceError::WrongLength);
            }
            let (p, q) = supplied.split_at(expected_length / 2);
            SoftwareSigningKey::from_rsa_primes(p, q, &[1, 0, 1])
                .map_err(|_| DeviceError::InvalidData)?
        };
        return Ok(ObjectMaterial::SigningKey(key));
    }
    let key_kind = asymmetric_key_kind(algorithm)?;
    if let Some(parameters) = algorithm.ml_dsa() {
        if !generate
            && ![
                32,
                parameters.expanded_private_key_length(),
                32 + parameters.expanded_private_key_length(),
            ]
            .contains(&supplied.len())
        {
            return Err(DeviceError::WrongLength);
        }
        let key = if generate {
            software_key_core::post_quantum::MlDsaPrivateKey::generate(parameters)
        } else {
            software_key_core::post_quantum::MlDsaPrivateKey::from_serialized(parameters, supplied)
        }
        .map_err(|_| {
            if generate {
                DeviceError::StorageFailed
            } else {
                DeviceError::InvalidData
            }
        })?;
        return Ok(ObjectMaterial::SigningKey(SoftwareSigningKey::MlDsa(key)));
    }
    let key = if generate {
        SoftwareSigningKey::generate_for_kind(key_kind).map_err(|_| DeviceError::StorageFailed)?
    } else {
        if supplied.len() != expected_length {
            return Err(DeviceError::WrongLength);
        }
        SoftwareSigningKey::from_serialized_for_kind(key_kind, supplied)
            .map_err(|_| DeviceError::InvalidData)?
    };
    if key.serialized().map_or(0, |secret| secret.len()) != expected_length {
        return Err(DeviceError::InvalidData);
    }
    Ok(ObjectMaterial::SigningKey(key))
}

fn asymmetric_key_kind(algorithm: Algorithm) -> Result<KeyKind> {
    if let Some(parameters) = algorithm.ml_dsa() {
        return Ok(KeyKind::MlDsa(parameters));
    }
    Ok(match algorithm {
        Algorithm::EcP224 => KeyKind::Ec(EcCurve::P224),
        Algorithm::EcP256 => KeyKind::Ec(EcCurve::P256),
        Algorithm::EcP384 => KeyKind::Ec(EcCurve::P384),
        Algorithm::EcP521 => KeyKind::Ec(EcCurve::P521),
        Algorithm::EcK256 => KeyKind::Ec(EcCurve::Secp256k1),
        Algorithm::EcBrainpoolP256 => KeyKind::Ec(EcCurve::BrainpoolP256),
        Algorithm::EcBrainpoolP384 => KeyKind::Ec(EcCurve::BrainpoolP384),
        Algorithm::EcBrainpoolP512 => KeyKind::Ec(EcCurve::BrainpoolP512),
        Algorithm::Ed25519 => KeyKind::Edwards(EdwardsCurve::Ed25519),
        Algorithm::Ed448 => KeyKind::Edwards(EdwardsCurve::Ed448),
        Algorithm::Rsa2048 => KeyKind::Rsa { modulus_bits: 2048 },
        Algorithm::Rsa3072 => KeyKind::Rsa { modulus_bits: 3072 },
        Algorithm::Rsa4096 => KeyKind::Rsa { modulus_bits: 4096 },
        _ => return Err(DeviceError::InvalidData),
    })
}

fn import_rsa_wrapped_key_material(
    object_type: ObjectType,
    algorithm: Algorithm,
    plaintext: &[u8],
) -> Result<(ObjectMaterial, usize)> {
    match object_type {
        ObjectType::AsymmetricKey => {
            let material = asymmetric_material_from_pkcs8(algorithm, plaintext)?;
            let logical_length = algorithm
                .asymmetric_key_length()
                .ok_or(DeviceError::InvalidData)?;
            if material.len() != logical_length {
                return Err(DeviceError::InvalidData);
            }
            Ok((material, logical_length))
        }
        ObjectType::SymmetricKey => {
            let key_length = match algorithm {
                Algorithm::Aes128 | Algorithm::Aes192 | Algorithm::Aes256 => {
                    algorithm.aes_key_length().unwrap()
                }
                _ => return Err(DeviceError::InvalidData),
            };
            if plaintext.len() != key_length {
                return Err(DeviceError::WrongLength);
            }
            Ok((ObjectMaterial::Secret(plaintext.to_vec()), key_length))
        }
        _ => Err(DeviceError::InvalidData),
    }
}

fn signing_key(object: &ObjectRecord) -> Result<&SoftwareSigningKey> {
    let ObjectMaterial::SigningKey(key) = &object.material else {
        return Err(DeviceError::InvalidData);
    };
    let algorithm = Algorithm::from_byte(object.info.algorithm).ok_or(DeviceError::InvalidData)?;
    if matches!(algorithm, Algorithm::X25519 | Algorithm::X448)
        || algorithm.is_rsa_key() != matches!(key, SoftwareSigningKey::Rsa(_))
    {
        return Err(DeviceError::InvalidData);
    }
    Ok(key)
}

fn rsa_modulus_length(object: &ObjectRecord) -> Result<usize> {
    Algorithm::from_byte(object.info.algorithm)
        .filter(|algorithm| algorithm.is_rsa_key())
        .and_then(Algorithm::asymmetric_key_length)
        .ok_or(DeviceError::InvalidData)
}

fn object_subject_public_key_info(object: &ObjectRecord) -> Result<SubjectPublicKeyInfoOwned> {
    if let ObjectMaterial::CompositeMlDsaKey(key) = &object.material {
        let encoded = software_key_core::composite_ml_dsa::public_key_info(
            key.construction(),
            &key.public_key(),
        )
        .map_err(|_| DeviceError::InvalidData)?;
        return SubjectPublicKeyInfoOwned::from_der(&encoded).map_err(|_| DeviceError::InvalidData);
    }
    if let ObjectMaterial::HybridKemKey(key) = &object.material {
        let oid = match key.construction() {
            software_key_core::hybrid_kem::HybridKemConstruction::MlKem768P256 => {
                ObjectIdentifier::new_unwrap("1.3.6.1.4.1.41482.12.1")
            }
            software_key_core::hybrid_kem::HybridKemConstruction::MlKem768X25519 => {
                ObjectIdentifier::new_unwrap("1.3.6.1.4.1.41482.12.2")
            }
            software_key_core::hybrid_kem::HybridKemConstruction::MlKem1024P384 => {
                ObjectIdentifier::new_unwrap("1.3.6.1.4.1.41482.12.3")
            }
        };
        return Ok(SubjectPublicKeyInfoOwned {
            algorithm: AlgorithmIdentifierOwned {
                oid,
                parameters: None,
            },
            subject_public_key: BitString::from_bytes(
                &key.public_key().map_err(|_| DeviceError::InvalidData)?,
            )
            .map_err(|_| DeviceError::InvalidData)?,
        });
    }
    if let Some((curve, oid)) = montgomery_algorithm(object.info.algorithm) {
        return Ok(SubjectPublicKeyInfoOwned {
            algorithm: AlgorithmIdentifierOwned {
                oid,
                parameters: None,
            },
            subject_public_key: BitString::from_bytes(
                &montgomery_key_for_curve(object, curve)?.public_key(),
            )
            .map_err(|_| DeviceError::InvalidData)?,
        });
    }
    let public_key = signing_key(object)?.public_key();
    if matches!(public_key, SoftwarePublicKey::MlDsa { .. }) {
        return Err(DeviceError::InvalidData);
    }
    subject_public_key_info(&public_key).map_err(|_| DeviceError::InvalidData)
}

fn attestation_metadata_extensions(
    config: &DeviceConfig,
    target: &ObjectInfo,
) -> Result<Vec<Extension>> {
    const PREFIX: &str = "1.3.6.1.4.1.41482.4";
    let values = [
        (1, config.version.to_vec()),
        (2, config.serial.to_be_bytes().to_vec()),
        (3, vec![target.origin]),
        (4, target.domains.to_be_bytes().to_vec()),
        (5, target.capabilities.to_bytes().to_vec()),
        (6, target.id.to_be_bytes().to_vec()),
        (9, target.label.clone()),
    ];
    values
        .into_iter()
        .map(|(suffix, value)| {
            Ok(Extension {
                extn_id: ObjectIdentifier::new(&format!("{PREFIX}.{suffix}"))
                    .map_err(|_| DeviceError::InvalidData)?,
                critical: false,
                extn_value: OctetString::new(value).map_err(|_| DeviceError::InvalidData)?,
            })
        })
        .collect()
}

fn rsa_key(object: &ObjectRecord) -> Result<&SoftwareSigningKey> {
    let algorithm = Algorithm::from_byte(object.info.algorithm).ok_or(DeviceError::InvalidData)?;
    if !algorithm.is_rsa_key() {
        return Err(DeviceError::InvalidData);
    }
    signing_key(object)
}

fn montgomery_algorithm(algorithm: u8) -> Option<(MontgomeryCurve, ObjectIdentifier)> {
    match Algorithm::from_byte(algorithm) {
        Some(Algorithm::X25519) => Some((
            MontgomeryCurve::X25519,
            ObjectIdentifier::new_unwrap("1.3.101.110"),
        )),
        Some(Algorithm::X448) => Some((
            MontgomeryCurve::X448,
            ObjectIdentifier::new_unwrap("1.3.101.111"),
        )),
        _ => None,
    }
}

fn montgomery_key(object: &ObjectRecord) -> Result<&SoftwareMontgomeryKey> {
    let (curve, _) = montgomery_algorithm(object.info.algorithm).ok_or(DeviceError::InvalidData)?;
    montgomery_key_for_curve(object, curve)
}

fn montgomery_key_for_curve(
    object: &ObjectRecord,
    curve: MontgomeryCurve,
) -> Result<&SoftwareMontgomeryKey> {
    let ObjectMaterial::MontgomeryKey(key) = &object.material else {
        return Err(DeviceError::InvalidData);
    };
    if key.curve() != curve {
        return Err(DeviceError::InvalidData);
    }
    Ok(key)
}

fn object_secret(object: &ObjectRecord) -> Result<&[u8]> {
    match &object.material {
        ObjectMaterial::Secret(secret) => Ok(secret),
        _ => Err(DeviceError::InvalidData),
    }
}

fn otp_aead_material(object: &ObjectRecord) -> Result<(&[u8; 4], &[u8])> {
    match &object.material {
        ObjectMaterial::OtpAeadKey { nonce_id, key } => Ok((nonce_id, key)),
        _ => Err(DeviceError::InvalidData),
    }
}

fn otp_aead_encrypt(object: &ObjectRecord, credential: &[u8]) -> Result<Vec<u8>> {
    if credential.len() != 22 {
        return Err(DeviceError::WrongLength);
    }
    let (nonce_id, key) = otp_aead_material(object)?;
    let mut nonce = [0; AES_CCM_NONCE_SIZE];
    nonce[..4].copy_from_slice(nonce_id);
    getrandom::fill(&mut nonce[4..10]).map_err(|_| DeviceError::StorageFailed)?;
    let encrypted =
        encrypt_yubico_otp_aead(key, &nonce, credential).map_err(|_| DeviceError::InvalidData)?;
    Ok([&nonce[4..10], encrypted.as_slice()].concat())
}

fn otp_aead_decrypt(object: &ObjectRecord, aead: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    if aead.len() != 36 {
        return Err(DeviceError::WrongLength);
    }
    let (nonce_id, key) = otp_aead_material(object)?;
    let mut nonce = [0; AES_CCM_NONCE_SIZE];
    nonce[..4].copy_from_slice(nonce_id);
    nonce[4..10].copy_from_slice(&aead[..6]);
    decrypt_yubico_otp_aead(key, &nonce, &aead[6..]).map_err(|_| DeviceError::InvalidOtp)
}

fn yubico_crc16(data: &[u8]) -> u16 {
    let mut crc = 0xffff_u16;
    for byte in data {
        crc ^= u16::from(*byte);
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0x8408
            } else {
                crc >> 1
            };
        }
    }
    crc
}

fn rsa_hash_from_digest_length(length: usize) -> Option<RsaHashAlgorithm> {
    match length {
        20 => Some(RsaHashAlgorithm::Sha1),
        32 => Some(RsaHashAlgorithm::Sha256),
        48 => Some(RsaHashAlgorithm::Sha384),
        64 => Some(RsaHashAlgorithm::Sha512),
        _ => None,
    }
}

fn rsa_mgf_hash(algorithm: u8) -> Result<RsaHashAlgorithm> {
    match Algorithm::from_byte(algorithm) {
        Some(Algorithm::Mgf1Sha1) => Ok(RsaHashAlgorithm::Sha1),
        Some(Algorithm::Mgf1Sha256) => Ok(RsaHashAlgorithm::Sha256),
        Some(Algorithm::Mgf1Sha384) => Ok(RsaHashAlgorithm::Sha384),
        Some(Algorithm::Mgf1Sha512) => Ok(RsaHashAlgorithm::Sha512),
        _ => Err(DeviceError::InvalidData),
    }
}

fn hmac_length(algorithm: u8) -> Result<usize> {
    match algorithm {
        19 => Ok(20),
        20 => Ok(32),
        21 => Ok(48),
        22 => Ok(64),
        _ => Err(DeviceError::InvalidData),
    }
}

fn calculate_hmac(object: &ObjectRecord, data: &[u8]) -> Result<Vec<u8>> {
    let ObjectMaterial::Secret(secret) = &object.material else {
        return Err(DeviceError::InvalidData);
    };
    let algorithm = match object.info.algorithm {
        19 => software_key_core::digest::HashAlgorithm::Sha1,
        20 => software_key_core::digest::HashAlgorithm::Sha256,
        21 => software_key_core::digest::HashAlgorithm::Sha384,
        22 => software_key_core::digest::HashAlgorithm::Sha512,
        _ => return Err(DeviceError::InvalidData),
    };
    software_key_core::digest::hmac(algorithm, secret, data).map_err(|_| DeviceError::InvalidData)
}

fn raw_ecdh_secret(object: &ObjectRecord, peer_public: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    if montgomery_algorithm(object.info.algorithm).is_some() {
        montgomery_key(object)?
            .derive(peer_public)
            .map_err(|_| DeviceError::InvalidData)
    } else {
        derive_with_signing_key(signing_key(object)?, peer_public)
            .map_err(|_| DeviceError::InvalidData)
    }
}

fn ecdh_kdf_hash(value: u8) -> Result<HashAlgorithm> {
    match value {
        1 => Ok(HashAlgorithm::Sha1),
        2 => Ok(HashAlgorithm::Sha224),
        3 => Ok(HashAlgorithm::Sha256),
        4 => Ok(HashAlgorithm::Sha384),
        5 => Ok(HashAlgorithm::Sha512),
        6 => Ok(HashAlgorithm::Sha3_224),
        7 => Ok(HashAlgorithm::Sha3_256),
        8 => Ok(HashAlgorithm::Sha3_384),
        9 => Ok(HashAlgorithm::Sha3_512),
        _ => Err(DeviceError::InvalidData),
    }
}

fn validate_session_flags(flags: u8) -> Result<()> {
    if flags & !(FLAG_READABLE | FLAG_DERIVE | FLAG_VERIFY) == 0 {
        Ok(())
    } else {
        Err(DeviceError::InvalidData)
    }
}

fn validate_session_result_header(header: SessionResultHeader) -> Result<usize> {
    validate_session_flags(header.flags)?;
    if header.kind == SessionObjectKind::P256Private {
        return Err(DeviceError::InvalidData);
    }
    let output_length = usize::from(header.output_length);
    if output_length == 0 || output_length > 1024 {
        return Err(DeviceError::WrongLength);
    }
    Ok(output_length)
}

fn session_derivation_secret(objects: &SessionObjects, handle: u64) -> Result<Zeroizing<Vec<u8>>> {
    let object = objects.get(handle).ok_or(DeviceError::ObjectNotFound)?;
    if object.flags & FLAG_DERIVE == 0 {
        return Err(DeviceError::InsufficientPermissions);
    }
    object
        .secret_value()
        .map(|value| Zeroizing::new(value.to_vec()))
        .ok_or(DeviceError::InvalidData)
}

fn trim_label(label: &[u8]) -> Vec<u8> {
    label
        .split(|byte| *byte == 0)
        .next()
        .unwrap_or_default()
        .to_vec()
}

fn valid_option_value(value: u8) -> bool {
    matches!(value, OPTION_OFF | OPTION_ON | OPTION_FIX)
}

fn set_option_value(current: &mut u8, requested: u8) -> Result<()> {
    if !valid_option_value(requested) {
        return Err(DeviceError::InvalidData);
    }
    if *current == OPTION_FIX && requested != OPTION_FIX {
        return Err(DeviceError::InsufficientPermissions);
    }
    *current = requested;
    Ok(())
}

fn fips_disallowed_algorithm(algorithm: u8) -> bool {
    matches!(
        Algorithm::from_byte(algorithm),
        Some(
            Algorithm::RsaPkcs1Sha1
                | Algorithm::RsaPssSha1
                | Algorithm::EcdsaSha1
                | Algorithm::EcK256
                | Algorithm::RsaPkcs1Decrypt
        )
    )
}

fn command_changes_persistent_state(command: CommandCode) -> bool {
    matches!(
        command,
        CommandCode::PutOpaque
            | CommandCode::PutAuthenticationKey
            | CommandCode::PutAsymmetricKey
            | CommandCode::GenerateAsymmetricKey
            | CommandCode::ImportWrapped
            | CommandCode::PutWrapKey
            | CommandCode::SetOption
            | CommandCode::PutHmacKey
            | CommandCode::GenerateHmacKey
            | CommandCode::GenerateWrapKey
            | CommandCode::DeleteObject
            | CommandCode::PutTemplate
            | CommandCode::PutOtpAeadKey
            | CommandCode::GenerateOtpAeadKey
            | CommandCode::SetLogIndex
            | CommandCode::ChangeAuthenticationKey
            | CommandCode::PutSymmetricKey
            | CommandCode::GenerateSymmetricKey
            | CommandCode::PutPublicWrapKey
            | CommandCode::PutRsaWrappedKey
            | CommandCode::ImportRsaWrapped
            | CommandCode::ResetDevice
    )
}

fn command_is_meta(command: CommandCode) -> bool {
    matches!(
        command,
        CommandCode::Echo
            | CommandCode::CreateSession
            | CommandCode::AuthenticateSession
            | CommandCode::SessionMessage
            | CommandCode::GetDeviceInfo
            | CommandCode::GetDevicePublicKey
            | CommandCode::CloseSession
    )
}

fn command_can_be_audited(command: CommandCode) -> bool {
    !command_is_meta(command)
        || matches!(
            command,
            CommandCode::CreateSession | CommandCode::AuthenticateSession
        )
}

fn audit_key_ids(command: CommandCode, data: &[u8]) -> (u16, u16) {
    match command {
        CommandCode::SignAttestationCertificate => {
            decode_request::<SignAttestationCertificateRequest>(data)
                .map(|request| (request.target_id, request.attesting_id))
                .unwrap_or_default()
        }
        CommandCode::RewrapOtpAead => decode_request::<RewrapOtpAeadRequest>(data)
            .map(|request| (request.from_id, request.to_id))
            .unwrap_or_default(),
        CommandCode::ExportWrapped => decode_request::<ExportWrappedRequest>(data)
            .map(|request| (request.target.id, request.wrap_id))
            .unwrap_or_default(),
        CommandCode::ExportRsaWrapped => decode_request::<ExportRsaWrappedRequest>(data)
            .map(|request| (request.0.target.id, request.0.wrap_id))
            .unwrap_or_default(),
        _ => {
            let mut reader = WireReader::new(data);
            (reader.read_u16().unwrap_or_default(), 0)
        }
    }
}

#[cfg(test)]
mod tests;

#[cfg(test)]
#[path = "storage_tests.rs"]
mod storage_tests;
