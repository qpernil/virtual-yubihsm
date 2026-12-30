use crate::{Algorithm, Capability, CapabilitySet, DeviceError, Result};
use serde::{Deserialize, Serialize};
use software_key_core::{
    software_key_agreement::SoftwareMontgomeryKey, software_signing::SoftwareSigningKey,
};
use zeroize::{Zeroize, ZeroizeOnDrop};

pub const LABEL_LENGTH: usize = 40;

wire_enum! {
    #[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize)]
    pub enum ObjectType {
        Opaque = 0x01,
        AuthenticationKey = 0x02,
        AsymmetricKey = 0x03,
        WrapKey = 0x04,
        HmacKey = 0x05,
        Template = 0x06,
        OtpAeadKey = 0x07,
        SymmetricKey = 0x08,
        PublicWrapKey = 0x09,
    }
}

impl ObjectType {
    // AES keys of the same size have distinct wire IDs for each purpose.
    pub(crate) fn aes_key_length(self, algorithm: u8) -> Result<usize> {
        let algorithm = Algorithm::from_byte(algorithm).ok_or(DeviceError::InvalidData)?;
        match (self, algorithm) {
            (Self::SymmetricKey, Algorithm::Aes128 | Algorithm::Aes192 | Algorithm::Aes256)
            | (
                Self::WrapKey,
                Algorithm::Aes128CcmWrap | Algorithm::Aes192CcmWrap | Algorithm::Aes256CcmWrap,
            )
            | (
                Self::OtpAeadKey,
                Algorithm::Aes128YubicoOtp
                | Algorithm::Aes192YubicoOtp
                | Algorithm::Aes256YubicoOtp,
            ) => algorithm.aes_key_length().ok_or(DeviceError::InvalidData),
            _ => Err(DeviceError::InvalidData),
        }
    }

    pub(crate) fn info_length(self, algorithm: u8, material_len: usize) -> Result<usize> {
        match self {
            ObjectType::AuthenticationKey | ObjectType::PublicWrapKey => Ok(material_len + 8),
            ObjectType::AsymmetricKey => Algorithm::from_byte(algorithm)
                .and_then(Algorithm::asymmetric_object_length)
                .ok_or(DeviceError::InvalidData),
            ObjectType::WrapKey => match Algorithm::from_byte(algorithm) {
                Some(algorithm) if algorithm.is_rsa_key() => algorithm
                    .asymmetric_object_length()
                    .and_then(|length| length.checked_add(8))
                    .ok_or(DeviceError::InvalidData),
                _ => self.aes_key_length(algorithm).map(|_| material_len + 8),
            },
            ObjectType::HmacKey => Algorithm::from_byte(algorithm)
                .and_then(Algorithm::hmac_object_length)
                .ok_or(DeviceError::InvalidData),
            ObjectType::OtpAeadKey => Ok(material_len + 4),
            _ => Ok(material_len),
        }
    }

    pub fn deletion_capability(self) -> Capability {
        match self {
            Self::Opaque => Capability::DeleteOpaque,
            Self::AuthenticationKey => Capability::DeleteAuthenticationKey,
            Self::AsymmetricKey => Capability::DeleteAsymmetricKey,
            Self::WrapKey => Capability::DeleteWrapKey,
            Self::HmacKey => Capability::DeleteHmacKey,
            Self::Template => Capability::DeleteTemplate,
            Self::OtpAeadKey => Capability::DeleteOtpAeadKey,
            Self::SymmetricKey => Capability::DeleteSymmetricKey,
            Self::PublicWrapKey => Capability::DeletePublicWrapKey,
        }
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize)]
pub struct ObjectKey {
    pub object_type: ObjectType,
    pub id: u16,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct ObjectInfo {
    pub capabilities: CapabilitySet,
    pub id: u16,
    pub length: u16,
    pub domains: u16,
    pub object_type: ObjectType,
    pub algorithm: u8,
    pub sequence: u8,
    pub origin: u8,
    pub label: Vec<u8>,
    pub delegated_capabilities: CapabilitySet,
}

impl ObjectInfo {
    fn stores_private_key(&self) -> bool {
        self.object_type == ObjectType::AsymmetricKey
            || self.object_type == ObjectType::WrapKey
                && Algorithm::from_byte(self.algorithm).is_some_and(Algorithm::is_rsa_key)
    }

    pub fn validate(&self) -> Result<()> {
        if self.id == 0 || self.id == u16::MAX {
            return Err(DeviceError::InvalidId);
        }
        if self.domains == 0 || self.label.len() > LABEL_LENGTH {
            return Err(DeviceError::InvalidData);
        }
        Ok(())
    }

    pub fn key(&self) -> ObjectKey {
        ObjectKey {
            object_type: self.object_type,
            id: self.id,
        }
    }

    pub fn encode(&self) -> [u8; 66] {
        let mut output = [0; 66];
        output[..8].copy_from_slice(&self.capabilities.to_bytes());
        output[8..10].copy_from_slice(&self.id.to_be_bytes());
        output[10..12].copy_from_slice(&self.length.to_be_bytes());
        output[12..14].copy_from_slice(&self.domains.to_be_bytes());
        output[14] = self.object_type as u8;
        output[15] = self.algorithm;
        output[16] = self.sequence;
        output[17] = self.origin;
        output[18..18 + self.label.len()].copy_from_slice(&self.label);
        output[58..].copy_from_slice(&self.delegated_capabilities.to_bytes());
        output
    }
}

#[derive(Clone, Deserialize, Eq, PartialEq, Serialize, Zeroize, ZeroizeOnDrop)]
pub enum AuthenticationKeyMaterial {
    /// K-ENC followed by K-MAC.
    Symmetric(Vec<u8>),
    /// Uncompressed SEC1 P-256 public point.
    Asymmetric(Vec<u8>),
}

impl std::fmt::Debug for AuthenticationKeyMaterial {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuthenticationKeyMaterial")
            .field("kind", &std::mem::discriminant(self))
            .finish_non_exhaustive()
    }
}

#[derive(Clone)]
pub enum ObjectMaterial {
    Authentication(AuthenticationKeyMaterial),
    /// Parsed, validated, and precomputed private signing key used at runtime.
    SigningKey(SoftwareSigningKey),
    /// Parsed Montgomery-curve private key used at runtime.
    MontgomeryKey(SoftwareMontgomeryKey),
    MlKemKey(software_key_core::post_quantum::MlKemPrivateKey),
    HybridKemKey(software_key_core::hybrid_kem::HybridKemPrivateKey),
    CompositeMlDsaKey(software_key_core::composite_ml_dsa::CompositeMlDsaPrivateKey),
    /// Symmetric, HMAC, and other byte-oriented secret material.
    Secret(Vec<u8>),
    Opaque(Vec<u8>),
    Public(Vec<u8>),
    OtpAeadKey {
        nonce_id: [u8; 4],
        key: Vec<u8>,
    },
}

impl std::fmt::Debug for ObjectMaterial {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ObjectMaterial")
            .field("kind", &std::mem::discriminant(self))
            .finish_non_exhaustive()
    }
}

impl ObjectMaterial {
    pub fn len(&self) -> usize {
        match self {
            Self::Authentication(AuthenticationKeyMaterial::Symmetric(value))
            | Self::Authentication(AuthenticationKeyMaterial::Asymmetric(value))
            | Self::Secret(value)
            | Self::Opaque(value)
            | Self::Public(value) => value.len(),
            Self::SigningKey(key) => crate::algorithm::signing_key_length(key.key_kind()),
            Self::MontgomeryKey(key) => crate::algorithm::montgomery_key_length(key.curve()),
            Self::MlKemKey(_) => 64,
            Self::HybridKemKey(_) => 32,
            Self::CompositeMlDsaKey(key) => key.construction().private_key_length(),
            Self::OtpAeadKey { key, .. } => key.len(),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl PartialEq for ObjectMaterial {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Authentication(a), Self::Authentication(b)) => a == b,
            (Self::SigningKey(a), Self::SigningKey(b)) => {
                a.key_kind() == b.key_kind() && a.serialized().ok() == b.serialized().ok()
            }
            (Self::MontgomeryKey(a), Self::MontgomeryKey(b)) => a.serialized() == b.serialized(),
            (Self::MlKemKey(a), Self::MlKemKey(b)) => {
                a.parameter_set() == b.parameter_set()
                    && a.expanded_private_key() == b.expanded_private_key()
            }
            (Self::CompositeMlDsaKey(a), Self::CompositeMlDsaKey(b)) => {
                a.construction() == b.construction() && a.serialized().ok() == b.serialized().ok()
            }
            (Self::HybridKemKey(a), Self::HybridKemKey(b)) => {
                a.construction() == b.construction() && a.seed() == b.seed()
            }
            (Self::Secret(a), Self::Secret(b))
            | (Self::Opaque(a), Self::Opaque(b))
            | (Self::Public(a), Self::Public(b)) => a == b,
            (
                Self::OtpAeadKey {
                    nonce_id: a_nonce,
                    key: a_key,
                },
                Self::OtpAeadKey {
                    nonce_id: b_nonce,
                    key: b_key,
                },
            ) => a_nonce == b_nonce && a_key == b_key,
            _ => false,
        }
    }
}

impl Eq for ObjectMaterial {}

impl Zeroize for ObjectMaterial {
    fn zeroize(&mut self) {
        match self {
            Self::Authentication(value) => value.zeroize(),
            // Typed private keys clear themselves when their owning wrapper is
            // dropped; they are intentionally never converted back to bytes
            // merely to wipe a temporary representation.
            Self::SigningKey(_)
            | Self::MontgomeryKey(_)
            | Self::MlKemKey(_)
            | Self::HybridKemKey(_)
            | Self::CompositeMlDsaKey(_) => {}
            Self::Secret(value) | Self::Opaque(value) | Self::Public(value) => value.zeroize(),
            Self::OtpAeadKey { nonce_id, key } => {
                nonce_id.zeroize();
                key.zeroize();
            }
        }
    }
}

impl Drop for ObjectMaterial {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for ObjectMaterial {}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ObjectRecord {
    pub info: ObjectInfo,
    pub material: ObjectMaterial,
}

/// Persistence-only representation. It intentionally contains no parsed
/// runtime keys and retains the existing CBOR shape.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub(crate) struct StoredObjectRecord {
    pub(crate) info: ObjectInfo,
    pub(crate) material: StoredObjectMaterial,
}

#[derive(Clone, Deserialize, Eq, PartialEq, Serialize, Zeroize, ZeroizeOnDrop)]
pub(crate) enum StoredObjectMaterial {
    Authentication(AuthenticationKeyMaterial),
    Secret(Vec<u8>),
    Opaque(Vec<u8>),
    Public(Vec<u8>),
    OtpAeadKey { nonce_id: [u8; 4], key: Vec<u8> },
}

impl std::fmt::Debug for StoredObjectMaterial {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StoredObjectMaterial")
            .field("kind", &std::mem::discriminant(self))
            .finish_non_exhaustive()
    }
}

impl StoredObjectMaterial {
    pub(crate) fn len(&self) -> usize {
        match self {
            Self::Authentication(AuthenticationKeyMaterial::Symmetric(value))
            | Self::Authentication(AuthenticationKeyMaterial::Asymmetric(value))
            | Self::Secret(value)
            | Self::Opaque(value)
            | Self::Public(value) => value.len(),
            Self::OtpAeadKey { key, .. } => key.len(),
        }
    }
}

impl ObjectRecord {
    pub(crate) fn to_stored(&self) -> Result<StoredObjectRecord> {
        let material = match &self.material {
            ObjectMaterial::Authentication(value) => {
                StoredObjectMaterial::Authentication(value.clone())
            }
            ObjectMaterial::SigningKey(key) => {
                let algorithm =
                    Algorithm::from_byte(self.info.algorithm).ok_or(DeviceError::InvalidData)?;
                let encoded = if algorithm.is_rsa_key() {
                    let [p, q, _, _, _] = key
                        .rsa_crt_components()
                        .map_err(|_| DeviceError::InvalidData)?;
                    let component_length = algorithm
                        .asymmetric_key_length()
                        .ok_or(DeviceError::InvalidData)?
                        / 2;
                    if p.len() > component_length || q.len() > component_length {
                        return Err(DeviceError::InvalidData);
                    }
                    let mut encoded = vec![0; 2 * component_length];
                    let (first, second) = encoded.split_at_mut(component_length);
                    first[component_length - p.len()..].copy_from_slice(&p);
                    second[component_length - q.len()..].copy_from_slice(&q);
                    encoded
                } else {
                    key.serialized()
                        .map_err(|_| DeviceError::InvalidData)?
                        .to_vec()
                };
                StoredObjectMaterial::Secret(encoded)
            }
            ObjectMaterial::MontgomeryKey(key) => {
                StoredObjectMaterial::Secret(key.serialized().to_vec())
            }
            ObjectMaterial::MlKemKey(key) => {
                StoredObjectMaterial::Secret(key.serialized().to_vec())
            }
            ObjectMaterial::HybridKemKey(key) => StoredObjectMaterial::Secret(key.seed().to_vec()),
            ObjectMaterial::CompositeMlDsaKey(key) => StoredObjectMaterial::Secret(
                key.serialized()
                    .map_err(|_| DeviceError::InvalidData)?
                    .to_vec(),
            ),
            ObjectMaterial::Secret(value) => StoredObjectMaterial::Secret(value.clone()),
            ObjectMaterial::Opaque(value) => StoredObjectMaterial::Opaque(value.clone()),
            ObjectMaterial::Public(value) => StoredObjectMaterial::Public(value.clone()),
            ObjectMaterial::OtpAeadKey { nonce_id, key } => StoredObjectMaterial::OtpAeadKey {
                nonce_id: *nonce_id,
                key: key.clone(),
            },
        };
        Ok(StoredObjectRecord {
            info: self.info.clone(),
            material,
        })
    }

    pub(crate) fn from_stored(stored: StoredObjectRecord) -> Result<Self> {
        let material = match &stored.material {
            StoredObjectMaterial::Authentication(value) => {
                ObjectMaterial::Authentication(value.clone())
            }
            StoredObjectMaterial::Secret(value) if stored.info.stores_private_key() => {
                typed_private_material(&stored.info, value)?
            }
            StoredObjectMaterial::Secret(value) => ObjectMaterial::Secret(value.clone()),
            StoredObjectMaterial::Opaque(value) => ObjectMaterial::Opaque(value.clone()),
            StoredObjectMaterial::Public(value) => ObjectMaterial::Public(value.clone()),
            StoredObjectMaterial::OtpAeadKey { nonce_id, key } => ObjectMaterial::OtpAeadKey {
                nonce_id: *nonce_id,
                key: key.clone(),
            },
        };
        Ok(Self {
            info: stored.info,
            material,
        })
    }

    /// Convert boundary byte material to the authoritative parsed runtime form.
    pub(crate) fn promote_private_material(&mut self) -> Result<()> {
        let ObjectMaterial::Secret(value) = &self.material else {
            return Ok(());
        };
        if self.info.stores_private_key() {
            self.material = typed_private_material(&self.info, value)?;
        }
        Ok(())
    }

    pub fn expected_info_length(&self) -> Result<usize> {
        self.info
            .object_type
            .info_length(self.info.algorithm, self.material.len())
    }

    pub fn normalize_info_length(&mut self) -> Result<()> {
        self.info.length = self
            .expected_info_length()?
            .try_into()
            .map_err(|_| DeviceError::WrongLength)?;
        Ok(())
    }

    pub fn validate(&self) -> Result<()> {
        self.info.validate()?;
        let algorithm = Algorithm::from_byte(self.info.algorithm);
        if self.info.stores_private_key()
            && algorithm.and_then(Algorithm::asymmetric_key_length) != Some(self.material.len())
        {
            return Err(DeviceError::InvalidData);
        }
        if usize::from(self.info.length) != self.expected_info_length()? {
            return Err(DeviceError::InvalidData);
        }
        Ok(())
    }
}

fn typed_private_material(info: &ObjectInfo, encoded: &[u8]) -> Result<ObjectMaterial> {
    let algorithm = Algorithm::from_byte(info.algorithm).ok_or(DeviceError::InvalidData)?;
    if !algorithm.is_rsa_key() {
        return decode_non_rsa_private_key(algorithm, encoded);
    }
    let expected = algorithm
        .asymmetric_key_length()
        .ok_or(DeviceError::InvalidData)?;
    if encoded.len() != expected || expected % 2 != 0 {
        return Err(DeviceError::InvalidData);
    }
    let (p, q) = encoded.split_at(expected / 2);
    SoftwareSigningKey::restore_rsa_primes(p, q, &[1, 0, 1])
        .map(ObjectMaterial::SigningKey)
        .map_err(|_| DeviceError::InvalidData)
}

// RSA has distinct import and trusted restoration policies. The remaining
// algorithms use the same typed decoders for both sources.
pub(crate) fn decode_non_rsa_private_key(
    algorithm: Algorithm,
    encoded: &[u8],
) -> Result<ObjectMaterial> {
    if let Some(parameters) = algorithm.ml_kem() {
        return software_key_core::post_quantum::MlKemPrivateKey::from_serialized(
            parameters, encoded,
        )
        .map(ObjectMaterial::MlKemKey)
        .map_err(|_| DeviceError::InvalidData);
    }
    if let Some(construction) = algorithm.composite_ml_dsa() {
        return software_key_core::composite_ml_dsa::CompositeMlDsaPrivateKey::from_serialized(
            construction,
            encoded,
        )
        .map(ObjectMaterial::CompositeMlDsaKey)
        .map_err(|_| DeviceError::InvalidData);
    }
    if let Some(construction) = algorithm.hybrid_kem() {
        return software_key_core::hybrid_kem::HybridKemPrivateKey::from_seed_slice(
            construction,
            encoded,
        )
        .map(ObjectMaterial::HybridKemKey)
        .map_err(|_| DeviceError::InvalidData);
    }
    if let Some(curve) = algorithm.montgomery_curve() {
        return SoftwareMontgomeryKey::from_serialized(curve, encoded)
            .map(ObjectMaterial::MontgomeryKey)
            .map_err(|_| DeviceError::InvalidData);
    }
    SoftwareSigningKey::from_serialized_for_kind(algorithm.signing_key_kind()?, encoded)
        .map(ObjectMaterial::SigningKey)
        .map_err(|_| DeviceError::InvalidData)
}

#[test]
fn aes_key_lengths_are_specific_to_object_type() {
    use Algorithm::*;
    let groups = [
        (ObjectType::SymmetricKey, [Aes128, Aes192, Aes256]),
        (
            ObjectType::WrapKey,
            [Aes128CcmWrap, Aes192CcmWrap, Aes256CcmWrap],
        ),
        (
            ObjectType::OtpAeadKey,
            [Aes128YubicoOtp, Aes192YubicoOtp, Aes256YubicoOtp],
        ),
    ];
    for (purpose, algorithms) in groups {
        for (algorithm, length) in algorithms.into_iter().zip([16, 24, 32]) {
            for (object_type, _) in groups {
                let expected = if object_type == purpose {
                    Ok(length)
                } else {
                    Err(DeviceError::InvalidData)
                };
                assert_eq!(object_type.aes_key_length(algorithm as u8), expected);
            }
        }
    }
}

#[test]
fn debug_redacts_runtime_and_stored_secrets() {
    let secret = vec![213; 32];
    let auth = AuthenticationKeyMaterial::Symmetric(secret.clone());
    let runtime = ObjectMaterial::Secret(secret.clone());
    let stored = StoredObjectMaterial::Secret(secret);
    for value in [&auth as &dyn std::fmt::Debug, &runtime, &stored] {
        for text in [format!("{value:?}"), format!("{value:#?}")] {
            assert!(!text.contains("213"));
        }
    }
}
