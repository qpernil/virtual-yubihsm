use super::*;
use der::asn1::OctetStringRef;

#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
struct Rfc8410PrivateKeyInfo<'a> {
    version: u8,
    private_key_algorithm: AlgorithmIdentifierOwned,
    private_key: &'a OctetStringRef,
}

fn montgomery_pkcs8(
    oid: ObjectIdentifier,
    key: &SoftwareMontgomeryKey,
) -> Result<Zeroizing<Vec<u8>>> {
    let inner = OctetStringRef::new(&key.serialized())
        .map_err(|_| DeviceError::InvalidData)?
        .to_der()
        .map(Zeroizing::new)
        .map_err(|_| DeviceError::InvalidData)?;
    Rfc8410PrivateKeyInfo {
        version: 0,
        private_key_algorithm: AlgorithmIdentifierOwned {
            oid,
            parameters: None,
        },
        private_key: OctetStringRef::new(&inner).map_err(|_| DeviceError::InvalidData)?,
    }
    .to_der()
    .map(Zeroizing::new)
    .map_err(|_| DeviceError::InvalidData)
}

fn montgomery_from_pkcs8(
    curve: MontgomeryCurve,
    oid: ObjectIdentifier,
    encoded: &[u8],
) -> Result<SoftwareMontgomeryKey> {
    let info = Rfc8410PrivateKeyInfo::from_der(encoded).map_err(|_| DeviceError::InvalidData)?;
    if info.version != 0
        || info.private_key_algorithm.oid != oid
        || info.private_key_algorithm.parameters.is_some()
    {
        return Err(DeviceError::InvalidData);
    }
    let secret = <&OctetStringRef>::from_der(info.private_key.as_bytes())
        .map_err(|_| DeviceError::InvalidData)?;
    SoftwareMontgomeryKey::from_serialized(curve, secret.as_bytes())
        .map_err(|_| DeviceError::InvalidData)
}

pub(super) fn asymmetric_pkcs8(object: &ObjectRecord) -> Result<Zeroizing<Vec<u8>>> {
    if let Some((curve, oid)) = montgomery_algorithm(object.info.algorithm) {
        return montgomery_pkcs8(oid, montgomery_key_for_curve(object, curve)?);
    }
    signing_key(object)?
        .to_pkcs8_der()
        .map_err(|_| DeviceError::InvalidData)
}

pub(super) fn asymmetric_material_from_pkcs8(
    algorithm: Algorithm,
    encoded: &[u8],
) -> Result<ObjectMaterial> {
    if let Some((curve, oid)) = montgomery_algorithm(algorithm as u8) {
        return montgomery_from_pkcs8(curve, oid, encoded).map(ObjectMaterial::MontgomeryKey);
    }
    let key = SoftwareSigningKey::from_pkcs8_der_for_kind(algorithm.signing_key_kind()?, encoded)
        .map_err(|_| DeviceError::InvalidData)?;
    if algorithm.is_rsa_key() {
        let SoftwarePublicKey::Rsa { modulus, exponent } = key.public_key() else {
            return Err(DeviceError::InvalidData);
        };
        if exponent != [1, 0, 1] || algorithm.asymmetric_key_length() != Some(modulus.len()) {
            return Err(DeviceError::InvalidData);
        }
        return Ok(ObjectMaterial::SigningKey(key));
    }
    if algorithm.ml_dsa().is_none()
        && algorithm.asymmetric_key_length() != key.private_value().as_deref().map(Vec::len)
    {
        return Err(DeviceError::InvalidData);
    }
    Ok(ObjectMaterial::SigningKey(key))
}

fn validate_wrapped_object(object: &ObjectRecord) -> Result<()> {
    object.validate()?;
    let algorithm = Algorithm::from_byte(object.info.algorithm).ok_or(DeviceError::InvalidData)?;
    let valid = match (&object.info.object_type, &object.material) {
        (ObjectType::Opaque, ObjectMaterial::Opaque(_)) => {
            matches!(
                algorithm,
                Algorithm::OpaqueData | Algorithm::OpaqueX509Certificate
            )
        }
        (ObjectType::Template, ObjectMaterial::Opaque(_)) => algorithm == Algorithm::TemplateSsh,
        (ObjectType::AuthenticationKey, ObjectMaterial::Authentication(authentication)) => {
            parse_authentication_key_material(
                object.info.algorithm,
                match authentication {
                    AuthenticationKeyMaterial::Symmetric(value)
                    | AuthenticationKeyMaterial::Asymmetric(value) => value,
                },
            )
            .is_ok_and(|parsed| &parsed == authentication)
        }
        (ObjectType::AsymmetricKey, ObjectMaterial::SigningKey(value)) => {
            if let Some(parameters) = algorithm.ml_dsa() {
                value.key_kind() == KeyKind::MlDsa(parameters)
            } else {
                !matches!(algorithm, Algorithm::X25519 | Algorithm::X448)
                    && algorithm.asymmetric_key_length()
                        == Some(value.private_value().map_or_else(
                            || algorithm.asymmetric_key_length().unwrap_or_default(),
                            |private| private.len(),
                        ))
            }
        }
        (ObjectType::AsymmetricKey, ObjectMaterial::MontgomeryKey(_)) => {
            matches!(algorithm, Algorithm::X25519 | Algorithm::X448)
        }
        (ObjectType::AsymmetricKey, ObjectMaterial::MlKemKey(value)) => {
            algorithm.ml_kem() == Some(value.parameter_set())
        }
        (ObjectType::AsymmetricKey, ObjectMaterial::CompositeMlDsaKey(value)) => {
            algorithm.composite_ml_dsa() == Some(value.construction())
        }
        (ObjectType::AsymmetricKey, ObjectMaterial::HybridKemKey(value)) => {
            algorithm.hybrid_kem() == Some(value.construction())
        }
        (ObjectType::WrapKey, ObjectMaterial::SigningKey(value)) if algorithm.is_rsa_key() => {
            matches!(value, SoftwareSigningKey::Rsa(_))
        }
        (ObjectType::WrapKey | ObjectType::SymmetricKey, ObjectMaterial::Secret(value))
        | (ObjectType::OtpAeadKey, ObjectMaterial::OtpAeadKey { key: value, .. }) => {
            object
                .info
                .object_type
                .aes_key_length(object.info.algorithm)?
                == value.len()
        }
        (ObjectType::HmacKey, ObjectMaterial::Secret(value)) => {
            algorithm.hmac_object_length().is_some() && (1..=128).contains(&value.len())
        }
        (ObjectType::PublicWrapKey, ObjectMaterial::Public(value)) => {
            algorithm.is_rsa_key() && algorithm.asymmetric_key_length() == Some(value.len())
        }
        _ => false,
    };
    if valid {
        Ok(())
    } else {
        Err(DeviceError::InvalidData)
    }
}

// Serialize borrowed bytes as CBOR byte strings without cloning key material
// into an intermediate Value tree.
struct Bytes<'a>(&'a [u8]);

impl Serialize for Bytes<'_> {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        serializer.serialize_bytes(self.0)
    }
}

#[derive(Serialize)]
#[serde(untagged)]
enum WrappedMaterial<'a> {
    Single(u8, Bytes<'a>),
    Otp(u8, Bytes<'a>, Bytes<'a>),
}

pub(super) fn encode_wrapped_object(object: &ObjectRecord) -> Result<Zeroizing<Vec<u8>>> {
    validate_wrapped_object(object)?;
    let pkcs8;
    let material = match &object.material {
        ObjectMaterial::SigningKey(_) | ObjectMaterial::MontgomeryKey(_) => {
            pkcs8 = asymmetric_pkcs8(object)?;
            WrappedMaterial::Single(WRAPPED_MATERIAL_PKCS8, Bytes(&pkcs8))
        }
        ObjectMaterial::Secret(value) => {
            WrappedMaterial::Single(WRAPPED_MATERIAL_SECRET, Bytes(value))
        }
        ObjectMaterial::Opaque(value) => {
            WrappedMaterial::Single(WRAPPED_MATERIAL_OPAQUE, Bytes(value))
        }
        ObjectMaterial::Public(value) => {
            WrappedMaterial::Single(WRAPPED_MATERIAL_PUBLIC, Bytes(value))
        }
        ObjectMaterial::Authentication(AuthenticationKeyMaterial::Symmetric(value)) => {
            WrappedMaterial::Single(WRAPPED_MATERIAL_AUTHENTICATION_SYMMETRIC, Bytes(value))
        }
        ObjectMaterial::Authentication(AuthenticationKeyMaterial::Asymmetric(value)) => {
            WrappedMaterial::Single(WRAPPED_MATERIAL_AUTHENTICATION_ASYMMETRIC, Bytes(value))
        }
        ObjectMaterial::OtpAeadKey { nonce_id, key } => {
            WrappedMaterial::Otp(WRAPPED_MATERIAL_OTP_AEAD, Bytes(nonce_id), Bytes(key))
        }
        _ => return Err(DeviceError::InvalidData),
    };
    let info = &object.info;
    let output = secret_cbor::encode(&(
        WRAPPED_OBJECT_SCHEMA,
        WRAPPED_OBJECT_VERSION,
        info.object_type as u8,
        info.id,
        info.domains,
        Bytes(&info.capabilities.to_bytes()),
        info.algorithm,
        info.origin & 0x0f,
        Bytes(&info.label),
        Bytes(&info.delegated_capabilities.to_bytes()),
        material,
    ))?;
    if output.len() > usize::from(u16::MAX) {
        return Err(DeviceError::WrongLength);
    }
    Ok(output)
}

// Keep decoded byte strings guarded even when a later field or the
// material type is invalid. Transfer ownership only into a validated field.
#[derive(zeroize::ZeroizeOnDrop)]
struct DecodedBytes(Vec<u8>);

impl DecodedBytes {
    fn take(mut self) -> Vec<u8> {
        std::mem::take(&mut self.0)
    }

    fn array<const N: usize>(&self) -> Result<[u8; N]> {
        self.0
            .as_slice()
            .try_into()
            .map_err(|_| DeviceError::InvalidData)
    }
}

impl<'de> Deserialize<'de> for DecodedBytes {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        struct Visitor;

        impl serde::de::Visitor<'_> for Visitor {
            type Value = DecodedBytes;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a CBOR byte string")
            }

            fn visit_bytes<E: serde::de::Error>(
                self,
                bytes: &[u8],
            ) -> std::result::Result<Self::Value, E> {
                Ok(DecodedBytes(bytes.to_vec()))
            }
        }
        deserializer.deserialize_bytes(Visitor)
    }
}

#[derive(Deserialize)]
struct DecodedMaterial(u8, DecodedBytes, #[serde(default)] Option<DecodedBytes>);

fn decode_wrapped_material(
    object_type: ObjectType,
    algorithm: Algorithm,
    DecodedMaterial(kind, bytes, extra): DecodedMaterial,
) -> Result<ObjectMaterial> {
    use ObjectType::*;
    match (kind, object_type, extra) {
        (WRAPPED_MATERIAL_SECRET, WrapKey | HmacKey | SymmetricKey, None)
            if !(object_type == WrapKey && algorithm.is_rsa_key()) =>
        {
            Ok(ObjectMaterial::Secret(bytes.take()))
        }
        (WRAPPED_MATERIAL_PKCS8, AsymmetricKey, None) => {
            asymmetric_material_from_pkcs8(algorithm, &bytes.0)
        }
        (WRAPPED_MATERIAL_PKCS8, WrapKey, None) if algorithm.is_rsa_key() => {
            asymmetric_material_from_pkcs8(algorithm, &bytes.0)
        }
        (WRAPPED_MATERIAL_OPAQUE, Opaque | Template, None) => {
            Ok(ObjectMaterial::Opaque(bytes.take()))
        }
        (WRAPPED_MATERIAL_PUBLIC, PublicWrapKey, None) => Ok(ObjectMaterial::Public(bytes.take())),
        (WRAPPED_MATERIAL_AUTHENTICATION_SYMMETRIC, AuthenticationKey, None) => Ok(
            ObjectMaterial::Authentication(AuthenticationKeyMaterial::Symmetric(bytes.take())),
        ),
        (WRAPPED_MATERIAL_AUTHENTICATION_ASYMMETRIC, AuthenticationKey, None) => Ok(
            ObjectMaterial::Authentication(AuthenticationKeyMaterial::Asymmetric(bytes.take())),
        ),
        (WRAPPED_MATERIAL_OTP_AEAD, OtpAeadKey, Some(key)) => Ok(ObjectMaterial::OtpAeadKey {
            nonce_id: bytes.array()?,
            key: key.take(),
        }),
        _ => Err(DeviceError::InvalidData),
    }
}

pub(super) fn decode_wrapped_object(data: &[u8]) -> Result<ObjectRecord> {
    if data.len() > usize::from(u16::MAX) {
        return Err(DeviceError::WrongLength);
    }
    #[derive(Deserialize)]
    struct WrappedObject(
        String,
        u8,
        u8,
        u16,
        u16,
        DecodedBytes,
        u8,
        u8,
        DecodedBytes,
        DecodedBytes,
        DecodedMaterial,
    );

    // Every definite byte string fits in the guarded scratch allocation.
    let mut scratch = Zeroizing::new(vec![0; data.len()]);
    let WrappedObject(
        schema,
        version,
        object_type,
        id,
        domains,
        capabilities,
        algorithm_byte,
        origin,
        label,
        delegated_capabilities,
        material,
    ) = secret_cbor::decode(data, &mut scratch)?;
    if schema != WRAPPED_OBJECT_SCHEMA || version != WRAPPED_OBJECT_VERSION || origin & 0xf0 != 0 {
        return Err(DeviceError::InvalidData);
    }
    let object_type = ObjectType::from_byte(object_type).ok_or(DeviceError::InvalidData)?;
    let algorithm = Algorithm::from_byte(algorithm_byte).ok_or(DeviceError::InvalidData)?;
    let capabilities = CapabilitySet::from_bytes(capabilities.array()?);
    let delegated_capabilities = CapabilitySet::from_bytes(delegated_capabilities.array()?);
    let material = decode_wrapped_material(object_type, algorithm, material)?;
    let label = label.take();
    let mut record = ObjectRecord {
        info: ObjectInfo {
            capabilities,
            id,
            length: 0,
            domains,
            object_type,
            algorithm: algorithm_byte,
            sequence: 0,
            origin,
            label,
            delegated_capabilities,
        },
        material,
    };
    record.normalize_info_length()?;
    if encode_wrapped_object(&record)?.as_slice() != data {
        return Err(DeviceError::InvalidData);
    }
    Ok(record)
}

pub(super) fn rsa_oaep_hash(algorithm: u8) -> Result<RsaHashAlgorithm> {
    match Algorithm::from_byte(algorithm) {
        Some(Algorithm::RsaOaepSha1) => Ok(RsaHashAlgorithm::Sha1),
        Some(Algorithm::RsaOaepSha256) => Ok(RsaHashAlgorithm::Sha256),
        Some(Algorithm::RsaOaepSha384) => Ok(RsaHashAlgorithm::Sha384),
        Some(Algorithm::RsaOaepSha512) => Ok(RsaHashAlgorithm::Sha512),
        _ => Err(DeviceError::InvalidData),
    }
}

pub(super) fn rsa_aes_wrap(
    public_key: &SoftwarePublicKey,
    aes_length: usize,
    plaintext: &[u8],
    label_digest: &[u8],
    mgf_hash: RsaHashAlgorithm,
) -> Result<Vec<u8>> {
    let mut aes_key = Zeroizing::new(vec![0; aes_length]);
    getrandom::fill(&mut aes_key).map_err(|_| DeviceError::StorageFailed)?;
    let encrypted_key = public_key
        .encrypt_rsa_oaep_digest(&aes_key, label_digest, mgf_hash)
        .map_err(|_| DeviceError::InvalidData)?;
    let wrapped = wrap_aes_kwp(&aes_key, plaintext).map_err(|_| DeviceError::InvalidData)?;
    Ok([encrypted_key.as_slice(), wrapped.as_slice()].concat())
}

pub(super) fn rsa_aes_unwrap(
    private_key: &SoftwareSigningKey,
    wrapped: &[u8],
    modulus_length: usize,
    label_digest: &[u8],
    mgf_hash: RsaHashAlgorithm,
) -> Result<Zeroizing<Vec<u8>>> {
    if wrapped.len() <= modulus_length {
        return Err(DeviceError::WrongLength);
    }
    let aes_key = private_key
        .decrypt_rsa_oaep_digest(&wrapped[..modulus_length], label_digest, mgf_hash)
        .map_err(|_| DeviceError::InvalidData)?;
    if !matches!(aes_key.len(), 16 | 24 | 32) {
        return Err(DeviceError::InvalidData);
    }
    unwrap_aes_kwp(&aes_key, &wrapped[modulus_length..]).map_err(|_| DeviceError::InvalidData)
}
