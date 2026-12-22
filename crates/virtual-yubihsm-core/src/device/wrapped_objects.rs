use super::*;

#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
struct Rfc8410PrivateKeyInfo {
    version: u8,
    private_key_algorithm: AlgorithmIdentifierOwned,
    private_key: OctetString,
}

fn montgomery_pkcs8(
    curve: MontgomeryCurve,
    oid: ObjectIdentifier,
    secret: &[u8],
) -> Result<Vec<u8>> {
    SoftwareMontgomeryKey::from_serialized(curve, secret).map_err(|_| DeviceError::InvalidData)?;
    let inner = OctetString::new(secret.to_vec())
        .map_err(|_| DeviceError::InvalidData)?
        .to_der()
        .map_err(|_| DeviceError::InvalidData)?;
    Rfc8410PrivateKeyInfo {
        version: 0,
        private_key_algorithm: AlgorithmIdentifierOwned {
            oid,
            parameters: None,
        },
        private_key: OctetString::new(inner).map_err(|_| DeviceError::InvalidData)?,
    }
    .to_der()
    .map_err(|_| DeviceError::InvalidData)
}

fn montgomery_from_pkcs8(
    curve: MontgomeryCurve,
    oid: ObjectIdentifier,
    encoded: &[u8],
) -> Result<Vec<u8>> {
    let info = Rfc8410PrivateKeyInfo::from_der(encoded).map_err(|_| DeviceError::InvalidData)?;
    if info.version != 0
        || info.private_key_algorithm.oid != oid
        || info.private_key_algorithm.parameters.is_some()
    {
        return Err(DeviceError::InvalidData);
    }
    let secret = OctetString::from_der(info.private_key.as_bytes())
        .map_err(|_| DeviceError::InvalidData)?
        .as_bytes()
        .to_vec();
    SoftwareMontgomeryKey::from_serialized(curve, &secret).map_err(|_| DeviceError::InvalidData)?;
    Ok(secret)
}

pub(super) fn asymmetric_pkcs8(object: &ObjectRecord) -> Result<Vec<u8>> {
    if let Some((curve, oid)) = montgomery_algorithm(object.info.algorithm) {
        return montgomery_pkcs8(
            curve,
            oid,
            &montgomery_key_for_curve(object, curve)?.serialized(),
        );
    }
    signing_key(object)?
        .to_pkcs8_der()
        .map(|encoded| encoded.to_vec())
        .map_err(|_| DeviceError::InvalidData)
}

pub(super) fn asymmetric_material_from_pkcs8(
    algorithm: Algorithm,
    encoded: &[u8],
) -> Result<ObjectMaterial> {
    if let Some((curve, oid)) = montgomery_algorithm(algorithm as u8) {
        let serialized = montgomery_from_pkcs8(curve, oid, encoded)?;
        return SoftwareMontgomeryKey::from_serialized(curve, &serialized)
            .map(ObjectMaterial::MontgomeryKey)
            .map_err(|_| DeviceError::InvalidData);
    }
    let key = SoftwareSigningKey::from_pkcs8_der_for_kind(asymmetric_key_kind(algorithm)?, encoded)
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
        (ObjectType::WrapKey, ObjectMaterial::Secret(value)) => {
            matches!(
                algorithm,
                Algorithm::Aes128CcmWrap | Algorithm::Aes192CcmWrap | Algorithm::Aes256CcmWrap
            ) && algorithm.aes_key_length() == Some(value.len())
        }
        (ObjectType::HmacKey, ObjectMaterial::Secret(value)) => {
            algorithm.hmac_object_length().is_some() && (1..=128).contains(&value.len())
        }
        (ObjectType::OtpAeadKey, ObjectMaterial::OtpAeadKey { key, .. }) => {
            matches!(
                algorithm,
                Algorithm::Aes128YubicoOtp
                    | Algorithm::Aes192YubicoOtp
                    | Algorithm::Aes256YubicoOtp
            ) && algorithm.aes_key_length() == Some(key.len())
        }
        (ObjectType::SymmetricKey, ObjectMaterial::Secret(value)) => {
            matches!(
                algorithm,
                Algorithm::Aes128 | Algorithm::Aes192 | Algorithm::Aes256
            ) && algorithm.aes_key_length() == Some(value.len())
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

fn wrapped_material(object: &ObjectRecord) -> Result<CborValue> {
    let (kind, values) = match (&object.info.object_type, &object.material) {
        (ObjectType::AsymmetricKey, ObjectMaterial::SigningKey(_))
        | (ObjectType::AsymmetricKey, ObjectMaterial::MontgomeryKey(_))
        | (ObjectType::WrapKey, ObjectMaterial::SigningKey(_))
            if Algorithm::from_byte(object.info.algorithm).is_some_and(Algorithm::is_rsa_key)
                || object.info.object_type == ObjectType::AsymmetricKey =>
        {
            (
                WRAPPED_MATERIAL_PKCS8,
                vec![CborValue::Bytes(asymmetric_pkcs8(object)?)],
            )
        }
        (
            ObjectType::WrapKey | ObjectType::HmacKey | ObjectType::SymmetricKey,
            ObjectMaterial::Secret(value),
        ) => (
            WRAPPED_MATERIAL_SECRET,
            vec![CborValue::Bytes(value.clone())],
        ),
        (ObjectType::Opaque | ObjectType::Template, ObjectMaterial::Opaque(value)) => (
            WRAPPED_MATERIAL_OPAQUE,
            vec![CborValue::Bytes(value.clone())],
        ),
        (ObjectType::PublicWrapKey, ObjectMaterial::Public(value)) => (
            WRAPPED_MATERIAL_PUBLIC,
            vec![CborValue::Bytes(value.clone())],
        ),
        (
            ObjectType::AuthenticationKey,
            ObjectMaterial::Authentication(AuthenticationKeyMaterial::Symmetric(value)),
        ) => (
            WRAPPED_MATERIAL_AUTHENTICATION_SYMMETRIC,
            vec![CborValue::Bytes(value.clone())],
        ),
        (
            ObjectType::AuthenticationKey,
            ObjectMaterial::Authentication(AuthenticationKeyMaterial::Asymmetric(value)),
        ) => (
            WRAPPED_MATERIAL_AUTHENTICATION_ASYMMETRIC,
            vec![CborValue::Bytes(value.clone())],
        ),
        (ObjectType::OtpAeadKey, ObjectMaterial::OtpAeadKey { nonce_id, key }) => (
            WRAPPED_MATERIAL_OTP_AEAD,
            vec![
                CborValue::Bytes(nonce_id.to_vec()),
                CborValue::Bytes(key.clone()),
            ],
        ),
        _ => return Err(DeviceError::InvalidData),
    };
    Ok(CborValue::Array(
        [vec![CborValue::Integer(kind.into())], values].concat(),
    ))
}

pub(super) fn encode_wrapped_object(object: &ObjectRecord) -> Result<Vec<u8>> {
    validate_wrapped_object(object)?;
    let value = CborValue::Array(vec![
        CborValue::Text(WRAPPED_OBJECT_SCHEMA.to_owned()),
        CborValue::Integer(WRAPPED_OBJECT_VERSION.into()),
        CborValue::Integer((object.info.object_type as u8).into()),
        CborValue::Integer(object.info.id.into()),
        CborValue::Integer(object.info.domains.into()),
        CborValue::Bytes(object.info.capabilities.to_bytes().to_vec()),
        CborValue::Integer(object.info.algorithm.into()),
        CborValue::Integer((object.info.origin & 0x0f).into()),
        CborValue::Bytes(object.info.label.clone()),
        CborValue::Bytes(object.info.delegated_capabilities.to_bytes().to_vec()),
        wrapped_material(object)?,
    ]);
    let mut output = Vec::new();
    ciborium::into_writer(&value, &mut output).map_err(|_| DeviceError::StorageFailed)?;
    if output.len() > usize::from(u16::MAX) {
        return Err(DeviceError::WrongLength);
    }
    Ok(output)
}

fn wrapped_u8(value: CborValue) -> Result<u8> {
    value
        .into_integer()
        .ok()
        .and_then(|value| value.try_into().ok())
        .ok_or(DeviceError::InvalidData)
}

fn wrapped_u16(value: CborValue) -> Result<u16> {
    value
        .into_integer()
        .ok()
        .and_then(|value| value.try_into().ok())
        .ok_or(DeviceError::InvalidData)
}

fn wrapped_bytes(value: CborValue) -> Result<Vec<u8>> {
    value.into_bytes().map_err(|_| DeviceError::InvalidData)
}

fn decode_wrapped_material(
    object_type: ObjectType,
    algorithm: Algorithm,
    value: CborValue,
) -> Result<ObjectMaterial> {
    let CborValue::Array(values) = value else {
        return Err(DeviceError::InvalidData);
    };
    let mut values = values.into_iter();
    let kind = wrapped_u8(values.next().ok_or(DeviceError::InvalidData)?)?;
    let material = match kind {
        WRAPPED_MATERIAL_SECRET
            if matches!(
                object_type,
                ObjectType::WrapKey | ObjectType::HmacKey | ObjectType::SymmetricKey
            ) && !(object_type == ObjectType::WrapKey && algorithm.is_rsa_key()) =>
        {
            ObjectMaterial::Secret(wrapped_bytes(
                values.next().ok_or(DeviceError::InvalidData)?,
            )?)
        }
        WRAPPED_MATERIAL_PKCS8
            if object_type == ObjectType::AsymmetricKey
                || object_type == ObjectType::WrapKey && algorithm.is_rsa_key() =>
        {
            let encoded = wrapped_bytes(values.next().ok_or(DeviceError::InvalidData)?)?;
            asymmetric_material_from_pkcs8(algorithm, &encoded)?
        }
        WRAPPED_MATERIAL_OPAQUE
            if matches!(object_type, ObjectType::Opaque | ObjectType::Template) =>
        {
            ObjectMaterial::Opaque(wrapped_bytes(
                values.next().ok_or(DeviceError::InvalidData)?,
            )?)
        }
        WRAPPED_MATERIAL_PUBLIC if object_type == ObjectType::PublicWrapKey => {
            ObjectMaterial::Public(wrapped_bytes(
                values.next().ok_or(DeviceError::InvalidData)?,
            )?)
        }
        WRAPPED_MATERIAL_AUTHENTICATION_SYMMETRIC
            if object_type == ObjectType::AuthenticationKey =>
        {
            ObjectMaterial::Authentication(AuthenticationKeyMaterial::Symmetric(wrapped_bytes(
                values.next().ok_or(DeviceError::InvalidData)?,
            )?))
        }
        WRAPPED_MATERIAL_AUTHENTICATION_ASYMMETRIC
            if object_type == ObjectType::AuthenticationKey =>
        {
            ObjectMaterial::Authentication(AuthenticationKeyMaterial::Asymmetric(wrapped_bytes(
                values.next().ok_or(DeviceError::InvalidData)?,
            )?))
        }
        WRAPPED_MATERIAL_OTP_AEAD if object_type == ObjectType::OtpAeadKey => {
            let nonce_id: [u8; 4] = wrapped_bytes(values.next().ok_or(DeviceError::InvalidData)?)?
                .try_into()
                .map_err(|_| DeviceError::InvalidData)?;
            let key = wrapped_bytes(values.next().ok_or(DeviceError::InvalidData)?)?;
            ObjectMaterial::OtpAeadKey { nonce_id, key }
        }
        _ => return Err(DeviceError::InvalidData),
    };
    if values.next().is_some() {
        return Err(DeviceError::InvalidData);
    }
    Ok(material)
}

pub(super) fn decode_wrapped_object(data: &[u8]) -> Result<ObjectRecord> {
    if data.len() > usize::from(u16::MAX) {
        return Err(DeviceError::WrongLength);
    }
    let mut input = Cursor::new(data);
    let value: CborValue =
        ciborium::from_reader(&mut input).map_err(|_| DeviceError::InvalidData)?;
    if input.position() != data.len() as u64 {
        return Err(DeviceError::InvalidData);
    }
    let CborValue::Array(fields) = value else {
        return Err(DeviceError::InvalidData);
    };
    if fields.len() != 11 {
        return Err(DeviceError::InvalidData);
    }
    let mut fields = fields.into_iter();
    if fields.next() != Some(CborValue::Text(WRAPPED_OBJECT_SCHEMA.to_owned()))
        || wrapped_u8(fields.next().ok_or(DeviceError::InvalidData)?)? != WRAPPED_OBJECT_VERSION
    {
        return Err(DeviceError::InvalidData);
    }
    let object_type =
        ObjectType::from_byte(wrapped_u8(fields.next().ok_or(DeviceError::InvalidData)?)?)
            .ok_or(DeviceError::InvalidData)?;
    let id = wrapped_u16(fields.next().ok_or(DeviceError::InvalidData)?)?;
    let domains = wrapped_u16(fields.next().ok_or(DeviceError::InvalidData)?)?;
    let capabilities = CapabilitySet::from_bytes(
        wrapped_bytes(fields.next().ok_or(DeviceError::InvalidData)?)?
            .try_into()
            .map_err(|_| DeviceError::InvalidData)?,
    );
    let algorithm_byte = wrapped_u8(fields.next().ok_or(DeviceError::InvalidData)?)?;
    let algorithm = Algorithm::from_byte(algorithm_byte).ok_or(DeviceError::InvalidData)?;
    let origin = wrapped_u8(fields.next().ok_or(DeviceError::InvalidData)?)?;
    if origin & 0xf0 != 0 {
        return Err(DeviceError::InvalidData);
    }
    let label = wrapped_bytes(fields.next().ok_or(DeviceError::InvalidData)?)?;
    let delegated_capabilities = CapabilitySet::from_bytes(
        wrapped_bytes(fields.next().ok_or(DeviceError::InvalidData)?)?
            .try_into()
            .map_err(|_| DeviceError::InvalidData)?,
    );
    let material = decode_wrapped_material(
        object_type,
        algorithm,
        fields.next().ok_or(DeviceError::InvalidData)?,
    )?;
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
    record.validate()?;
    if encode_wrapped_object(&record)? != data {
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

pub(super) fn rsa_wrap_aes_length(algorithm: u8) -> Result<usize> {
    match Algorithm::from_byte(algorithm) {
        Some(Algorithm::Aes128) => Ok(16),
        Some(Algorithm::Aes192) => Ok(24),
        Some(Algorithm::Aes256) => Ok(32),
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
