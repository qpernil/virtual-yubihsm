use super::*;

impl Device {
    pub(super) fn list_objects(
        &self,
        authorization: SessionAuthorization,
        data: &[u8],
    ) -> Result<Vec<u8>> {
        let filters = decode_request::<ListObjectsRequest>(data)
            .map_err(|error| match error {
                DeviceError::WrongLength => DeviceError::InvalidData,
                error => error,
            })?
            .filters;
        let mut output = Vec::new();
        for object in self.objects.values() {
            if authorization.can_see(&object.info) && filters.matches(&object.info) {
                output.extend_from_slice(&object.info.id.to_be_bytes());
                output.push(object.info.object_type as u8);
                output.push(object.info.sequence);
            }
        }
        Ok(output)
    }

    pub(super) fn put_opaque(
        &mut self,
        authorization: SessionAuthorization,
        data: &[u8],
    ) -> Result<Vec<u8>> {
        let request = decode_request::<PutOpaqueRequest>(data)?;
        let header = request.header;
        self.require_algorithm_enabled(header.algorithm)?;
        let requested_id = header.requested_id;
        let capabilities = header.capabilities;
        let domains = header.domains;
        let algorithm = header.algorithm;
        let label = trim_label(header.label);
        let material = request.material.to_vec();
        if algorithm != OPAQUE_DATA_ALGORITHM && material.is_empty() {
            return Err(DeviceError::InvalidData);
        }
        if requested_id != 0 {
            let key = ObjectKey {
                object_type: ObjectType::Opaque,
                id: requested_id,
            };
            if let Some(existing) = self.objects.get(&key) {
                if existing.info.capabilities != capabilities
                    || existing.info.domains != domains
                    || existing.info.algorithm != algorithm
                    || existing.info.label != label
                {
                    return Err(DeviceError::InvalidData);
                }
                let mut updated = existing.clone();
                updated.info.length =
                    u16::try_from(material.len()).map_err(|_| DeviceError::WrongLength)?;
                updated.material = ObjectMaterial::Opaque(material);
                self.write_object(updated)?;
                return Ok(requested_id.to_be_bytes().to_vec());
            }
        }
        let id = self.resolve_id(ObjectType::Opaque, requested_id)?;
        let info = ObjectInfo {
            capabilities,
            id,
            length: u16::try_from(material.len()).map_err(|_| DeviceError::WrongLength)?,
            domains,
            object_type: ObjectType::Opaque,
            algorithm,
            sequence: 0,
            origin: 2,
            label,
            delegated_capabilities: CapabilitySet::NONE,
        };
        authorization.authorize_create(&info, Capability::PutOpaque)?;
        let record = ObjectRecord {
            info,
            material: ObjectMaterial::Opaque(material),
        };
        record.validate()?;
        self.write_object(record)?;
        Ok(id.to_be_bytes().to_vec())
    }

    pub(super) fn put_authentication_key(
        &mut self,
        authorization: SessionAuthorization,
        data: &[u8],
    ) -> Result<Vec<u8>> {
        let request = decode_request::<PutAuthenticationKeyRequest>(data)?.0;
        let header = request.header;
        let algorithm = header.algorithm;
        self.require_algorithm_enabled(algorithm)?;
        let key_length = authentication_key_length(algorithm)?;
        if request.material.len() != key_length {
            return Err(DeviceError::WrongLength);
        }
        let id = self.resolve_id(ObjectType::AuthenticationKey, header.requested_id)?;
        let info = ObjectInfo {
            capabilities: header.capabilities,
            id,
            length: (key_length + 8) as u16,
            domains: header.domains,
            object_type: ObjectType::AuthenticationKey,
            algorithm,
            sequence: 0,
            origin: 2,
            label: trim_label(header.label),
            delegated_capabilities: request.delegated_capabilities,
        };
        authorization.authorize_create(&info, Capability::PutAuthenticationKey)?;
        let material = parse_authentication_key_material(algorithm, request.material)?;
        let record = ObjectRecord {
            info,
            material: ObjectMaterial::Authentication(material),
        };
        record.validate()?;
        self.write_object(record)?;
        Ok(id.to_be_bytes().to_vec())
    }

    pub(super) fn put_asymmetric_key(
        &mut self,
        authorization: SessionAuthorization,
        data: &[u8],
        generate: bool,
    ) -> Result<Vec<u8>> {
        let (header, supplied) = if generate {
            let request = decode_request::<GenerateAsymmetricKeyRequest>(data)?;
            (request.header, request.material)
        } else {
            let request = decode_request::<PutAsymmetricKeyRequest>(data)?;
            (request.header, request.material)
        };
        if generate && !supplied.is_empty() {
            return Err(DeviceError::WrongLength);
        }
        let algorithm = Algorithm::from_byte(header.algorithm).ok_or(DeviceError::InvalidData)?;
        self.require_algorithm_enabled(algorithm as u8)?;
        let expected_length = algorithm
            .asymmetric_key_length()
            .ok_or(DeviceError::InvalidData)?;
        let id = self.resolve_id(ObjectType::AsymmetricKey, header.requested_id)?;
        let capability = if generate {
            Capability::GenerateAsymmetricKey
        } else {
            Capability::PutAsymmetricKey
        };
        let info = ObjectInfo {
            capabilities: header.capabilities,
            id,
            length: algorithm
                .asymmetric_object_length()
                .ok_or(DeviceError::InvalidData)? as u16,
            domains: header.domains,
            object_type: ObjectType::AsymmetricKey,
            algorithm: algorithm as u8,
            sequence: 0,
            origin: if generate { 1 } else { 2 },
            label: trim_label(header.label),
            delegated_capabilities: CapabilitySet::NONE,
        };
        authorization.authorize_create(&info, capability)?;
        let material = asymmetric_key_material(algorithm, generate, supplied)?;
        if material.len() != expected_length {
            return Err(DeviceError::InvalidData);
        }
        let record = ObjectRecord { info, material };
        record.validate()?;
        if generate {
            self.write_object(record)?;
        } else {
            self.write_imported_object(record)?;
        }
        Ok(id.to_be_bytes().to_vec())
    }

    pub(super) fn get_public_key(
        &self,
        authorization: SessionAuthorization,
        data: &[u8],
    ) -> Result<Vec<u8>> {
        let request = decode_request::<GetPublicKeyRequest>(data)?;
        let id = request.id;
        let object_type = request.object_type;
        if !matches!(
            object_type,
            ObjectType::AsymmetricKey
                | ObjectType::AuthenticationKey
                | ObjectType::WrapKey
                | ObjectType::PublicWrapKey
        ) {
            return Err(DeviceError::InvalidData);
        }
        let object = self
            .objects
            .get(&ObjectKey { object_type, id })
            .ok_or(DeviceError::ObjectNotFound)?;
        authorization.require_visible(&object.info)?;
        let mut output = vec![object.info.algorithm];
        if object.info.object_type == ObjectType::AuthenticationKey {
            match &object.material {
                ObjectMaterial::Authentication(AuthenticationKeyMaterial::Asymmetric(public)) => {
                    output.extend_from_slice(public)
                }
                _ => return Err(DeviceError::InvalidData),
            }
        } else if object.info.object_type == ObjectType::PublicWrapKey {
            match &object.material {
                ObjectMaterial::Public(public) => output.extend_from_slice(public),
                _ => return Err(DeviceError::InvalidData),
            }
        } else if let ObjectMaterial::MlKemKey(key) = &object.material {
            output.extend_from_slice(&key.public_key());
        } else if let ObjectMaterial::CompositeMlDsaKey(key) = &object.material {
            output.extend_from_slice(&key.public_key());
        } else if let ObjectMaterial::HybridKemKey(key) = &object.material {
            output.extend_from_slice(&key.public_key().map_err(|_| DeviceError::InvalidData)?);
        } else if matches!(
            Algorithm::from_byte(object.info.algorithm),
            Some(Algorithm::X25519 | Algorithm::X448)
        ) {
            output.extend_from_slice(&montgomery_key(object)?.public_key());
        } else {
            match signing_key(object)?.public_key() {
                SoftwarePublicKey::Ec { uncompressed, .. } => {
                    output.extend_from_slice(&uncompressed[1..]);
                }
                SoftwarePublicKey::Edwards {
                    curve: EdwardsCurve::Ed25519,
                    public_key,
                } => output.extend_from_slice(&public_key),
                SoftwarePublicKey::Edwards {
                    curve: EdwardsCurve::Ed448,
                    public_key,
                } => output.extend_from_slice(&public_key),
                SoftwarePublicKey::Rsa { modulus, .. } => output.extend_from_slice(&modulus),
                SoftwarePublicKey::MlDsa { public_key, .. } => {
                    output.extend_from_slice(&public_key)
                }
            }
        }
        Ok(output)
    }

    pub(super) fn sign_attestation_certificate(
        &self,
        authorization: SessionAuthorization,
        data: &[u8],
    ) -> Result<Vec<u8>> {
        let request = decode_request::<SignAttestationCertificateRequest>(data)?;
        let target_id = request.target_id;
        let attesting_id = request.attesting_id;
        let (target_spki, target_info) = if target_id == 0 {
            let SoftwarePublicKey::Ec {
                uncompressed: public,
                ..
            } = self.device_static_private.public_key()
            else {
                return Err(DeviceError::StorageFailed);
            };
            (
                subject_public_key_info(&SoftwarePublicKey::Ec {
                    curve: EcCurve::P256,
                    uncompressed: public,
                })
                .map_err(|_| DeviceError::InvalidData)?,
                ObjectInfo {
                    capabilities: CapabilitySet::NONE,
                    id: 0,
                    length: Algorithm::EcP256.asymmetric_object_length().unwrap() as u16,
                    domains: 0,
                    object_type: ObjectType::AsymmetricKey,
                    algorithm: Algorithm::EcP256 as u8,
                    sequence: 0,
                    origin: 0,
                    label: b"Virtual YubiHSM device key".to_vec(),
                    delegated_capabilities: CapabilitySet::NONE,
                },
            )
        } else {
            let target = self.asymmetric_object(authorization, target_id)?;
            if target.info.origin & 1 == 0 {
                return Err(DeviceError::InvalidData);
            }
            self.require_algorithm_enabled(target.info.algorithm)?;
            (object_subject_public_key_info(target)?, target.info.clone())
        };
        let (attesting_private, issuer) = if attesting_id == 0 {
            (
                &self.device_static_private,
                format!("CN=Virtual YubiHSM {} Attestation", self.config.serial),
            )
        } else {
            let attesting = self.asymmetric_object(authorization, attesting_id)?;
            if attesting.info.algorithm != Algorithm::EcP256 as u8 {
                return Err(DeviceError::InvalidData);
            }
            (
                signing_key(attesting)?,
                format!("CN=Virtual YubiHSM Attestation Key {attesting_id}"),
            )
        };
        let signer =
            CertificateSigner::from_key(attesting_private).map_err(|_| DeviceError::InvalidData)?;
        let mut subject = Name::from_str(&format!("CN=Virtual YubiHSM Key {target_id}"))
            .map_err(|_| DeviceError::InvalidData)?;
        let mut issuer = Name::from_str(&issuer).map_err(|_| DeviceError::InvalidData)?;
        let mut validity = Validity::from_now(Duration::from_secs(10 * 365 * 86_400))
            .map_err(|_| DeviceError::StorageFailed)?;
        let mut template_extensions = Vec::new();
        if attesting_id != 0
            && let Some(template) = self.objects.get(&ObjectKey {
                object_type: ObjectType::Opaque,
                id: attesting_id,
            })
        {
            authorization.require_visible(&template.info)?;
            if template.info.algorithm != Algorithm::OpaqueX509Certificate as u8 {
                return Err(DeviceError::InvalidData);
            }
            let ObjectMaterial::Opaque(encoded) = &template.material else {
                return Err(DeviceError::InvalidData);
            };
            let certificate =
                x509_cert::Certificate::from_der(encoded).map_err(|_| DeviceError::InvalidData)?;
            let tbs = certificate.tbs_certificate();
            subject = tbs.subject().clone();
            issuer = tbs.issuer().clone();
            validity = *tbs.validity();
            template_extensions = tbs.extensions().cloned().unwrap_or_default();
        }
        let algorithm =
            Algorithm::from_byte(target_info.algorithm).ok_or(DeviceError::InvalidData)?;
        let profile = AttestationProfile {
            subject,
            issuer,
            key_agreement: matches!(
                algorithm,
                Algorithm::Ecdh | Algorithm::X25519 | Algorithm::X448
            ) || algorithm.is_weierstrass_key(),
            key_encipherment: algorithm.is_rsa_key(),
            template_extensions,
            metadata_extensions: attestation_metadata_extensions(&self.config, &target_info)?,
        };
        let mut serial = [0_u8; 8];
        serial[..4].copy_from_slice(&self.config.serial.to_be_bytes());
        serial[4..6].copy_from_slice(&target_id.to_be_bytes());
        serial[6..].copy_from_slice(&attesting_id.to_be_bytes());
        let builder = CertificateBuilder::new(
            profile,
            SerialNumber::new(&serial).map_err(|_| DeviceError::InvalidData)?,
            validity,
            target_spki,
        )
        .map_err(|_| DeviceError::InvalidData)?;
        let certificate = builder
            .build::<_, CertificateSignature>(&signer)
            .map_err(|_| DeviceError::StorageFailed)?;
        certificate.to_der().map_err(|_| DeviceError::StorageFailed)
    }

    pub(super) fn sign_pkcs1(
        &self,
        authorization: SessionAuthorization,
        data: &[u8],
    ) -> Result<Vec<u8>> {
        let request = decode_request::<SignPkcs1Request>(data)?;
        if request.payload.is_empty() {
            return Err(DeviceError::WrongLength);
        }
        let object = self.asymmetric_object(authorization, request.id)?;
        let key = rsa_key(object)?;
        let payload = request.payload;
        let signature = match rsa_hash_from_digest_length(payload.len()) {
            Some(hash) => key.sign_rsa_pkcs1v15_digest(hash, payload),
            None => key.sign_rsa_pkcs1v15_payload(payload),
        };
        signature
            .map(|signature| signature.into_bytes())
            .map_err(|_| DeviceError::InvalidData)
    }

    pub(super) fn sign_pss(
        &self,
        authorization: SessionAuthorization,
        data: &[u8],
    ) -> Result<Vec<u8>> {
        let request = decode_request::<SignPssRequest>(data)?;
        if request.digest.is_empty() {
            return Err(DeviceError::WrongLength);
        }
        let object = self.asymmetric_object(authorization, request.id)?;
        let mgf_hash = rsa_mgf_hash(request.mgf_hash)?;
        let salt_length = usize::from(request.salt_length);
        let digest = request.digest;
        let hash = rsa_hash_from_digest_length(digest.len()).ok_or(DeviceError::WrongLength)?;
        rsa_key(object)?
            .sign_rsa_pss_digest(hash, mgf_hash, salt_length, digest)
            .map(|signature| signature.into_bytes())
            .map_err(|_| DeviceError::InvalidData)
    }

    pub(super) fn sign_ecdsa(
        &self,
        authorization: SessionAuthorization,
        data: &[u8],
    ) -> Result<Vec<u8>> {
        let request = decode_request::<SignEcdsaRequest>(data)?;
        if !matches!(request.digest.len(), 20 | 28 | 32 | 48 | 64 | 66) {
            return Err(DeviceError::WrongLength);
        }
        let object = self.asymmetric_object(authorization, request.id)?;
        let (algorithm, _) = asymmetric_key_algorithm(object.info.algorithm)?;
        if matches!(algorithm, SignatureScheme::Ed25519 | SignatureScheme::Ed448) {
            return Err(DeviceError::InvalidData);
        }
        let curve = algorithm.ec_curve().ok_or(DeviceError::InvalidData)?;
        if request.digest.len() > curve.field_bytes() {
            return Err(DeviceError::WrongLength);
        }
        signing_key(object)?
            .sign_prehash(algorithm, request.digest)
            .and_then(|signature| signature.to_ecdsa_der(curve))
            .map_err(|_| DeviceError::InvalidData)
    }

    /// Sign a suite-specific PH(M) using the ML-DSA request layout.
    pub(super) fn sign_composite_ml_dsa(
        &self,
        authorization: SessionAuthorization,
        data: &[u8],
    ) -> Result<Vec<u8>> {
        use software_key_core::post_quantum::MlDsaRandomization;
        let request = decode_request::<SignMlDsaRequest>(data)?;
        let object = self.asymmetric_object(authorization, request.id)?;
        self.require_algorithm_enabled(object.info.algorithm)?;
        let ObjectMaterial::CompositeMlDsaKey(key) = &object.material else {
            return Err(DeviceError::InvalidData);
        };
        let expected = if key.construction()
            == software_key_core::composite_ml_dsa::CompositeMlDsaConstruction::MlDsa44P256
        {
            1
        } else {
            3
        };
        if request.prehash.map(|hash| hash.id()) != Some(expected) {
            return Err(DeviceError::InvalidData);
        }
        let mode = match request.mode {
            0 => MlDsaRandomization::Deterministic,
            1 => MlDsaRandomization::Randomized,
            2 => MlDsaRandomization::HedgePreferred,
            _ => return Err(DeviceError::InvalidData),
        };
        key.sign_prehashed(request.message, request.context, mode)
            .map_err(|_| DeviceError::InvalidData)
    }

    /// Sign a message or digest and return a raw FIPS 204 signature.
    pub(super) fn sign_ml_dsa(
        &self,
        authorization: SessionAuthorization,
        data: &[u8],
    ) -> Result<Vec<u8>> {
        use software_key_core::post_quantum::MlDsaRandomization;
        let request = decode_request::<SignMlDsaRequest>(data)?;
        let object = self.asymmetric_object(authorization, request.id)?;
        self.require_algorithm_enabled(object.info.algorithm)?;
        let mode = match request.mode {
            0 => MlDsaRandomization::Deterministic,
            1 => MlDsaRandomization::Randomized,
            2 => MlDsaRandomization::HedgePreferred,
            _ => return Err(DeviceError::InvalidData),
        };
        let SoftwareSigningKey::MlDsa(key) = signing_key(object)? else {
            return Err(DeviceError::InvalidData);
        };
        match request.prehash {
            Some(hash) => key.sign_prehash(request.message, request.context, hash, mode),
            None => key.sign(request.message, request.context, mode),
        }
        .map_err(|_| DeviceError::InvalidData)
    }

    /// key-id (BE). Returns ciphertext followed by the 32-byte shared secret.
    pub(super) fn encapsulate_ml_kem(
        &self,
        authorization: SessionAuthorization,
        data: &[u8],
    ) -> Result<Vec<u8>> {
        let request = decode_request::<EncapsulateMlKemRequest>(data)?;
        let object = self.asymmetric_object(authorization, request.id)?;
        self.require_algorithm_enabled(object.info.algorithm)?;
        let ObjectMaterial::MlKemKey(key) = &object.material else {
            return Err(DeviceError::InvalidData);
        };
        let (mut ciphertext, secret) = software_key_core::post_quantum::ml_kem_encapsulate(
            key.parameter_set(),
            &key.public_key(),
        )
        .map_err(|_| DeviceError::InvalidData)?;
        ciphertext.extend_from_slice(&secret);
        Ok(ciphertext)
    }

    /// key-id (BE), ciphertext. Returns the 32-byte shared secret.
    pub(super) fn decapsulate_ml_kem(
        &self,
        authorization: SessionAuthorization,
        data: &[u8],
    ) -> Result<Vec<u8>> {
        let request = decode_request::<DecapsulateMlKemRequest>(data)?;
        if request.ciphertext.is_empty() {
            return Err(DeviceError::WrongLength);
        }
        let object = self.asymmetric_object(authorization, request.id)?;
        self.require_algorithm_enabled(object.info.algorithm)?;
        let ObjectMaterial::MlKemKey(key) = &object.material else {
            return Err(DeviceError::InvalidData);
        };
        let ciphertext = request.ciphertext;
        if ciphertext.len() != key.parameter_set().ciphertext_length() {
            return Err(DeviceError::WrongLength);
        }
        key.decapsulate(ciphertext)
            .map(|secret| secret.to_vec())
            .map_err(|_| DeviceError::InvalidData)
    }

    /// key-id (BE). Returns ciphertext followed by the 32-byte combined secret.
    pub(super) fn encapsulate_hybrid_kem(
        &self,
        authorization: SessionAuthorization,
        data: &[u8],
    ) -> Result<Vec<u8>> {
        let request = decode_request::<EncapsulateMlKemRequest>(data)?;
        let object = self.asymmetric_object(authorization, request.id)?;
        self.require_algorithm_enabled(object.info.algorithm)?;
        let ObjectMaterial::HybridKemKey(key) = &object.material else {
            return Err(DeviceError::InvalidData);
        };
        let (mut ciphertext, secret) = hybrid_kem_encapsulate(
            key.construction(),
            &key.public_key().map_err(|_| DeviceError::InvalidData)?,
        )
        .map_err(|_| DeviceError::InvalidData)?;
        ciphertext.extend_from_slice(&secret);
        Ok(ciphertext)
    }

    /// key-id (BE), ciphertext. Returns the 32-byte combined secret.
    pub(super) fn decapsulate_hybrid_kem(
        &self,
        authorization: SessionAuthorization,
        data: &[u8],
    ) -> Result<Vec<u8>> {
        let request = decode_request::<DecapsulateMlKemRequest>(data)?;
        let object = self.asymmetric_object(authorization, request.id)?;
        self.require_algorithm_enabled(object.info.algorithm)?;
        let ObjectMaterial::HybridKemKey(key) = &object.material else {
            return Err(DeviceError::InvalidData);
        };
        if request.ciphertext.len() != key.construction().ciphertext_length() {
            return Err(DeviceError::WrongLength);
        }
        key.decapsulate(request.ciphertext)
            .map(|secret| secret.to_vec())
            .map_err(|_| DeviceError::InvalidData)
    }

    pub(super) fn sign_eddsa(
        &self,
        authorization: SessionAuthorization,
        data: &[u8],
    ) -> Result<Vec<u8>> {
        let request = decode_request::<SignEddsaRequest>(data)?;
        let object = self.asymmetric_object(authorization, request.id)?;
        let scheme = match Algorithm::from_byte(object.info.algorithm) {
            Some(Algorithm::Ed25519) => SignatureScheme::Ed25519,
            Some(Algorithm::Ed448) => SignatureScheme::Ed448,
            _ => return Err(DeviceError::InvalidData),
        };
        signing_key(object)?
            .sign_message(scheme, request.message)
            .map(|signature| signature.into_bytes())
            .map_err(|_| DeviceError::InvalidData)
    }

    pub(super) fn derive_ecdh(
        &self,
        authorization: SessionAuthorization,
        data: &[u8],
    ) -> Result<Vec<u8>> {
        let request = decode_request::<DeriveEcdhRequest>(data)?;
        if request.peer_public.is_empty() {
            return Err(DeviceError::WrongLength);
        }
        let object = self.asymmetric_object(authorization, request.id)?;
        raw_ecdh_secret(object, request.peer_public).map(|secret| secret.to_vec())
    }

    /// Derive an ECDH secret, prefix it with caller-provided secret material,
    /// and apply ANSI X9.63 without exposing the raw ECDH result.
    ///
    /// Request encoding:
    ///
    /// ```text
    /// key id             u16
    /// X9.63 hash         u8   (1..=9; SHA-1 through SHA3-512)
    /// output length      u16
    /// peer public length u16
    /// prefix length      u16
    /// shared-info length u16
    /// peer public || prefix || shared-info
    /// ```
    pub(super) fn derive_ecdh_kdf(
        &self,
        authorization: SessionAuthorization,
        data: &[u8],
    ) -> Result<Vec<u8>> {
        let request = decode_request::<DeriveEcdhKdfRequest>(data)?;
        let id = request.id;
        let hash = ecdh_kdf_hash(request.hash)?;
        let output_length = usize::from(request.output_length);
        if output_length == 0 || !secure_response_data_fits(output_length) {
            return Err(DeviceError::WrongLength);
        }
        let peer_public = request.peer_public;
        let prefix = request.prefix;
        let shared_info = request.shared_info;

        let object = self.asymmetric_object(authorization, id)?;
        let shared_secret = raw_ecdh_secret(object, peer_public)?;
        let mut prefixed = Zeroizing::new(Vec::with_capacity(
            prefix.len().saturating_add(shared_secret.len()),
        ));
        prefixed.extend_from_slice(prefix);
        prefixed.extend_from_slice(&shared_secret);
        x963_kdf(hash, &prefixed, shared_info, output_length)
            .map(|output| output.to_vec())
            .map_err(|_| DeviceError::InvalidData)
    }
}
