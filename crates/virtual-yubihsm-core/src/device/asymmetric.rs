use super::*;

// The private key is deliberately public test material. Parse it once and
// keep it outside all device state, including snapshots and wrapped objects.
static FACTORY_ATTESTER: std::sync::LazyLock<Result<SoftwareSigningKey>> =
    std::sync::LazyLock::new(|| {
        SoftwareSigningKey::from_pkcs8_der_for_kind(
            KeyKind::Rsa { modulus_bits: 2048 },
            include_bytes!("../../attestation/test-attester.pk8"),
        )
        .map_err(|_| DeviceError::StorageFailed)
    });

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
        let request = decode_request::<ObjectRequest>(data)?;
        let header = request.header;
        self.require_algorithm_enabled(header.algorithm)?;
        let material = request.material.to_vec();
        if header.algorithm != OPAQUE_DATA_ALGORITHM && material.is_empty() {
            return Err(DeviceError::InvalidData);
        }
        let key = ObjectKey {
            object_type: ObjectType::Opaque,
            id: header.requested_id,
        };
        if let Some(existing) = self.objects.get(&key) {
            if existing.info.capabilities != header.capabilities
                || existing.info.domains != header.domains
                || existing.info.algorithm != header.algorithm
                || existing.info.label != trim_label(header.label)
            {
                return Err(DeviceError::InvalidData);
            }
            let mut info = existing.info.clone();
            info.length = u16::try_from(material.len()).map_err(|_| DeviceError::WrongLength)?;
            self.write_object(ObjectRecord {
                info,
                material: ObjectMaterial::Opaque(material),
            })?;
            return Ok(key.id.to_be_bytes().to_vec());
        }
        let info = self.new_object_info(
            header,
            ObjectType::Opaque,
            material.len(),
            false,
            CapabilitySet::NONE,
        )?;
        let id = info.id;
        authorization.authorize_create(&info, Capability::PutOpaque)?;
        let record = ObjectRecord {
            info,
            material: ObjectMaterial::Opaque(material),
        };
        self.write_object(record)?;
        Ok(id.to_be_bytes().to_vec())
    }

    pub(super) fn put_authentication_key(
        &mut self,
        authorization: SessionAuthorization,
        data: &[u8],
    ) -> Result<Vec<u8>> {
        let request = decode_request::<DelegatedObjectRequest>(data)?;
        let header = request.header;
        let algorithm = header.algorithm;
        self.require_algorithm_enabled(algorithm)?;
        let key_length = authentication_key_length(algorithm)?;
        if request.material.len() != key_length {
            return Err(DeviceError::WrongLength);
        }
        let info = self.new_object_info(
            header,
            ObjectType::AuthenticationKey,
            key_length,
            false,
            request.delegated_capabilities,
        )?;
        let id = info.id;
        authorization.authorize_create(&info, Capability::PutAuthenticationKey)?;
        let material = parse_authentication_key_material(algorithm, request.material)?;
        let record = ObjectRecord {
            info,
            material: ObjectMaterial::Authentication(material),
        };
        self.write_object(record)?;
        Ok(id.to_be_bytes().to_vec())
    }

    pub(super) fn put_asymmetric_key(
        &mut self,
        authorization: SessionAuthorization,
        data: &[u8],
        generate: bool,
    ) -> Result<Vec<u8>> {
        let ObjectRequest {
            header,
            material: supplied,
        } = decode_request(data)?;
        if generate && !supplied.is_empty() {
            return Err(DeviceError::WrongLength);
        }
        let algorithm = Algorithm::from_byte(header.algorithm).ok_or(DeviceError::InvalidData)?;
        self.require_algorithm_enabled(algorithm as u8)?;
        let expected_length = algorithm
            .asymmetric_key_length()
            .ok_or(DeviceError::InvalidData)?;
        let info = self.new_object_info(
            header,
            ObjectType::AsymmetricKey,
            expected_length,
            generate,
            CapabilitySet::NONE,
        )?;
        let id = info.id;
        let capability = if generate {
            Capability::GenerateAsymmetricKey
        } else {
            Capability::PutAsymmetricKey
        };
        authorization.authorize_create(&info, capability)?;
        let material = asymmetric_key_material(algorithm, generate, supplied)?;
        let record = ObjectRecord { info, material };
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
                SoftwarePublicKey::Edwards { public_key, .. }
                | SoftwarePublicKey::MlDsa { public_key, .. } => {
                    output.extend_from_slice(&public_key)
                }
                SoftwarePublicKey::Rsa { modulus, .. } => output.extend_from_slice(&modulus),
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
        let (signer, template) = if attesting_id == 0 {
            let key = FACTORY_ATTESTER.as_ref().map_err(|error| *error)?;
            (
                CertificateSigner::from_key(key),
                FACTORY_ATTESTATION_CERTIFICATE,
            )
        } else {
            let attesting = self.asymmetric_object(authorization, attesting_id)?;
            let template = self.enabled_key(authorization, ObjectType::Opaque, attesting_id)?;
            if template.info.algorithm != Algorithm::OpaqueX509Certificate as u8 {
                return Err(DeviceError::InvalidData);
            }
            let ObjectMaterial::Opaque(encoded) = &template.material else {
                return Err(DeviceError::InvalidData);
            };
            // The template's own signature describes its parent CA. The
            // attesting key selects the signature on the new certificate.
            let signer = match &attesting.material {
                ObjectMaterial::SigningKey(key @ SoftwareSigningKey::Ec(_)) => {
                    CertificateSigner::ecdsa_sha256(key)
                }
                ObjectMaterial::SigningKey(key) => CertificateSigner::from_key(key),
                ObjectMaterial::CompositeMlDsaKey(key) => CertificateSigner::from_composite(key),
                _ => return Err(DeviceError::InvalidData),
            };
            (signer, encoded.as_slice())
        };
        let signer = signer.map_err(|_| DeviceError::InvalidData)?;
        let certificate =
            x509_cert::Certificate::from_der(template).map_err(|_| DeviceError::InvalidData)?;
        let issuer = certificate.tbs_certificate().subject().clone();
        let validity = *certificate.tbs_certificate().validity();
        let subject = Name::from_str(&format!("CN=YubiHSM Attestation id:0x{target_id:04x}"))
            .map_err(|_| DeviceError::InvalidData)?;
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
            metadata_extensions: attestation_metadata_extensions(&self.config, &target_info)
                .map_err(|_| DeviceError::InvalidData)?,
        };
        let mut serial = [0_u8; 16];
        while serial[0] == 0 {
            getrandom::fill(&mut serial).map_err(|_| DeviceError::StorageFailed)?;
        }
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
        let algorithm =
            Algorithm::from_byte(object.info.algorithm).ok_or(DeviceError::InvalidData)?;
        let KeyKind::Ec(curve) = algorithm.signing_key_kind()? else {
            return Err(DeviceError::InvalidData);
        };
        if request.digest.len() > curve.field_bytes() {
            return Err(DeviceError::WrongLength);
        }
        signing_key(object)?
            .sign_prehash(curve.signature_scheme(), request.digest)
            .and_then(|signature| signature.to_ecdsa_der(curve))
            .map_err(|_| DeviceError::InvalidData)
    }

    /// Sign a suite-specific PH(M) using the ML-DSA request layout.
    pub(super) fn sign_composite_ml_dsa(
        &self,
        authorization: SessionAuthorization,
        data: &[u8],
    ) -> Result<Vec<u8>> {
        let request = decode_request::<SignCompositeMlDsaRequest>(data)?;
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
        if request.hash_id != expected {
            return Err(DeviceError::InvalidData);
        }
        key.sign_prehashed(request.digest, request.context, request.mode)
            .map_err(|_| DeviceError::InvalidData)
    }

    /// Sign a caller-computed μ and return a raw FIPS 204 signature.
    pub(super) fn sign_ml_dsa(
        &self,
        authorization: SessionAuthorization,
        data: &[u8],
    ) -> Result<Vec<u8>> {
        let request = decode_request::<SignMlDsaRequest>(data)?;
        let object = self.asymmetric_object(authorization, request.id)?;
        self.require_algorithm_enabled(object.info.algorithm)?;
        let SoftwareSigningKey::MlDsa(key) = signing_key(object)? else {
            return Err(DeviceError::InvalidData);
        };
        key.sign_external_mu_with_randomization(request.mu, request.mode)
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
        let algorithm =
            Algorithm::from_byte(object.info.algorithm).ok_or(DeviceError::InvalidData)?;
        let KeyKind::Edwards(curve) = algorithm.signing_key_kind()? else {
            return Err(DeviceError::InvalidData);
        };
        signing_key(object)?
            .sign_message(curve.signature_scheme(), request.message)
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
