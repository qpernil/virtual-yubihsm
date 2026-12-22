use super::*;

impl Device {
    pub(super) fn put_hmac_key(
        &mut self,
        authorization: SessionAuthorization,
        data: &[u8],
        generate: bool,
    ) -> Result<Vec<u8>> {
        let (header, supplied) = if generate {
            let request = decode_request::<GenerateHmacKeyRequest>(data)?;
            (request.header, request.material)
        } else {
            let request = decode_request::<PutHmacKeyRequest>(data)?;
            (request.header, request.material)
        };
        if generate && !supplied.is_empty() {
            return Err(DeviceError::WrongLength);
        }
        let algorithm = header.algorithm;
        self.require_algorithm_enabled(algorithm)?;
        let generated_length = hmac_length(algorithm)?;
        let secret = if generate {
            let mut value = vec![0; generated_length];
            getrandom::fill(&mut value).map_err(|_| DeviceError::StorageFailed)?;
            value
        } else {
            let value = supplied.to_vec();
            if value.is_empty() || value.len() > 128 {
                return Err(DeviceError::WrongLength);
            }
            value
        };
        let id = self.resolve_id(ObjectType::HmacKey, header.requested_id)?;
        let capability = if generate {
            Capability::GenerateHmacKey
        } else {
            Capability::PutMacKey
        };
        let info = ObjectInfo {
            capabilities: header.capabilities,
            id,
            length: Algorithm::from_byte(algorithm)
                .and_then(Algorithm::hmac_object_length)
                .ok_or(DeviceError::InvalidData)? as u16,
            domains: header.domains,
            object_type: ObjectType::HmacKey,
            algorithm,
            sequence: 0,
            origin: if generate { 1 } else { 2 },
            label: trim_label(header.label),
            delegated_capabilities: CapabilitySet::NONE,
        };
        authorization.authorize_create(&info, capability)?;
        let record = ObjectRecord {
            info,
            material: ObjectMaterial::Secret(secret),
        };
        record.validate()?;
        self.write_object(record)?;
        Ok(id.to_be_bytes().to_vec())
    }

    pub(super) fn put_symmetric_key(
        &mut self,
        authorization: SessionAuthorization,
        data: &[u8],
        generate: bool,
    ) -> Result<Vec<u8>> {
        let (header, supplied) = if generate {
            let request = decode_request::<GenerateSymmetricKeyRequest>(data)?;
            (request.header, request.material)
        } else {
            let request = decode_request::<PutSymmetricKeyRequest>(data)?;
            (request.header, request.material)
        };
        if generate && !supplied.is_empty() {
            return Err(DeviceError::WrongLength);
        }
        let algorithm = Algorithm::from_byte(header.algorithm).ok_or(DeviceError::InvalidData)?;
        self.require_algorithm_enabled(algorithm as u8)?;
        let key_length = algorithm
            .aes_key_length()
            .filter(|_| {
                matches!(
                    algorithm,
                    Algorithm::Aes128 | Algorithm::Aes192 | Algorithm::Aes256
                )
            })
            .ok_or(DeviceError::InvalidData)?;
        let secret = if generate {
            let mut secret = vec![0; key_length];
            getrandom::fill(&mut secret).map_err(|_| DeviceError::StorageFailed)?;
            secret
        } else {
            if supplied.len() != key_length {
                return Err(DeviceError::WrongLength);
            }
            supplied.to_vec()
        };
        let id = self.resolve_id(ObjectType::SymmetricKey, header.requested_id)?;
        let capability = if generate {
            Capability::GenerateSymmetricKey
        } else {
            Capability::PutSymmetricKey
        };
        let info = ObjectInfo {
            capabilities: header.capabilities,
            id,
            length: key_length as u16,
            domains: header.domains,
            object_type: ObjectType::SymmetricKey,
            algorithm: algorithm as u8,
            sequence: 0,
            origin: if generate { 1 } else { 2 },
            label: trim_label(header.label),
            delegated_capabilities: CapabilitySet::NONE,
        };
        authorization.authorize_create(&info, capability)?;
        let record = ObjectRecord {
            info,
            material: ObjectMaterial::Secret(secret),
        };
        record.validate()?;
        self.write_object(record)?;
        Ok(id.to_be_bytes().to_vec())
    }

    pub(super) fn put_wrap_key(
        &mut self,
        authorization: SessionAuthorization,
        data: &[u8],
        generate: bool,
    ) -> Result<Vec<u8>> {
        let request = if generate {
            decode_request::<GenerateWrapKeyRequest>(data)?.0
        } else {
            decode_request::<PutWrapKeyRequest>(data)?.0
        };
        if generate && !request.material.is_empty() {
            return Err(DeviceError::WrongLength);
        }
        let header = request.header;
        let algorithm = Algorithm::from_byte(header.algorithm).ok_or(DeviceError::InvalidData)?;
        self.require_algorithm_enabled(algorithm as u8)?;
        let key_length = match algorithm {
            Algorithm::Aes128CcmWrap | Algorithm::Aes192CcmWrap | Algorithm::Aes256CcmWrap => {
                algorithm.aes_key_length().unwrap()
            }
            Algorithm::Rsa2048 | Algorithm::Rsa3072 | Algorithm::Rsa4096 => {
                algorithm.asymmetric_key_length().unwrap()
            }
            _ => return Err(DeviceError::InvalidData),
        };
        let id = self.resolve_id(ObjectType::WrapKey, header.requested_id)?;
        let capability = if generate {
            Capability::GenerateWrapKey
        } else {
            Capability::PutWrapKey
        };
        let object_length = if algorithm.is_rsa_key() {
            algorithm
                .asymmetric_object_length()
                .and_then(|length| length.checked_add(8))
                .ok_or(DeviceError::InvalidData)?
        } else {
            key_length + 8
        };
        let info = ObjectInfo {
            capabilities: header.capabilities,
            id,
            length: object_length as u16,
            domains: header.domains,
            object_type: ObjectType::WrapKey,
            algorithm: algorithm as u8,
            sequence: 0,
            origin: if generate { 1 } else { 2 },
            label: trim_label(header.label),
            delegated_capabilities: request.delegated_capabilities,
        };
        authorization.authorize_create(&info, capability)?;
        let material = if algorithm.is_rsa_key() {
            asymmetric_key_material(algorithm, generate, request.material)?
        } else if generate {
            let mut secret = vec![0; key_length];
            getrandom::fill(&mut secret).map_err(|_| DeviceError::StorageFailed)?;
            ObjectMaterial::Secret(secret)
        } else {
            if request.material.len() != key_length {
                return Err(DeviceError::WrongLength);
            }
            ObjectMaterial::Secret(request.material.to_vec())
        };
        let record = ObjectRecord { info, material };
        record.validate()?;
        if generate {
            self.write_object(record)?;
        } else {
            self.write_imported_object(record)?;
        }
        Ok(id.to_be_bytes().to_vec())
    }

    pub(super) fn put_public_wrap_key(
        &mut self,
        authorization: SessionAuthorization,
        data: &[u8],
    ) -> Result<Vec<u8>> {
        let request = decode_request::<PutPublicWrapKeyRequest>(data)?.0;
        let header = request.header;
        let algorithm = Algorithm::from_byte(header.algorithm).ok_or(DeviceError::InvalidData)?;
        self.require_algorithm_enabled(algorithm as u8)?;
        if !algorithm.is_rsa_key() {
            return Err(DeviceError::InvalidData);
        }
        let key_length = algorithm.asymmetric_key_length().unwrap();
        if request.material.len() != key_length {
            return Err(DeviceError::WrongLength);
        }
        let id = self.resolve_id(ObjectType::PublicWrapKey, header.requested_id)?;
        let info = ObjectInfo {
            capabilities: header.capabilities,
            id,
            length: (key_length + 8) as u16,
            domains: header.domains,
            object_type: ObjectType::PublicWrapKey,
            algorithm: algorithm as u8,
            sequence: 0,
            origin: 2,
            label: trim_label(header.label),
            delegated_capabilities: request.delegated_capabilities,
        };
        authorization.authorize_create(&info, Capability::PutPublicWrapKey)?;
        let record = ObjectRecord {
            info,
            material: ObjectMaterial::Public(request.material.to_vec()),
        };
        record.validate()?;
        self.write_object(record)?;
        Ok(id.to_be_bytes().to_vec())
    }

    pub(super) fn wrap_data(
        &self,
        authorization: SessionAuthorization,
        data: &[u8],
    ) -> Result<Vec<u8>> {
        let request = decode_request::<WrapDataRequest>(data)?;
        let object = self.ccm_wrap_key(authorization, request.id)?;
        let mut nonce = [0; AES_CCM_NONCE_SIZE];
        getrandom::fill(&mut nonce).map_err(|_| DeviceError::StorageFailed)?;
        let encrypted = encrypt_aes_ccm(object_secret(object)?, &nonce, request.plaintext)
            .map_err(|_| DeviceError::InvalidData)?;
        let mut output = Vec::with_capacity(1 + AES_CCM_NONCE_SIZE + encrypted.len());
        output.push(1);
        output.extend_from_slice(&nonce);
        output.extend_from_slice(&encrypted);
        Ok(output)
    }

    pub(super) fn unwrap_data(
        &self,
        authorization: SessionAuthorization,
        data: &[u8],
    ) -> Result<Vec<u8>> {
        const OVERHEAD: usize = 1 + AES_CCM_NONCE_SIZE + AES_CCM_TAG_SIZE;
        let request = decode_request::<UnwrapDataRequest>(data)?;
        if request.wrapped.len() < OVERHEAD || request.wrapped[0] != 1 {
            return Err(DeviceError::WrongLength);
        }
        let object = self.ccm_wrap_key(authorization, request.id)?;
        decrypt_aes_ccm(
            object_secret(object)?,
            &request.wrapped[1..1 + AES_CCM_NONCE_SIZE],
            &request.wrapped[1 + AES_CCM_NONCE_SIZE..],
        )
        .map(|mut clear| std::mem::take(&mut *clear))
        .map_err(|_| DeviceError::InvalidData)
    }

    pub(super) fn export_wrapped(
        &self,
        authorization: SessionAuthorization,
        data: &[u8],
    ) -> Result<Vec<u8>> {
        let request = decode_request::<ExportWrappedRequest>(data)?;
        if request.format.is_some_and(|format| format > 1) {
            return Err(DeviceError::WrongLength);
        }
        let wrap_id = request.wrap_id;
        let target_key = request.target;
        let wrap_key = self.ccm_wrap_key(authorization, wrap_id)?;
        let target = self
            .objects
            .get(&target_key)
            .ok_or(DeviceError::ObjectNotFound)?;
        let plaintext = encode_wrapped_object(target)?;
        let mut nonce = [0; AES_CCM_NONCE_SIZE];
        getrandom::fill(&mut nonce).map_err(|_| DeviceError::StorageFailed)?;
        let encrypted = encrypt_aes_ccm(object_secret(wrap_key)?, &nonce, &plaintext)
            .map_err(|_| DeviceError::InvalidData)?;
        Ok([&[1], nonce.as_slice(), encrypted.as_slice()].concat())
    }

    pub(super) fn import_wrapped(
        &mut self,
        authorization: SessionAuthorization,
        data: &[u8],
    ) -> Result<Vec<u8>> {
        let request = decode_request::<ImportWrappedRequest>(data)?;
        if request.format != 1 || request.ciphertext.len() < AES_CCM_TAG_SIZE {
            return Err(DeviceError::WrongLength);
        }
        let wrap_id = request.wrap_id;
        let mut record = {
            let wrap_key = self.ccm_wrap_key(authorization, wrap_id)?;
            let plaintext =
                decrypt_aes_ccm(object_secret(wrap_key)?, request.nonce, request.ciphertext)
                    .map_err(|_| DeviceError::InvalidData)?;
            let record = decode_wrapped_object(&plaintext)?;
            authorization.authorize_wrapped_creation(&record.info, wrap_key)?;
            record
        };
        record.info.id = self.resolve_id(record.info.object_type, record.info.id)?;
        record.info.origin |= 0x10;
        record.validate()?;
        let response = [
            &[record.info.object_type as u8],
            record.info.id.to_be_bytes().as_slice(),
        ]
        .concat();
        self.write_imported_object(record)?;
        Ok(response)
    }

    pub(super) fn export_rsa_wrapped(
        &self,
        authorization: SessionAuthorization,
        data: &[u8],
        key_material_only: bool,
    ) -> Result<Vec<u8>> {
        let request = if key_material_only {
            decode_request::<GetRsaWrappedKeyRequest>(data)?.0
        } else {
            decode_request::<ExportRsaWrappedRequest>(data)?.0
        };
        let wrap_id = request.wrap_id;
        let target_key = request.target;
        let wrap_key = self.rsa_public_wrap_key(authorization, wrap_id)?;
        let target = self
            .objects
            .get(&target_key)
            .ok_or(DeviceError::ObjectNotFound)?;
        let direct_pkcs1 =
            request.aes_algorithm == 0 && request.oaep_hash == 0 && request.mgf_hash == 0;
        if direct_pkcs1 {
            if !FirmwareProfile::compiled().direct_rsa_wrap() {
                return Err(DeviceError::InvalidData);
            }
            if self.options.fips_mode != OPTION_OFF {
                return Err(DeviceError::InvalidData);
            }
            if !request.label_hash.is_empty() {
                return Err(DeviceError::WrongLength);
            }
            if !key_material_only || target_key.object_type != ObjectType::SymmetricKey {
                return Err(DeviceError::InvalidData);
            }
            let ObjectMaterial::Secret(plaintext) = &target.material else {
                return Err(DeviceError::InvalidData);
            };
            let public = match &wrap_key.material {
                ObjectMaterial::Public(modulus) => SoftwarePublicKey::Rsa {
                    modulus: modulus.clone(),
                    exponent: vec![1, 0, 1],
                },
                _ => return Err(DeviceError::InvalidData),
            };
            return public
                .encrypt_rsa_pkcs1v15(plaintext)
                .map_err(|_| DeviceError::InvalidData);
        }

        let label_length = rsa_oaep_hash(request.oaep_hash)?.output_length();
        if request.label_hash.len() != label_length {
            return Err(DeviceError::WrongLength);
        }
        if key_material_only
            && !matches!(
                target_key.object_type,
                ObjectType::AsymmetricKey | ObjectType::SymmetricKey
            )
        {
            return Err(DeviceError::InvalidData);
        }
        let aes_length = rsa_wrap_aes_length(request.aes_algorithm)?;
        let mgf_hash = rsa_mgf_hash(request.mgf_hash)?;
        let plaintext = if key_material_only {
            match target_key.object_type {
                ObjectType::AsymmetricKey => asymmetric_pkcs8(target)?,
                ObjectType::SymmetricKey => object_secret(target)?.to_vec(),
                _ => return Err(DeviceError::InvalidData),
            }
        } else {
            encode_wrapped_object(target)?
        };
        let public = match &wrap_key.material {
            ObjectMaterial::Public(modulus) => SoftwarePublicKey::Rsa {
                modulus: modulus.clone(),
                exponent: vec![1, 0, 1],
            },
            _ => return Err(DeviceError::InvalidData),
        };
        rsa_aes_wrap(
            &public,
            aes_length,
            &plaintext,
            request.label_hash,
            mgf_hash,
        )
    }

    pub(super) fn import_rsa_wrapped(
        &mut self,
        authorization: SessionAuthorization,
        data: &[u8],
    ) -> Result<Vec<u8>> {
        let request = decode_request::<ImportRsaWrappedRequest>(data)?;
        let label_length = rsa_oaep_hash(request.oaep_hash)?.output_length();
        let wrap_id = request.wrap_id;
        let mgf_hash = rsa_mgf_hash(request.mgf_hash)?;
        let mut record = {
            let wrap_key = self.rsa_private_wrap_key(authorization, wrap_id)?;
            let modulus_length = rsa_modulus_length(wrap_key)?;
            if request.wrapped_and_label.len() < modulus_length + 16 + label_length {
                return Err(DeviceError::WrongLength);
            }
            let wrapped_end = request.wrapped_and_label.len() - label_length;
            let plaintext = rsa_aes_unwrap(
                signing_key(wrap_key)?,
                &request.wrapped_and_label[..wrapped_end],
                modulus_length,
                &request.wrapped_and_label[wrapped_end..],
                mgf_hash,
            )?;
            let record = decode_wrapped_object(&plaintext)?;
            authorization.authorize_wrapped_creation(&record.info, wrap_key)?;
            record
        };
        record.info.id = self.resolve_id(record.info.object_type, record.info.id)?;
        record.info.origin |= 0x10;
        record.validate()?;
        let response = [
            &[record.info.object_type as u8],
            record.info.id.to_be_bytes().as_slice(),
        ]
        .concat();
        self.write_imported_object(record)?;
        Ok(response)
    }

    pub(super) fn put_rsa_wrapped_key(
        &mut self,
        authorization: SessionAuthorization,
        data: &[u8],
    ) -> Result<Vec<u8>> {
        let request = decode_request::<PutRsaWrappedKeyRequest>(data)?;
        let object_type = request.object_type;
        if !matches!(
            object_type,
            ObjectType::AsymmetricKey | ObjectType::SymmetricKey
        ) {
            return Err(DeviceError::InvalidData);
        }
        let algorithm = Algorithm::from_byte(request.algorithm).ok_or(DeviceError::InvalidData)?;
        self.require_algorithm_enabled(algorithm as u8)?;
        let wrap_id = request.wrap_id;
        let direct_pkcs1 = request.oaep_hash == 0 && request.mgf_hash == 0;
        let (material, logical_length) = {
            let wrap_key = self.rsa_private_wrap_key(authorization, wrap_id)?;
            let modulus_length = rsa_modulus_length(wrap_key)?;
            let plaintext = if direct_pkcs1 {
                if !FirmwareProfile::compiled().direct_rsa_wrap() {
                    return Err(DeviceError::InvalidData);
                }
                if self.options.fips_mode != OPTION_OFF {
                    return Err(DeviceError::InvalidData);
                }
                if object_type != ObjectType::SymmetricKey {
                    return Err(DeviceError::InvalidData);
                }
                if request.wrapped_and_label.len() != modulus_length {
                    return Err(DeviceError::WrongLength);
                }
                signing_key(wrap_key)?
                    .decrypt_rsa_pkcs1v15(request.wrapped_and_label)
                    .map_err(|_| DeviceError::InvalidData)?
            } else {
                let label_digest_length = rsa_oaep_hash(request.oaep_hash)?.output_length();
                let mgf_hash = rsa_mgf_hash(request.mgf_hash)?;
                if request.wrapped_and_label.len() <= modulus_length + label_digest_length {
                    return Err(DeviceError::WrongLength);
                }
                let wrapped_end = request.wrapped_and_label.len() - label_digest_length;
                rsa_aes_unwrap(
                    signing_key(wrap_key)?,
                    &request.wrapped_and_label[..wrapped_end],
                    modulus_length,
                    &request.wrapped_and_label[wrapped_end..],
                    mgf_hash,
                )?
            };
            import_rsa_wrapped_key_material(object_type, algorithm, &plaintext)?
        };
        let id = self.resolve_id(object_type, request.requested_id)?;
        let info = ObjectInfo {
            capabilities: request.capabilities,
            id,
            length: match object_type {
                ObjectType::AsymmetricKey => algorithm
                    .asymmetric_object_length()
                    .ok_or(DeviceError::InvalidData)?,
                ObjectType::SymmetricKey => logical_length,
                _ => return Err(DeviceError::InvalidData),
            }
            .try_into()
            .map_err(|_| DeviceError::WrongLength)?,
            domains: request.domains,
            object_type,
            algorithm: algorithm as u8,
            sequence: 0,
            origin: 0x12,
            label: trim_label(request.label),
            delegated_capabilities: CapabilitySet::NONE,
        };
        {
            let wrap_key = self.rsa_private_wrap_key(authorization, wrap_id)?;
            authorization.authorize_wrapped_creation(&info, wrap_key)?;
        }
        let record = ObjectRecord { info, material };
        record.validate()?;
        let response = [
            &[object_type as u8],
            record.info.id.to_be_bytes().as_slice(),
        ]
        .concat();
        self.write_imported_object(record)?;
        Ok(response)
    }

    fn rsa_public_wrap_key(
        &self,
        authorization: SessionAuthorization,
        id: u16,
    ) -> Result<&ObjectRecord> {
        let object = self
            .objects
            .get(&ObjectKey {
                object_type: ObjectType::PublicWrapKey,
                id,
            })
            .ok_or(DeviceError::ObjectNotFound)?;
        authorization.require_visible(&object.info)?;
        self.require_algorithm_enabled(object.info.algorithm)?;
        Ok(object)
    }

    fn rsa_private_wrap_key(
        &self,
        authorization: SessionAuthorization,
        id: u16,
    ) -> Result<&ObjectRecord> {
        let object = self
            .objects
            .get(&ObjectKey {
                object_type: ObjectType::WrapKey,
                id,
            })
            .ok_or(DeviceError::ObjectNotFound)?;
        authorization.require_visible(&object.info)?;
        self.require_algorithm_enabled(object.info.algorithm)?;
        if !Algorithm::from_byte(object.info.algorithm).is_some_and(Algorithm::is_rsa_key) {
            return Err(DeviceError::InvalidData);
        }
        Ok(object)
    }

    fn ccm_wrap_key(&self, authorization: SessionAuthorization, id: u16) -> Result<&ObjectRecord> {
        let object = self
            .objects
            .get(&ObjectKey {
                object_type: ObjectType::WrapKey,
                id,
            })
            .ok_or(DeviceError::ObjectNotFound)?;
        authorization.require_visible(&object.info)?;
        self.require_algorithm_enabled(object.info.algorithm)?;
        if !matches!(
            Algorithm::from_byte(object.info.algorithm),
            Some(Algorithm::Aes128CcmWrap | Algorithm::Aes192CcmWrap | Algorithm::Aes256CcmWrap)
        ) {
            return Err(DeviceError::InvalidData);
        }
        Ok(object)
    }
}
