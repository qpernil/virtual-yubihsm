use super::*;

impl Device {
    pub(super) fn put_hmac_key(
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
        let algorithm = header.algorithm;
        self.require_algorithm_enabled(algorithm)?;
        let generated_length = hmac_hash(algorithm)?.output_length();
        if !generate && !(1..=128).contains(&supplied.len()) {
            return Err(DeviceError::WrongLength);
        }
        let key_length = if generate {
            generated_length
        } else {
            supplied.len()
        };
        let secret = secret_key_material(generate, supplied, key_length)?;
        let info = self.new_object_info(
            header,
            ObjectType::HmacKey,
            secret.len(),
            generate,
            CapabilitySet::NONE,
        )?;
        let id = info.id;
        let capability = if generate {
            Capability::GenerateHmacKey
        } else {
            Capability::PutMacKey
        };
        authorization.authorize_create(&info, capability)?;
        let record = ObjectRecord {
            info,
            material: ObjectMaterial::Secret(secret),
        };
        self.write_object(record)?;
        Ok(id.to_be_bytes().to_vec())
    }

    pub(super) fn put_symmetric_key(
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
        self.require_algorithm_enabled(header.algorithm)?;
        let key_length = ObjectType::SymmetricKey.aes_key_length(header.algorithm)?;
        let secret = secret_key_material(generate, supplied, key_length)?;
        let info = self.new_object_info(
            header,
            ObjectType::SymmetricKey,
            key_length,
            generate,
            CapabilitySet::NONE,
        )?;
        let id = info.id;
        let capability = if generate {
            Capability::GenerateSymmetricKey
        } else {
            Capability::PutSymmetricKey
        };
        authorization.authorize_create(&info, capability)?;
        let record = ObjectRecord {
            info,
            material: ObjectMaterial::Secret(secret),
        };
        self.write_object(record)?;
        Ok(id.to_be_bytes().to_vec())
    }

    pub(super) fn put_wrap_key(
        &mut self,
        authorization: SessionAuthorization,
        data: &[u8],
        generate: bool,
    ) -> Result<Vec<u8>> {
        let request = decode_request::<DelegatedObjectRequest>(data)?;
        if generate && !request.material.is_empty() {
            return Err(DeviceError::WrongLength);
        }
        let header = request.header;
        let algorithm = Algorithm::from_byte(header.algorithm).ok_or(DeviceError::InvalidData)?;
        self.require_algorithm_enabled(algorithm as u8)?;
        let key_length = if algorithm.is_rsa_key() {
            algorithm
                .asymmetric_key_length()
                .ok_or(DeviceError::InvalidData)?
        } else {
            ObjectType::WrapKey.aes_key_length(header.algorithm)?
        };
        let info = self.new_object_info(
            header,
            ObjectType::WrapKey,
            key_length,
            generate,
            request.delegated_capabilities,
        )?;
        let id = info.id;
        let capability = if generate {
            Capability::GenerateWrapKey
        } else {
            Capability::PutWrapKey
        };
        authorization.authorize_create(&info, capability)?;
        let material = if algorithm.is_rsa_key() {
            asymmetric_key_material(algorithm, generate, request.material)?
        } else {
            ObjectMaterial::Secret(secret_key_material(generate, request.material, key_length)?)
        };
        let record = ObjectRecord { info, material };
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
        let request = decode_request::<DelegatedObjectRequest>(data)?;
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
        let info = self.new_object_info(
            header,
            ObjectType::PublicWrapKey,
            key_length,
            false,
            request.delegated_capabilities,
        )?;
        let id = info.id;
        authorization.authorize_create(&info, Capability::PutPublicWrapKey)?;
        let record = ObjectRecord {
            info,
            material: ObjectMaterial::Public(request.material.to_vec()),
        };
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
        let record = {
            let wrap_key = self.ccm_wrap_key(authorization, wrap_id)?;
            let plaintext =
                decrypt_aes_ccm(object_secret(wrap_key)?, request.nonce, request.ciphertext)
                    .map_err(|_| DeviceError::InvalidData)?;
            let record = decode_wrapped_object(&plaintext)?;
            authorization.authorize_wrapped_creation(&record.info, wrap_key)?;
            record
        };
        self.import_decoded_object(record)
    }

    pub(super) fn export_rsa_wrapped(
        &self,
        authorization: SessionAuthorization,
        data: &[u8],
        key_material_only: bool,
    ) -> Result<Vec<u8>> {
        let request = decode_request::<ExportRsaWrappedRequest>(data)?;
        let wrap_id = request.wrap_id;
        let target_key = request.target;
        let wrap_key = self.enabled_key(authorization, ObjectType::PublicWrapKey, wrap_id)?;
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
        let aes_length = ObjectType::SymmetricKey.aes_key_length(request.aes_algorithm)?;
        let mgf_hash = rsa_mgf_hash(request.mgf_hash)?;
        let plaintext = if key_material_only {
            match target_key.object_type {
                ObjectType::AsymmetricKey => asymmetric_pkcs8(target)?,
                ObjectType::SymmetricKey => Zeroizing::new(object_secret(target)?.to_vec()),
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
        let record = {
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
        self.import_decoded_object(record)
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
        let algorithm =
            Algorithm::from_byte(request.header.algorithm).ok_or(DeviceError::InvalidData)?;
        self.require_algorithm_enabled(algorithm as u8)?;
        let wrap_id = request.wrap_id;
        let direct_pkcs1 = request.oaep_hash == 0 && request.mgf_hash == 0;
        let wrap_key = self.rsa_private_wrap_key(authorization, wrap_id)?;
        let material = {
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
        let info = self.new_object_info(
            request.header,
            object_type,
            material.len(),
            false,
            CapabilitySet::NONE,
        )?;
        authorization.authorize_wrapped_creation(&info, wrap_key)?;
        let record = ObjectRecord { info, material };
        self.write_wrapped_object(record)
    }

    fn import_decoded_object(&mut self, mut record: ObjectRecord) -> Result<Vec<u8>> {
        record.info.id = self.resolve_id(record.info.object_type, record.info.id)?;
        self.write_wrapped_object(record)
    }

    fn write_wrapped_object(&mut self, mut record: ObjectRecord) -> Result<Vec<u8>> {
        record.info.origin |= 0x10;
        let [hi, lo] = record.info.id.to_be_bytes();
        let response = vec![record.info.object_type as u8, hi, lo];
        self.write_imported_object(record)?;
        Ok(response)
    }

    fn rsa_private_wrap_key(
        &self,
        authorization: SessionAuthorization,
        id: u16,
    ) -> Result<&ObjectRecord> {
        let object = self.enabled_key(authorization, ObjectType::WrapKey, id)?;
        if !Algorithm::from_byte(object.info.algorithm).is_some_and(Algorithm::is_rsa_key) {
            return Err(DeviceError::InvalidData);
        }
        Ok(object)
    }

    fn ccm_wrap_key(&self, authorization: SessionAuthorization, id: u16) -> Result<&ObjectRecord> {
        let object = self.enabled_key(authorization, ObjectType::WrapKey, id)?;
        ObjectType::WrapKey.aes_key_length(object.info.algorithm)?;
        Ok(object)
    }
}
