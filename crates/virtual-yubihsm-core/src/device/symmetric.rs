use super::*;

impl Device {
    pub(super) fn crypt_aes_ecb(
        &self,
        authorization: SessionAuthorization,
        data: &[u8],
        encrypt: bool,
    ) -> Result<Vec<u8>> {
        let (id, input) = if encrypt {
            let request = decode_request::<EncryptEcbRequest>(data)?;
            (request.id, request.plaintext)
        } else {
            let request = decode_request::<DecryptEcbRequest>(data)?;
            (request.id, request.ciphertext)
        };
        if input.len() < AES_BLOCK_SIZE || !input.len().is_multiple_of(AES_BLOCK_SIZE) {
            return Err(DeviceError::WrongLength);
        }
        let object = self.symmetric_object(authorization, id)?;
        let key = object_secret(object)?;
        let result = if encrypt {
            encrypt_aes_ecb(key, input)
        } else {
            decrypt_aes_ecb(key, input)
        };
        result.map_err(|_| DeviceError::InvalidData)
    }

    pub(super) fn crypt_aes_cbc(
        &self,
        authorization: SessionAuthorization,
        data: &[u8],
        encrypt: bool,
    ) -> Result<Vec<u8>> {
        let request = if encrypt {
            decode_request::<EncryptCbcRequest>(data)?.0
        } else {
            decode_request::<DecryptCbcRequest>(data)?.0
        };
        if request.input.len() < AES_BLOCK_SIZE
            || !request.input.len().is_multiple_of(AES_BLOCK_SIZE)
        {
            return Err(DeviceError::WrongLength);
        }
        let object = self.symmetric_object(authorization, request.id)?;
        let key = object_secret(object)?;
        let iv = request.iv;
        let input = request.input;
        let result = if encrypt {
            encrypt_aes_cbc(key, iv, input)
        } else {
            decrypt_aes_cbc(key, iv, input).map(|mut clear| std::mem::take(&mut *clear))
        };
        result.map_err(|_| DeviceError::InvalidData)
    }

    pub(super) fn symmetric_object(
        &self,
        authorization: SessionAuthorization,
        id: u16,
    ) -> Result<&ObjectRecord> {
        let object = self
            .objects
            .get(&ObjectKey {
                object_type: ObjectType::SymmetricKey,
                id,
            })
            .ok_or(DeviceError::ObjectNotFound)?;
        authorization.require_visible(&object.info)?;
        self.require_algorithm_enabled(object.info.algorithm)?;
        if !matches!(
            Algorithm::from_byte(object.info.algorithm),
            Some(Algorithm::Aes128 | Algorithm::Aes192 | Algorithm::Aes256)
        ) {
            return Err(DeviceError::InvalidData);
        }
        Ok(object)
    }

    pub(super) fn put_otp_aead_key(
        &mut self,
        authorization: SessionAuthorization,
        data: &[u8],
        generate: bool,
    ) -> Result<Vec<u8>> {
        let request = if generate {
            decode_request::<GenerateOtpAeadKeyRequest>(data)?.0
        } else {
            decode_request::<PutOtpAeadKeyRequest>(data)?.0
        };
        if generate && !request.material.is_empty() {
            return Err(DeviceError::WrongLength);
        }
        let header = request.header;
        let algorithm = Algorithm::from_byte(header.algorithm).ok_or(DeviceError::InvalidData)?;
        self.require_algorithm_enabled(algorithm as u8)?;
        let key_length = match algorithm {
            Algorithm::Aes128YubicoOtp
            | Algorithm::Aes192YubicoOtp
            | Algorithm::Aes256YubicoOtp => algorithm.aes_key_length().unwrap(),
            _ => return Err(DeviceError::InvalidData),
        };
        let key = if generate {
            let mut key = vec![0; key_length];
            getrandom::fill(&mut key).map_err(|_| DeviceError::StorageFailed)?;
            key
        } else {
            if request.material.len() != key_length {
                return Err(DeviceError::WrongLength);
            }
            request.material.to_vec()
        };
        let id = self.resolve_id(ObjectType::OtpAeadKey, header.requested_id)?;
        let capability = if generate {
            Capability::GenerateOtpAeadKey
        } else {
            Capability::PutOtpAeadKey
        };
        let info = ObjectInfo {
            capabilities: header.capabilities,
            id,
            length: (key_length + 4) as u16,
            domains: header.domains,
            object_type: ObjectType::OtpAeadKey,
            algorithm: algorithm as u8,
            sequence: 0,
            origin: if generate { 1 } else { 2 },
            label: trim_label(header.label),
            delegated_capabilities: CapabilitySet::NONE,
        };
        authorization.authorize_create(&info, capability)?;
        let record = ObjectRecord {
            info,
            material: ObjectMaterial::OtpAeadKey {
                nonce_id: *request.nonce_id,
                key,
            },
        };
        record.validate()?;
        self.write_object(record)?;
        Ok(id.to_be_bytes().to_vec())
    }

    pub(super) fn create_otp_aead(
        &self,
        authorization: SessionAuthorization,
        data: &[u8],
    ) -> Result<Vec<u8>> {
        let request = decode_request::<CreateOtpAeadRequest>(data)?;
        let object = self.otp_aead_key(authorization, request.id)?;
        otp_aead_encrypt(object, request.credential)
    }

    pub(super) fn randomize_otp_aead(
        &self,
        authorization: SessionAuthorization,
        data: &[u8],
    ) -> Result<Vec<u8>> {
        let request = decode_request::<RandomizeOtpAeadRequest>(data)?;
        let object = self.otp_aead_key(authorization, request.id)?;
        let mut credential = [0; 22];
        getrandom::fill(&mut credential).map_err(|_| DeviceError::StorageFailed)?;
        otp_aead_encrypt(object, &credential)
    }

    pub(super) fn decrypt_otp(
        &self,
        authorization: SessionAuthorization,
        data: &[u8],
    ) -> Result<Vec<u8>> {
        let request = decode_request::<DecryptOtpRequest>(data)?;
        let object = self.otp_aead_key(authorization, request.id)?;
        let credential = otp_aead_decrypt(object, request.aead)?;
        let token = decrypt_aes_ecb(&credential[..16], request.otp)
            .map_err(|_| DeviceError::InvalidData)?;
        if token[..6] != credential[16..22] || yubico_crc16(&token) != 0xf0b8 {
            return Err(DeviceError::InvalidOtp);
        }
        Ok([&token[6..8], &token[11..12], &token[10..11], &token[8..10]].concat())
    }

    pub(super) fn rewrap_otp_aead(
        &self,
        authorization: SessionAuthorization,
        data: &[u8],
    ) -> Result<Vec<u8>> {
        let request = decode_request::<RewrapOtpAeadRequest>(data)?;
        let from = self.otp_aead_key(authorization, request.from_id)?;
        let to = self.otp_aead_key(authorization, request.to_id)?;
        otp_aead_encrypt(to, &otp_aead_decrypt(from, request.aead)?)
    }

    fn otp_aead_key(&self, authorization: SessionAuthorization, id: u16) -> Result<&ObjectRecord> {
        let object = self
            .objects
            .get(&ObjectKey {
                object_type: ObjectType::OtpAeadKey,
                id,
            })
            .ok_or(DeviceError::ObjectNotFound)?;
        authorization.require_visible(&object.info)?;
        self.require_algorithm_enabled(object.info.algorithm)?;
        Ok(object)
    }

    pub(super) fn put_template(
        &mut self,
        authorization: SessionAuthorization,
        data: &[u8],
    ) -> Result<Vec<u8>> {
        let request = decode_request::<PutTemplateRequest>(data)?;
        let header = request.header;
        if request.material.is_empty() {
            return Err(DeviceError::WrongLength);
        }
        if header.algorithm != Algorithm::TemplateSsh as u8 {
            return Err(DeviceError::InvalidData);
        }
        self.require_algorithm_enabled(header.algorithm)?;
        let material = request.material.to_vec();
        let id = self.resolve_id(ObjectType::Template, header.requested_id)?;
        let info = ObjectInfo {
            capabilities: header.capabilities,
            id,
            length: material
                .len()
                .try_into()
                .map_err(|_| DeviceError::WrongLength)?,
            domains: header.domains,
            object_type: ObjectType::Template,
            algorithm: header.algorithm,
            sequence: 0,
            origin: 2,
            label: trim_label(header.label),
            delegated_capabilities: CapabilitySet::NONE,
        };
        authorization.authorize_create(&info, Capability::PutTemplate)?;
        let record = ObjectRecord {
            info,
            material: ObjectMaterial::Opaque(material),
        };
        record.validate()?;
        self.write_object(record)?;
        Ok(id.to_be_bytes().to_vec())
    }

    pub(super) fn get_template(&self, data: &[u8]) -> Result<Vec<u8>> {
        let id = decode_request::<GetTemplateRequest>(data)?.id;
        let object = self
            .objects
            .get(&ObjectKey {
                object_type: ObjectType::Template,
                id,
            })
            .ok_or(DeviceError::ObjectNotFound)?;
        match &object.material {
            ObjectMaterial::Opaque(template) => Ok(template.clone()),
            _ => Err(DeviceError::InvalidData),
        }
    }

    pub(super) fn sign_hmac(
        &self,
        authorization: SessionAuthorization,
        data: &[u8],
    ) -> Result<Vec<u8>> {
        let request = decode_request::<SignHmacRequest>(data)?;
        let object = self.hmac_object(authorization, request.id)?;
        calculate_hmac(object, request.message)
    }

    pub(super) fn verify_hmac(
        &self,
        authorization: SessionAuthorization,
        data: &[u8],
    ) -> Result<Vec<u8>> {
        let request = decode_request::<VerifyHmacRequest>(data)?;
        let object = self.hmac_object(authorization, request.id)?;
        let signature_length = hmac_length(object.info.algorithm)?;
        if request.signature_and_message.len() < signature_length {
            return Err(DeviceError::WrongLength);
        }
        let (signature, message) = request.signature_and_message.split_at(signature_length);
        let expected = calculate_hmac(object, message)?;
        Ok(vec![u8::from(bool::from(
            expected.as_slice().ct_eq(signature),
        ))])
    }

    fn hmac_object(&self, authorization: SessionAuthorization, id: u16) -> Result<&ObjectRecord> {
        let object = self
            .objects
            .get(&ObjectKey {
                object_type: ObjectType::HmacKey,
                id,
            })
            .ok_or(DeviceError::ObjectNotFound)?;
        authorization.require_visible(&object.info)?;
        self.require_algorithm_enabled(object.info.algorithm)?;
        Ok(object)
    }
}
