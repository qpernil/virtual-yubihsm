use super::*;

impl Device {
    pub(super) fn crypt_aes_ecb(
        &self,
        authorization: SessionAuthorization,
        data: &[u8],
        encrypt: bool,
    ) -> Result<Vec<u8>> {
        let AesEcbRequest { id, input } = decode_request(data)?;
        let key = self.aes_block_key(authorization, id, input)?;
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
        let AesCbcRequest { id, iv, input } = decode_request(data)?;
        let key = self.aes_block_key(authorization, id, input)?;
        let result = if encrypt {
            encrypt_aes_cbc(key, iv, input)
        } else {
            decrypt_aes_cbc(key, iv, input).map(|mut clear| std::mem::take(&mut *clear))
        };
        result.map_err(|_| DeviceError::InvalidData)
    }

    fn aes_block_key(
        &self,
        authorization: SessionAuthorization,
        id: u16,
        input: &[u8],
    ) -> Result<&[u8]> {
        if input.is_empty() || !input.len().is_multiple_of(AES_BLOCK_SIZE) {
            return Err(DeviceError::WrongLength);
        }
        object_secret(self.symmetric_object(authorization, id)?)
    }

    pub(super) fn symmetric_object(
        &self,
        authorization: SessionAuthorization,
        id: u16,
    ) -> Result<&ObjectRecord> {
        let object = self.enabled_key(authorization, ObjectType::SymmetricKey, id)?;
        ObjectType::SymmetricKey.aes_key_length(object.info.algorithm)?;
        Ok(object)
    }

    pub(super) fn put_otp_aead_key(
        &mut self,
        authorization: SessionAuthorization,
        data: &[u8],
        generate: bool,
    ) -> Result<Vec<u8>> {
        let request = decode_request::<OtpAeadKeyRequest>(data)?;
        if generate && !request.material.is_empty() {
            return Err(DeviceError::WrongLength);
        }
        let header = request.header;
        self.require_algorithm_enabled(header.algorithm)?;
        let key_length = ObjectType::OtpAeadKey.aes_key_length(header.algorithm)?;
        let key = secret_key_material(generate, request.material, key_length)?;
        let info = self.new_object_info(
            header,
            ObjectType::OtpAeadKey,
            key_length,
            generate,
            CapabilitySet::NONE,
        )?;
        let id = info.id;
        let capability = if generate {
            Capability::GenerateOtpAeadKey
        } else {
            Capability::PutOtpAeadKey
        };
        authorization.authorize_create(&info, capability)?;
        let record = ObjectRecord {
            info,
            material: ObjectMaterial::OtpAeadKey {
                nonce_id: *request.nonce_id,
                key,
            },
        };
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
        self.enabled_key(authorization, ObjectType::OtpAeadKey, id)
    }

    pub(super) fn put_template(
        &mut self,
        authorization: SessionAuthorization,
        data: &[u8],
    ) -> Result<Vec<u8>> {
        let request = decode_request::<ObjectRequest>(data)?;
        let header = request.header;
        if request.material.is_empty() {
            return Err(DeviceError::WrongLength);
        }
        if header.algorithm != Algorithm::TemplateSsh as u8 {
            return Err(DeviceError::InvalidData);
        }
        self.require_algorithm_enabled(header.algorithm)?;
        let material = request.material.to_vec();
        let info = self.new_object_info(
            header,
            ObjectType::Template,
            material.len(),
            false,
            CapabilitySet::NONE,
        )?;
        let id = info.id;
        authorization.authorize_create(&info, Capability::PutTemplate)?;
        let record = ObjectRecord {
            info,
            material: ObjectMaterial::Opaque(material),
        };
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
        let signature_length = hmac_hash(object.info.algorithm)?.output_length();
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
        self.enabled_key(authorization, ObjectType::HmacKey, id)
    }
}
