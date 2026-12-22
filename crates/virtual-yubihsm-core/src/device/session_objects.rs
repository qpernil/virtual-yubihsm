use super::*;

impl Device {
    pub(super) fn session_object_command(
        &self,
        authorization: SessionAuthorization,
        objects: &mut SessionObjects,
        data: &[u8],
    ) -> Result<Vec<u8>> {
        let request = decode_request::<SessionObjectRequest>(data)?;
        match request.operation {
            SessionObjectCommand::Read => {
                return self.read_session_object(objects, request.payload);
            }
            SessionObjectCommand::VerifyCmac => {
                return self.verify_session_object(objects, request.payload);
            }
            SessionObjectCommand::DeleteObject => {
                return self.delete_session_object(objects, request.payload);
            }
            SessionObjectCommand::GenerateAsymmetricKey => {
                let request =
                    decode_request::<GenerateSessionAsymmetricKeyRequest>(request.payload)?;
                validate_session_flags(request.flags)?;
                if request.algorithm != Algorithm::EcP256 as u8 || request.flags & FLAG_DERIVE == 0
                {
                    return Err(DeviceError::InvalidData);
                }
                let key = SoftwareSigningKey::generate_for_kind(KeyKind::Ec(EcCurve::P256))
                    .map_err(|_| DeviceError::StorageFailed)?;
                let object = SessionObject::p256_private(request.flags, key)
                    .ok_or(DeviceError::InvalidData)?;
                let public = object.public_key().ok_or(DeviceError::StorageFailed)?;
                let handle = objects.insert(object).ok_or(DeviceError::StorageFailed)?;
                let mut response = Vec::with_capacity(8 + public.len());
                response.extend_from_slice(&handle.to_be_bytes());
                response.extend_from_slice(&public);
                return Ok(response);
            }
            _ => {}
        }

        let (header, value) = match request.operation {
            SessionObjectCommand::DeriveEcdh => {
                let request = decode_request::<DeriveSessionEcdhRequest>(request.payload)?;
                let output_length = validate_session_result_header(request.header)?;
                let key = match request.source {
                    SessionSourceRequest::PersistentAsymmetric(id) => {
                        let object = self.asymmetric_object(authorization, id)?;
                        authorization.authorize_use(
                            &object.info,
                            Capability::DeriveEcdh,
                            Capability::DeriveEcdh,
                        )?;
                        signing_key(object)?
                    }
                    SessionSourceRequest::Volatile(handle) => {
                        let object = objects.get(handle).ok_or(DeviceError::ObjectNotFound)?;
                        if object.flags & FLAG_DERIVE == 0 {
                            return Err(DeviceError::InsufficientPermissions);
                        }
                        object.p256_key().ok_or(DeviceError::InvalidData)?
                    }
                    SessionSourceRequest::PersistentSymmetric(_) => {
                        return Err(DeviceError::InvalidData);
                    }
                };
                let value = derive_with_signing_key(key, request.peer_public)
                    .map_err(|_| DeviceError::InvalidData)?;
                if output_length > value.len() {
                    return Err(DeviceError::WrongLength);
                }
                let offset = value.len() - output_length;
                (request.header, Zeroizing::new(value[offset..].to_vec()))
            }
            SessionObjectCommand::ConcatenateKey => {
                let request = decode_request::<ConcatenateSessionKeysRequest>(request.payload)?;
                let output_length = validate_session_result_header(request.header)?;
                let left = session_derivation_secret(objects, request.left)?;
                let right = session_derivation_secret(objects, request.right)?;
                let available = left
                    .len()
                    .checked_add(right.len())
                    .ok_or(DeviceError::WrongLength)?;
                if output_length > available {
                    return Err(DeviceError::WrongLength);
                }
                let mut value = Zeroizing::new(Vec::with_capacity(output_length));
                value.extend(left.iter().chain(right.iter()).take(output_length).copied());
                (request.header, value)
            }
            SessionObjectCommand::ConcatenateData => {
                let request = decode_request::<ConcatenateSessionDataRequest>(request.payload)?;
                let output_length = validate_session_result_header(request.header)?;
                let base = session_derivation_secret(objects, request.base)?;
                let available = base
                    .len()
                    .checked_add(request.data.len())
                    .ok_or(DeviceError::WrongLength)?;
                if output_length > available {
                    return Err(DeviceError::WrongLength);
                }
                let mut value = Zeroizing::new(Vec::with_capacity(output_length));
                value.extend(base.iter().chain(request.data).take(output_length).copied());
                (request.header, value)
            }
            SessionObjectCommand::Extract => {
                let request = decode_request::<ExtractSessionObjectRequest>(request.payload)?;
                let output_length = validate_session_result_header(request.header)?;
                let base = session_derivation_secret(objects, request.base)?;
                let offset = usize::from(request.offset);
                if offset >= base.len() * 8 {
                    return Err(DeviceError::InvalidData);
                }
                if output_length > base.len() {
                    return Err(DeviceError::WrongLength);
                }
                let mut value = Zeroizing::new(Vec::with_capacity(output_length));
                for index in 0..output_length {
                    let bit = (offset + index * 8) % (base.len() * 8);
                    let byte_index = bit / 8;
                    let shift = bit % 8;
                    value.push(if shift == 0 {
                        base[byte_index]
                    } else {
                        (base[byte_index] << shift)
                            | (base[(byte_index + 1) % base.len()] >> (8 - shift))
                    });
                }
                (request.header, value)
            }
            SessionObjectCommand::Sha256 => {
                let request = decode_request::<Sha256SessionObjectRequest>(request.payload)?;
                let output_length = validate_session_result_header(request.header)?;
                if output_length > 32 {
                    return Err(DeviceError::WrongLength);
                }
                let base = session_derivation_secret(objects, request.base)?;
                let digest = HashAlgorithm::Sha256.digest(&base);
                (
                    request.header,
                    Zeroizing::new(digest[..output_length].to_vec()),
                )
            }
            SessionObjectCommand::CounterKdf => {
                let request = decode_request::<CounterKdfSessionObjectRequest>(request.payload)?;
                let output_length = validate_session_result_header(request.header)?;
                let key = match request.source {
                    SessionSourceRequest::PersistentSymmetric(id) => {
                        let object = self.symmetric_object(authorization, id)?;
                        authorization.authorize_use(
                            &object.info,
                            Capability::EncryptEcb,
                            Capability::EncryptEcb,
                        )?;
                        Zeroizing::new(object_secret(object)?.to_vec())
                    }
                    SessionSourceRequest::Volatile(handle) => {
                        session_derivation_secret(objects, handle)?
                    }
                    SessionSourceRequest::PersistentAsymmetric(_) => {
                        return Err(DeviceError::InvalidData);
                    }
                };
                let value = cmac_counter_kdf(&key, &request.fields, output_length)
                    .map_err(|_| DeviceError::InvalidData)?;
                (request.header, value)
            }
            _ => return Err(DeviceError::InvalidData),
        };
        let object = SessionObject::secret(header.kind, header.flags, value)
            .ok_or(DeviceError::InvalidData)?;
        let handle = objects.insert(object).ok_or(DeviceError::StorageFailed)?;
        Ok(handle.to_be_bytes().to_vec())
    }

    pub(super) fn read_session_object(
        &self,
        objects: &SessionObjects,
        data: &[u8],
    ) -> Result<Vec<u8>> {
        let request = decode_request::<ReadSessionObjectRequest>(data)?;
        let object = objects
            .get(request.handle)
            .ok_or(DeviceError::ObjectNotFound)?;
        if object.flags & FLAG_READABLE == 0 {
            return Err(DeviceError::InsufficientPermissions);
        }
        object
            .secret_value()
            .map(Vec::from)
            .ok_or(DeviceError::InvalidData)
    }

    fn verify_session_object(&self, objects: &SessionObjects, data: &[u8]) -> Result<Vec<u8>> {
        let request = decode_request::<VerifySessionCmacRequest>(data)?;
        let object = objects
            .get(request.handle)
            .ok_or(DeviceError::ObjectNotFound)?;
        if object.kind != SessionObjectKind::Aes || object.flags & FLAG_VERIFY == 0 {
            return Err(DeviceError::InsufficientPermissions);
        }
        let key = object.secret_value().ok_or(DeviceError::InvalidData)?;
        if !(1..=AES_BLOCK_SIZE).contains(&request.signature.len()) {
            return Err(DeviceError::WrongLength);
        }
        let expected = aes_cmac(key, request.message).map_err(|_| DeviceError::InvalidData)?;
        Ok(vec![u8::from(bool::from(
            expected[..request.signature.len()].ct_eq(request.signature),
        ))])
    }

    fn delete_session_object(&self, objects: &mut SessionObjects, data: &[u8]) -> Result<Vec<u8>> {
        let request = decode_request::<DeleteSessionObjectRequest>(data)?;
        objects
            .remove(request.handle)
            .ok_or(DeviceError::ObjectNotFound)?;
        Ok(Vec::new())
    }
}
