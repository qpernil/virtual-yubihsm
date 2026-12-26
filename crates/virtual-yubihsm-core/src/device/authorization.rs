use super::*;

impl Device {
    pub(super) fn authorize_command_request(
        &self,
        authorization: SessionAuthorization,
        command: CommandCode,
        data: &[u8],
    ) -> Result<()> {
        if let Some(required) = command.required_session_capability() {
            authorization.require_capability(required)?;
        }

        let authorize = |object_type, id, capability| {
            self.authorize_object(authorization, ObjectKey { object_type, id }, capability)
        };
        match command {
            CommandCode::PutOpaque => {
                let request = decode_request::<PutOpaqueRequest>(data)?;
                let id = request.header.requested_id;
                if id != 0
                    && self.objects.contains_key(&ObjectKey {
                        object_type: ObjectType::Opaque,
                        id,
                    })
                {
                    authorize(ObjectType::Opaque, id, Capability::PutOpaque)
                } else {
                    Ok(())
                }
            }
            CommandCode::GetOpaque => {
                let request = decode_request::<GetOpaqueRequest>(data)?;
                self.require_object_visible(
                    authorization,
                    ObjectKey {
                        object_type: ObjectType::Opaque,
                        id: request.id,
                    },
                )
            }
            CommandCode::GetTemplate => {
                let request = decode_request::<GetTemplateRequest>(data)?;
                authorize(ObjectType::Template, request.id, Capability::GetTemplate)
            }
            CommandCode::ChangeAuthenticationKey => {
                let request = decode_request::<ChangeAuthenticationKeyRequest>(data)?;
                if request.id != authorization.authentication_key_id {
                    return Err(DeviceError::InvalidId);
                }
                authorize(
                    ObjectType::AuthenticationKey,
                    request.id,
                    Capability::ChangeAuthenticationKey,
                )
            }
            CommandCode::SignPkcs1 => {
                let request = decode_request::<SignPkcs1Request>(data)?;
                authorize(ObjectType::AsymmetricKey, request.id, Capability::SignPkcs)
            }
            CommandCode::SignPss => {
                let request = decode_request::<SignPssRequest>(data)?;
                authorize(ObjectType::AsymmetricKey, request.id, Capability::SignPss)
            }
            CommandCode::SignEcdsa => {
                let request = decode_request::<SignEcdsaRequest>(data)?;
                authorize(ObjectType::AsymmetricKey, request.id, Capability::SignEcdsa)
            }
            CommandCode::SignEddsa => {
                let request = decode_request::<SignEddsaRequest>(data)?;
                authorize(ObjectType::AsymmetricKey, request.id, Capability::SignEddsa)
            }
            CommandCode::SignCompositeMlDsa => {
                let request = decode_request::<SignCompositeMlDsaRequest>(data)?;
                authorize(
                    ObjectType::AsymmetricKey,
                    request.id,
                    Capability::SignCompositeMlDsa,
                )
            }
            CommandCode::SignMlDsa => {
                let request = decode_request::<SignMlDsaRequest>(data)?;
                authorize(ObjectType::AsymmetricKey, request.id, Capability::SignMlDsa)
            }
            CommandCode::EncapsulateMlKem => {
                let request = decode_request::<EncapsulateMlKemRequest>(data)?;
                authorize(
                    ObjectType::AsymmetricKey,
                    request.id,
                    Capability::EncapsulateMlKem,
                )
            }
            CommandCode::DecapsulateMlKem => {
                let request = decode_request::<DecapsulateMlKemRequest>(data)?;
                authorize(
                    ObjectType::AsymmetricKey,
                    request.id,
                    Capability::DecapsulateMlKem,
                )
            }
            CommandCode::EncapsulateHybridKem => {
                let request = decode_request::<EncapsulateMlKemRequest>(data)?;
                authorize(
                    ObjectType::AsymmetricKey,
                    request.id,
                    Capability::EncapsulateHybridKem,
                )
            }
            CommandCode::DecapsulateHybridKem => {
                let request = decode_request::<DecapsulateMlKemRequest>(data)?;
                authorize(
                    ObjectType::AsymmetricKey,
                    request.id,
                    Capability::DecapsulateHybridKem,
                )
            }
            CommandCode::DeriveEcdh => {
                let request = decode_request::<DeriveEcdhRequest>(data)?;
                authorize(
                    ObjectType::AsymmetricKey,
                    request.id,
                    Capability::DeriveEcdh,
                )
            }
            CommandCode::DeriveEcdhKdf => {
                let request = decode_request::<DeriveEcdhKdfRequest>(data)?;
                authorize(
                    ObjectType::AsymmetricKey,
                    request.id,
                    Capability::DeriveEcdhKdf,
                )
            }
            CommandCode::DecryptPkcs1 => {
                let request = decode_request::<DecryptPkcs1Request>(data)?;
                authorize(
                    ObjectType::AsymmetricKey,
                    request.id,
                    Capability::DecryptPkcs,
                )
            }
            CommandCode::DecryptOaep => {
                let request = decode_request::<DecryptOaepRequest>(data)?;
                authorize(
                    ObjectType::AsymmetricKey,
                    request.id,
                    Capability::DecryptOaep,
                )
            }
            CommandCode::SignHmac => {
                let request = decode_request::<SignHmacRequest>(data)?;
                authorize(ObjectType::HmacKey, request.id, Capability::SignHmac)
            }
            CommandCode::VerifyHmac => {
                let request = decode_request::<VerifyHmacRequest>(data)?;
                authorize(ObjectType::HmacKey, request.id, Capability::VerifyHmac)
            }
            CommandCode::WrapData => {
                let request = decode_request::<WrapDataRequest>(data)?;
                authorize(ObjectType::WrapKey, request.id, Capability::WrapData)
            }
            CommandCode::UnwrapData => {
                let request = decode_request::<UnwrapDataRequest>(data)?;
                authorize(ObjectType::WrapKey, request.id, Capability::UnwrapData)
            }
            CommandCode::EncryptEcb => {
                let request = decode_request::<EncryptEcbRequest>(data)?;
                authorize(ObjectType::SymmetricKey, request.id, Capability::EncryptEcb)
            }
            CommandCode::DecryptEcb => {
                let request = decode_request::<DecryptEcbRequest>(data)?;
                authorize(ObjectType::SymmetricKey, request.id, Capability::DecryptEcb)
            }
            CommandCode::EncryptCbc => {
                let request = decode_request::<EncryptCbcRequest>(data)?.0;
                authorize(ObjectType::SymmetricKey, request.id, Capability::EncryptCbc)
            }
            CommandCode::DecryptCbc => {
                let request = decode_request::<DecryptCbcRequest>(data)?.0;
                authorize(ObjectType::SymmetricKey, request.id, Capability::DecryptCbc)
            }
            CommandCode::CreateOtpAead => {
                let request = decode_request::<CreateOtpAeadRequest>(data)?;
                authorize(
                    ObjectType::OtpAeadKey,
                    request.id,
                    Capability::CreateOtpAead,
                )
            }
            CommandCode::RandomizeOtpAead => {
                let request = decode_request::<RandomizeOtpAeadRequest>(data)?;
                authorize(
                    ObjectType::OtpAeadKey,
                    request.id,
                    Capability::RandomizeOtpAead,
                )
            }
            CommandCode::DecryptOtp => {
                let request = decode_request::<DecryptOtpRequest>(data)?;
                authorize(ObjectType::OtpAeadKey, request.id, Capability::DecryptOtp)
            }
            CommandCode::RewrapOtpAead => {
                let request = decode_request::<RewrapOtpAeadRequest>(data)?;
                authorize(
                    ObjectType::OtpAeadKey,
                    request.from_id,
                    Capability::RewrapFromOtpAeadKey,
                )?;
                authorize(
                    ObjectType::OtpAeadKey,
                    request.to_id,
                    Capability::RewrapToOtpAeadKey,
                )
            }
            CommandCode::ExportWrapped => {
                let request = decode_request::<ExportWrappedRequest>(data)?;
                self.authorize_wrapped_export(
                    authorization,
                    ObjectType::WrapKey,
                    request.wrap_id,
                    request.target,
                )
            }
            CommandCode::GetRsaWrappedKey => {
                let request = decode_request::<GetRsaWrappedKeyRequest>(data)?.0;
                self.authorize_wrapped_export(
                    authorization,
                    ObjectType::PublicWrapKey,
                    request.wrap_id,
                    request.target,
                )
            }
            CommandCode::ExportRsaWrapped => {
                let request = decode_request::<ExportRsaWrappedRequest>(data)?.0;
                self.authorize_wrapped_export(
                    authorization,
                    ObjectType::PublicWrapKey,
                    request.wrap_id,
                    request.target,
                )
            }
            CommandCode::ImportWrapped => {
                let request = decode_request::<ImportWrappedRequest>(data)?;
                authorize(
                    ObjectType::WrapKey,
                    request.wrap_id,
                    Capability::ImportWrapped,
                )
            }
            CommandCode::ImportRsaWrapped => {
                let request = decode_request::<ImportRsaWrappedRequest>(data)?;
                authorize(
                    ObjectType::WrapKey,
                    request.wrap_id,
                    Capability::ImportWrapped,
                )
            }
            CommandCode::PutRsaWrappedKey => {
                let request = decode_request::<PutRsaWrappedKeyRequest>(data)?;
                authorize(
                    ObjectType::WrapKey,
                    request.wrap_id,
                    Capability::ImportWrapped,
                )
            }
            CommandCode::SignAttestationCertificate => {
                let request = decode_request::<SignAttestationCertificateRequest>(data)?;
                if request.target_id != 0 {
                    self.require_object_visible(
                        authorization,
                        ObjectKey {
                            object_type: ObjectType::AsymmetricKey,
                            id: request.target_id,
                        },
                    )?;
                }
                if request.attesting_id != 0 {
                    self.authorize_object(
                        authorization,
                        ObjectKey {
                            object_type: ObjectType::AsymmetricKey,
                            id: request.attesting_id,
                        },
                        Capability::SignAttestationCertificate,
                    )?;
                    if self.objects.contains_key(&ObjectKey {
                        object_type: ObjectType::Opaque,
                        id: request.attesting_id,
                    }) {
                        self.require_object_visible(
                            authorization,
                            ObjectKey {
                                object_type: ObjectType::Opaque,
                                id: request.attesting_id,
                            },
                        )?;
                    }
                }
                Ok(())
            }
            CommandCode::GetObjectInfo => {
                let request = decode_request::<GetObjectInfoRequest>(data)?.0;
                self.require_object_visible(authorization, request.key)
            }
            CommandCode::GetPublicKey => {
                let request = decode_request::<GetPublicKeyRequest>(data)?;
                self.require_object_visible(
                    authorization,
                    ObjectKey {
                        object_type: request.object_type,
                        id: request.id,
                    },
                )
            }
            CommandCode::DeleteObject => {
                let request = decode_request::<DeleteObjectRequest>(data)?.0;
                let object = self
                    .objects
                    .get(&request.key)
                    .ok_or(DeviceError::ObjectNotFound)?;
                authorization.authorize_delete(&object.info)
            }
            _ => Ok(()),
        }
    }

    fn authorize_object(
        &self,
        authorization: SessionAuthorization,
        key: ObjectKey,
        capability: Capability,
    ) -> Result<()> {
        let object = self.objects.get(&key).ok_or(DeviceError::ObjectNotFound)?;
        authorization.authorize_use(&object.info, capability, capability)
    }

    fn require_object_visible(
        &self,
        authorization: SessionAuthorization,
        key: ObjectKey,
    ) -> Result<()> {
        let object = self.objects.get(&key).ok_or(DeviceError::ObjectNotFound)?;
        authorization.require_visible(&object.info)
    }

    fn authorize_wrapped_export(
        &self,
        authorization: SessionAuthorization,
        wrap_key_type: ObjectType,
        wrap_id: u16,
        target_key: ObjectKey,
    ) -> Result<()> {
        let wrap_key = self
            .objects
            .get(&ObjectKey {
                object_type: wrap_key_type,
                id: wrap_id,
            })
            .ok_or(DeviceError::ObjectNotFound)?;
        let target = self
            .objects
            .get(&target_key)
            .ok_or(DeviceError::ObjectNotFound)?;
        authorization.authorize_wrapped_export(target, wrap_key)
    }
}
