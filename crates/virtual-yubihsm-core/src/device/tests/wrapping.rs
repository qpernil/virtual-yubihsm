use super::*;
use ciborium::Value as CborValue;

#[test]
fn public_wrap_import_validates_before_mutating_the_store_or_sequence() {
    fn put(id: u16, modulus: &[u8]) -> Frame {
        let mut data = id.to_be_bytes().to_vec();
        data.resize(42, 0);
        data.extend_from_slice(&1u16.to_be_bytes());
        data.extend_from_slice(&CapabilitySet::NONE.to_bytes());
        data.push(Algorithm::Rsa2048 as u8);
        data.extend_from_slice(&CapabilitySet::NONE.to_bytes());
        data.extend_from_slice(modulus);
        Frame::new(CommandCode::PutPublicWrapKey as u8, data).unwrap()
    }
    let key = SoftwareSigningKey::generate_rsa(2048).unwrap();
    let SoftwarePublicKey::Rsa { modulus, .. } = key.public_key() else {
        unreachable!()
    };
    let mut device = Device::factory_default(DeviceConfig::default());
    let admin = device.session_authorization(1).unwrap();
    let before = device.persistent_state().unwrap();
    // 2^2048 - 1 has the right width and is odd, but has small factors.
    assert_eq!(
        device.execute_inner(admin, &put(400, &[0xff; 256])),
        Frame::error(DeviceError::InvalidData)
    );
    assert_eq!(device.persistent_state().unwrap(), before);
    assert_eq!(
        device.execute_inner(admin, &put(400, &modulus)).data,
        400u16.to_be_bytes()
    );
    let identity = ObjectKey {
        object_type: ObjectType::PublicWrapKey,
        id: 400,
    };
    let accepted = device.object(identity).unwrap().clone();
    let after = device.persistent_state().unwrap();
    // An occupied identifier is rejected before replacing any key.
    assert_eq!(
        device.execute_inner(admin, &put(400, &[0xff; 256])),
        Frame::error(DeviceError::ObjectExists)
    );
    assert_eq!(device.object(identity), Some(&accepted));
    assert_eq!(device.persistent_state().unwrap(), after);
    let restored = Device::from_persistent_state(DeviceConfig::default(), &after).unwrap();
    assert_eq!(restored.object(identity), Some(&accepted));
}

#[test]
fn wrapped_public_keys_cannot_bypass_validation_at_the_object_store() {
    let mut device = Device::factory_default(DeviceConfig::default());
    let before = device.persistent_state().unwrap();
    let record = wrapped_test_record(
        401,
        ObjectType::PublicWrapKey,
        Algorithm::Rsa2048,
        ObjectMaterial::Public(vec![0xff; 256]),
    );
    let decoded = decode_wrapped_object(&encode_wrapped_object(&record).unwrap()).unwrap();
    assert_eq!(device.write_object(decoded), Err(DeviceError::InvalidData));
    assert_eq!(device.persistent_state().unwrap(), before);
}

#[test]
#[cfg(feature = "firmware-full")]
fn direct_pkcs1_variant_wraps_and_imports_symmetric_key_material() {
    const WRAP_ID: u16 = 200;
    const SOURCE_ID: u16 = 201;
    const IMPORTED_ID: u16 = 202;
    const SECRET: [u8; 16] = [0x5a; 16];

    fn record(
        id: u16,
        object_type: ObjectType,
        algorithm: Algorithm,
        capabilities: CapabilitySet,
        delegated_capabilities: CapabilitySet,
        material: ObjectMaterial,
    ) -> ObjectRecord {
        let mut record = ObjectRecord {
            info: ObjectInfo {
                capabilities,
                id,
                length: 0,
                domains: 1,
                object_type,
                algorithm: algorithm as u8,
                sequence: 0,
                origin: 2,
                label: Vec::new(),
                delegated_capabilities,
            },
            material,
        };
        record.normalize_info_length().unwrap();
        record
    }

    let mut device = Device::factory_default(DeviceConfig::default());
    let admin = device.session_authorization(1).unwrap();
    let private = asymmetric_key_material(Algorithm::Rsa2048, true, &[]).unwrap();
    let ObjectMaterial::SigningKey(signing) = &private else {
        panic!("generated RSA wrap key has the wrong material type");
    };
    let SoftwarePublicKey::Rsa { modulus, .. } = signing.public_key() else {
        panic!("generated RSA wrap key has the wrong public-key type");
    };
    device
        .provision_object(record(
            WRAP_ID,
            ObjectType::WrapKey,
            Algorithm::Rsa2048,
            CapabilitySet::from_capabilities([Capability::ImportWrapped]),
            CapabilitySet::NONE,
            private,
        ))
        .unwrap();
    device
        .provision_object(record(
            WRAP_ID,
            ObjectType::PublicWrapKey,
            Algorithm::Rsa2048,
            CapabilitySet::from_capabilities([Capability::ExportWrapped]),
            CapabilitySet::from_capabilities([Capability::ExportableUnderWrap]),
            ObjectMaterial::Public(modulus),
        ))
        .unwrap();
    device
        .provision_object(record(
            SOURCE_ID,
            ObjectType::SymmetricKey,
            Algorithm::Aes128,
            CapabilitySet::from_capabilities([Capability::ExportableUnderWrap]),
            CapabilitySet::NONE,
            ObjectMaterial::Secret(SECRET.to_vec()),
        ))
        .unwrap();

    let get = Frame::new(
        CommandCode::GetRsaWrappedKey as u8,
        [
            WRAP_ID.to_be_bytes().as_slice(),
            &[ObjectType::SymmetricKey as u8],
            SOURCE_ID.to_be_bytes().as_slice(),
            &[0, 0, 0],
        ]
        .concat(),
    )
    .unwrap();
    let wrapped = device.execute_inner(admin, &get);
    assert_eq!(wrapped.command, CommandCode::GetRsaWrappedKey as u8 | 0x80);
    assert_eq!(wrapped.data.len(), 256);
    assert_eq!(
        signing_key(
            device
                .object(ObjectKey {
                    object_type: ObjectType::WrapKey,
                    id: WRAP_ID,
                })
                .unwrap()
        )
        .unwrap()
        .decrypt_rsa_pkcs1v15(&wrapped.data)
        .unwrap()
        .as_slice(),
        SECRET
    );

    let mut put_data = Vec::new();
    put_data.extend_from_slice(&WRAP_ID.to_be_bytes());
    put_data.push(ObjectType::SymmetricKey as u8);
    put_data.extend_from_slice(&IMPORTED_ID.to_be_bytes());
    put_data.resize(45, 0);
    put_data.extend_from_slice(&1_u16.to_be_bytes());
    put_data.extend_from_slice(&CapabilitySet::NONE.to_bytes());
    put_data.push(Algorithm::Aes128 as u8);
    put_data.extend_from_slice(&[0, 0]);
    put_data.extend_from_slice(&wrapped.data);
    let put = Frame::new(CommandCode::PutRsaWrappedKey as u8, put_data).unwrap();
    assert_eq!(
        device.execute_inner(admin, &put).data,
        [ObjectType::SymmetricKey as u8, 0, IMPORTED_ID as u8]
    );
    assert_eq!(
        device
            .object(ObjectKey {
                object_type: ObjectType::SymmetricKey,
                id: IMPORTED_ID,
            })
            .unwrap()
            .material,
        ObjectMaterial::Secret(SECRET.to_vec())
    );
}

#[test]
fn wrapped_object_cbor_v1_round_trips_every_material_representation() {
    let ec_secret = asymmetric_key_material(Algorithm::EcP256, true, &[]).unwrap();
    let ed25519_secret = asymmetric_key_material(Algorithm::Ed25519, true, &[]).unwrap();
    let x25519_secret = asymmetric_key_material(Algorithm::X25519, true, &[]).unwrap();
    let ed448_secret = asymmetric_key_material(Algorithm::Ed448, true, &[]).unwrap();
    let x448_secret = asymmetric_key_material(Algorithm::X448, true, &[]).unwrap();
    let rsa_secret = asymmetric_key_material(Algorithm::Rsa2048, true, &[]).unwrap();
    let rsa_record = wrapped_test_record(109, ObjectType::WrapKey, Algorithm::Rsa2048, rsa_secret);
    let SoftwarePublicKey::Rsa { modulus, .. } = signing_key(&rsa_record).unwrap().public_key()
    else {
        panic!("generated RSA key did not have an RSA public key");
    };
    let auth_private = SoftwareSigningKey::generate_for_kind(KeyKind::Ec(EcCurve::P256)).unwrap();
    let SoftwarePublicKey::Ec {
        uncompressed: auth_public,
        ..
    } = auth_private.public_key()
    else {
        panic!("generated P-256 key did not have an EC public key");
    };

    let records = vec![
        wrapped_test_record(
            100,
            ObjectType::Opaque,
            Algorithm::OpaqueData,
            ObjectMaterial::Opaque(vec![0, 1, 2, 0xff]),
        ),
        wrapped_test_record(
            101,
            ObjectType::Template,
            Algorithm::TemplateSsh,
            ObjectMaterial::Opaque(b"template".to_vec()),
        ),
        wrapped_test_record(
            102,
            ObjectType::SymmetricKey,
            Algorithm::Aes256,
            ObjectMaterial::Secret(vec![0x22; 32]),
        ),
        wrapped_test_record(
            103,
            ObjectType::HmacKey,
            Algorithm::HmacSha384,
            ObjectMaterial::Secret(vec![0x33; 48]),
        ),
        wrapped_test_record(
            104,
            ObjectType::WrapKey,
            Algorithm::Aes192CcmWrap,
            ObjectMaterial::Secret(vec![0x44; 24]),
        ),
        wrapped_test_record(
            105,
            ObjectType::AuthenticationKey,
            Algorithm::Aes128YubicoAuthentication,
            ObjectMaterial::Authentication(AuthenticationKeyMaterial::Symmetric(vec![0x55; 32])),
        ),
        wrapped_test_record(
            106,
            ObjectType::AuthenticationKey,
            Algorithm::EcP256YubicoAuthentication,
            ObjectMaterial::Authentication(AuthenticationKeyMaterial::Asymmetric(
                auth_public[1..].to_vec(),
            )),
        ),
        wrapped_test_record(
            107,
            ObjectType::OtpAeadKey,
            Algorithm::Aes128YubicoOtp,
            ObjectMaterial::OtpAeadKey {
                nonce_id: [1, 2, 3, 4],
                key: vec![0x66; 16],
            },
        ),
        wrapped_test_record(108, ObjectType::AsymmetricKey, Algorithm::EcP256, ec_secret),
        rsa_record,
        wrapped_test_record(
            110,
            ObjectType::PublicWrapKey,
            Algorithm::Rsa2048,
            ObjectMaterial::Public(modulus),
        ),
        wrapped_test_record(
            111,
            ObjectType::AsymmetricKey,
            Algorithm::Ed25519,
            ed25519_secret,
        ),
        wrapped_test_record(
            112,
            ObjectType::AsymmetricKey,
            Algorithm::X25519,
            x25519_secret,
        ),
        wrapped_test_record(
            113,
            ObjectType::AsymmetricKey,
            Algorithm::Ed448,
            ed448_secret,
        ),
        wrapped_test_record(114, ObjectType::AsymmetricKey, Algorithm::X448, x448_secret),
    ];

    for record in records {
        let encoded = encode_wrapped_object(&record).unwrap();
        let mut expected = record;
        expected.info.sequence = 0;
        expected.info.origin &= 0x0f;
        assert_eq!(decode_wrapped_object(&encoded).unwrap(), expected);
    }
}

#[test]
fn wrapped_plaintext_preserves_v1_bytes_across_buffer_growth() {
    let record = wrapped_test_record(
        120,
        ObjectType::Opaque,
        Algorithm::OpaqueData,
        ObjectMaterial::Opaque(vec![0x5a; 5000]),
    );
    let encoded: Zeroizing<Vec<u8>> = encode_wrapped_object(&record).unwrap();
    let mut expected = b"\x8b\x76virtual-yubihsm-object\x01\x01\x18\x78\x19\x80\x01\x48".to_vec();
    expected.extend_from_slice(&record.info.capabilities.to_bytes());
    expected.extend_from_slice(b"\x18\x1e\x02\x4ewrapped\x00object\x48");
    expected.extend_from_slice(&record.info.delegated_capabilities.to_bytes());
    expected.extend_from_slice(b"\x82\x02\x59\x13\x88");
    expected.extend(std::iter::repeat_n(0x5a, 5000));
    assert_eq!(encoded.as_slice(), expected.as_slice());
    assert_eq!(
        decode_wrapped_object(&expected).unwrap().material,
        record.material
    );
    expected.pop();
    assert_eq!(
        decode_wrapped_object(&expected),
        Err(DeviceError::InvalidData)
    );
}

#[test]
fn wrapped_object_cbor_v1_rejects_noncanonical_and_mismatched_records() {
    let record = wrapped_test_record(
        120,
        ObjectType::Opaque,
        Algorithm::OpaqueData,
        ObjectMaterial::Opaque(b"payload".to_vec()),
    );
    let encoded = encode_wrapped_object(&record).unwrap();

    let schema_offset = encoded
        .windows(WRAPPED_OBJECT_SCHEMA.len())
        .position(|window| window == WRAPPED_OBJECT_SCHEMA.as_bytes())
        .unwrap();
    let version_offset = schema_offset + WRAPPED_OBJECT_SCHEMA.len();
    assert_eq!(encoded[version_offset], WRAPPED_OBJECT_VERSION);
    let mut noncanonical = encoded.clone();
    noncanonical.insert(version_offset, 0x18);
    assert_eq!(
        decode_wrapped_object(&noncanonical),
        Err(DeviceError::InvalidData)
    );

    let mut trailing = encoded.clone();
    trailing.push(0);
    assert_eq!(
        decode_wrapped_object(&trailing),
        Err(DeviceError::InvalidData)
    );

    let mut input = std::io::Cursor::new(&encoded);
    let mut value: CborValue = ciborium::from_reader(&mut input).unwrap();
    let CborValue::Array(fields) = &mut value else {
        panic!("wrapped object was not a CBOR array");
    };
    let CborValue::Array(material) = &mut fields[10] else {
        panic!("wrapped material was not a CBOR array");
    };
    material[0] = CborValue::Integer(WRAPPED_MATERIAL_SECRET.into());
    let mut mismatched = Vec::new();
    ciborium::into_writer(&value, &mut mismatched).unwrap();
    assert_eq!(
        decode_wrapped_object(&mismatched),
        Err(DeviceError::InvalidData)
    );
}

#[test]
#[cfg(any(
    feature = "firmware-protected-derivation",
    feature = "firmware-full",
    feature = "test-firmware-prefixed-ecdh"
))]
fn protected_ecdh_kdf_can_authenticate_back_to_the_same_hsm() {
    let mut device = Device::factory_default(DeviceConfig::default());
    let admin = device.session_authorization(1).unwrap();
    let static_private = p256::SecretKey::from_slice(&[3; 32]).unwrap();
    let static_public = static_private.public_key().to_sec1_point(false);
    let derive_capability = CapabilitySet::from_capabilities([Capability::DeriveEcdhKdf]);
    let put_static = put_asymmetric_key_request(
        32,
        1,
        derive_capability,
        Algorithm::EcP256,
        static_private.to_bytes().as_slice(),
    );
    assert_eq!(
        device.execute_inner(admin, &put_static).data,
        32_u16.to_be_bytes()
    );

    let session_capabilities = CapabilitySet::from_capabilities([Capability::GetPseudoRandom]);
    let put_authentication = put_asymmetric_authentication_key_request(
        33,
        1,
        session_capabilities,
        CapabilitySet::NONE,
        &static_public.as_bytes()[1..],
    );
    assert_eq!(
        device.execute_inner(admin, &put_authentication).data,
        33_u16.to_be_bytes()
    );

    let host_ephemeral = p256::SecretKey::from_slice(&[4; 32]).unwrap();
    let host_ephemeral_public = host_ephemeral.public_key().to_sec1_point(false);
    let mut create_data = 33_u16.to_be_bytes().to_vec();
    create_data.extend_from_slice(host_ephemeral_public.as_bytes());
    let create = Frame::new(CommandCode::CreateSession as u8, create_data).unwrap();
    let create_response = Frame::parse(&device.handle_encoded(&create.encode())).unwrap();
    assert_eq!(
        create_response.command,
        CommandCode::CreateSession as u8 | 0x80
    );
    assert_eq!(create_response.data.len(), 1 + 65 + 16);
    let sid = create_response.data[0];

    // Zephemeral is intentionally calculated by the untrusted host. The
    // static ECDH result remains inside object 32 and enters the KDF there.
    let device_ephemeral = p256::PublicKey::from_sec1_bytes(&create_response.data[1..66]).unwrap();
    let ephemeral_secret = diffie_hellman(
        host_ephemeral.to_nonzero_scalar(),
        device_ephemeral.as_affine(),
    );
    let device_public_request =
        Frame::new(CommandCode::GetDevicePublicKey as u8, Vec::new()).unwrap();
    let mut device_static_public = device.execute_plain(&device_public_request).data;
    device_static_public[0] = 0x04;

    let shared_info = [0x3c, 0x88, 0x10];
    let mut derive_data = Vec::new();
    derive_data.extend_from_slice(&32_u16.to_be_bytes());
    derive_data.push(3); // X9.63 SHA-256
    derive_data.extend_from_slice(&64_u16.to_be_bytes());
    for value in [
        device_static_public.len(),
        ephemeral_secret.raw_secret_bytes().len(),
        shared_info.len(),
    ] {
        derive_data.extend_from_slice(&u16::try_from(value).unwrap().to_be_bytes());
    }
    derive_data.extend_from_slice(&device_static_public);
    derive_data.extend_from_slice(ephemeral_secret.raw_secret_bytes());
    derive_data.extend_from_slice(&shared_info);
    let derive = Frame::new(CommandCode::DeriveEcdhKdf as u8, derive_data).unwrap();
    let derive_response = device.execute_inner(admin, &derive);
    assert_eq!(
        derive_response.command,
        CommandCode::DeriveEcdhKdf as u8 | 0x80
    );
    assert_eq!(derive_response.data.len(), 64);
    let session_keys = derive_response.data;

    let mut receipt_input = create_response.data[1..66].to_vec();
    receipt_input.extend_from_slice(host_ephemeral_public.as_bytes());
    assert_eq!(
        &create_response.data[66..],
        cmac(&session_keys[..16], &receipt_input).unwrap()
    );

    let raw_derive = Frame::new(
        CommandCode::DeriveEcdh as u8,
        [
            32_u16.to_be_bytes().as_slice(),
            device_static_public.as_slice(),
        ]
        .concat(),
    )
    .unwrap();
    assert_eq!(
        device.execute_inner(admin, &raw_derive),
        Frame::error(DeviceError::InsufficientPermissions)
    );

    // Use the protected result as real SCP11 session keys. A successful
    // authorized command proves more than merely reproducing the receipt.
    let mut counter = [0; BLOCK_SIZE];
    counter[BLOCK_SIZE - 1] = 1;
    let iv = encrypt_block(&session_keys[16..32], &counter).unwrap();
    let inner = Frame::new(CommandCode::GetPseudoRandom as u8, 16_u16.to_be_bytes()).unwrap();
    let ciphertext = cbc_encrypt(&session_keys[16..32], &iv, &pad(&inner.encode())).unwrap();
    let mut message_payload = vec![sid];
    message_payload.extend_from_slice(&ciphertext);
    let total_length = message_payload.len() + 8;
    let mut message_without_mac = vec![
        CommandCode::SessionMessage as u8,
        (total_length >> 8) as u8,
        total_length as u8,
    ];
    message_without_mac.extend_from_slice(&message_payload);
    let mut message_mac_input = create_response.data[66..].to_vec();
    message_mac_input.extend_from_slice(&message_without_mac);
    let message_mac = cmac(&session_keys[32..48], &message_mac_input).unwrap();
    message_payload.extend_from_slice(&message_mac[..8]);
    let message = Frame::new(CommandCode::SessionMessage as u8, message_payload).unwrap();
    let response = Frame::parse(&device.handle_encoded(&message.encode())).unwrap();
    assert_eq!(response.command, CommandCode::SessionMessage as u8 | 0x80);

    let response_payload_length = response.data.len() - 8;
    let response_without_mac = &response.encode()[..3 + response_payload_length];
    let mut rmac_input = message_mac.to_vec();
    rmac_input.extend_from_slice(response_without_mac);
    let expected_rmac = cmac(&session_keys[48..64], &rmac_input).unwrap();
    assert_eq!(
        &response.data[response_payload_length..],
        &expected_rmac[..8]
    );
    assert_eq!(response.data[0], sid);
    let clear = cbc_decrypt(
        &session_keys[16..32],
        &iv,
        &response.data[1..response_payload_length],
    )
    .unwrap();
    let inner_response = Frame::parse(&unpad(clear).unwrap()).unwrap();
    assert_eq!(
        inner_response.command,
        CommandCode::GetPseudoRandom as u8 | 0x80
    );
    assert_eq!(inner_response.data.len(), 16);
}
