use super::*;

#[test]
fn factory_key_matches_yubihsm_superuser_semantics() {
    let device = Device::factory_default(DeviceConfig::default());
    let auth = device.session_authorization(1).unwrap();
    assert_eq!(auth.capabilities, CapabilitySet::ALL);
    assert_eq!(auth.delegated_capabilities, CapabilitySet::ALL);
    assert_eq!(auth.domains, u16::MAX);
    let material = device.authentication_key_material(1).unwrap();
    let AuthenticationKeyMaterial::Symmetric(keys) = material else {
        panic!("factory key is not symmetric")
    };
    assert_eq!(
        keys,
        &[
            0x09, 0x0b, 0x47, 0xdb, 0xed, 0x59, 0x56, 0x54, 0x90, 0x1d, 0xee, 0x1c, 0xc6, 0x55,
            0xe4, 0x20, 0x59, 0x2f, 0xd4, 0x83, 0xf7, 0x59, 0xe2, 0x99, 0x09, 0xa0, 0x4c, 0x45,
            0x05, 0xd2, 0xce, 0x0a,
        ]
    );
}

#[test]
fn compiled_firmware_profile_advertises_only_enabled_algorithms_and_commands() {
    let mut device = Device::factory_default(DeviceConfig::default());
    let authorization = device.session_authorization(1).unwrap();
    let firmware = FirmwareProfile::compiled();
    let info =
        device.execute_plain(&Frame::new(CommandCode::GetDeviceInfo as u8, Vec::new()).unwrap());
    let algorithms = &info.data[9..];
    let mut expected: Vec<u8> = (1..=55).collect();
    if firmware.extended_curves() {
        expected.extend(56..=58);
    }
    if firmware.post_quantum() {
        expected.extend(59..=71);
    }
    assert_eq!(algorithms, expected);

    let command_options = device.execute_inner(
        authorization,
        &Frame::new(CommandCode::GetOption as u8, vec![OPTION_COMMAND_AUDIT]).unwrap(),
    );
    let commands = command_options
        .data
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| pair[0])
        .collect::<Vec<_>>();
    for (command, enabled) in [
        (CommandCode::DeriveEcdhKdf, firmware.prefixed_ecdh()),
        (CommandCode::SessionObject, firmware.session_objects()),
        (CommandCode::SignMlDsa, firmware.post_quantum()),
        (CommandCode::SignCompositeMlDsa, firmware.post_quantum()),
        (CommandCode::EncapsulateMlKem, firmware.post_quantum()),
        (CommandCode::DecapsulateMlKem, firmware.post_quantum()),
    ] {
        assert_eq!(commands.contains(&(command as u8)), enabled);
    }

    let authkey_info = device.execute_inner(
        authorization,
        &Frame::new(
            CommandCode::GetObjectInfo as u8,
            vec![0, 1, ObjectType::AuthenticationKey as u8],
        )
        .unwrap(),
    );
    let capabilities = CapabilitySet::from_bytes(authkey_info.data[..8].try_into().unwrap());
    for (capability, enabled) in [
        (Capability::DeriveEcdhKdf, firmware.prefixed_ecdh()),
        (Capability::SessionObjects, firmware.session_objects()),
        (Capability::SignMlDsa, firmware.post_quantum()),
        (Capability::SignCompositeMlDsa, firmware.post_quantum()),
        (Capability::EncapsulateMlKem, firmware.post_quantum()),
        (Capability::DecapsulateMlKem, firmware.post_quantum()),
    ] {
        assert_eq!(capabilities.contains(capability), enabled);
    }

    let algorithm_options = device.execute_inner(
        authorization,
        &Frame::new(CommandCode::GetOption as u8, vec![OPTION_ALGORITHM_TOGGLE]).unwrap(),
    );
    let option_algorithms = algorithm_options
        .data
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| pair[0])
        .collect::<Vec<_>>();
    assert_eq!(option_algorithms, algorithms);
}

#[test]
fn unlimited_storage_accepts_more_than_the_physical_object_capacity() {
    let mut device = Device::factory_default(DeviceConfig {
        unlimited_storage: true,
        ..DeviceConfig::default()
    });
    for id in 1..=MAX_OBJECTS as u16 {
        device
            .provision_object(ObjectRecord {
                info: ObjectInfo {
                    capabilities: CapabilitySet::NONE,
                    id,
                    length: 1,
                    domains: 1,
                    object_type: ObjectType::Opaque,
                    algorithm: OPAQUE_DATA_ALGORITHM,
                    sequence: 0,
                    origin: 2,
                    label: Vec::new(),
                    delegated_capabilities: CapabilitySet::NONE,
                },
                material: ObjectMaterial::Opaque(vec![0]),
            })
            .unwrap();
    }
    assert_eq!(device.objects.len(), MAX_OBJECTS + 1);

    let response = device.execute_inner(
        device.session_authorization(1).unwrap(),
        &Frame::new(CommandCode::GetStorageInfo as u8, []).unwrap(),
    );
    assert_eq!(&response.data[..4], &[0xff, 0xff, 0xfe, 0xfe]);
}

#[test]
fn oversized_command_result_becomes_wrong_length_before_session_encryption() {
    let mut device = Device::factory_default(DeviceConfig::default());
    let authorization = device.session_authorization(1).unwrap();
    let maximum = Frame::new(CommandCode::GetPseudoRandom as u8, 8_172_u16.to_be_bytes()).unwrap();
    assert_eq!(
        device.execute_inner(authorization, &maximum).data.len(),
        8_172
    );

    let oversized =
        Frame::new(CommandCode::GetPseudoRandom as u8, 8_173_u16.to_be_bytes()).unwrap();
    assert_eq!(
        device.execute_inner(authorization, &oversized),
        Frame::error(DeviceError::WrongLength)
    );
}

#[test]
fn overlong_encoded_request_is_rejected_before_dispatch() {
    let mut device = Device::factory_default(DeviceConfig::default());
    let mut request = Frame::new(
        CommandCode::Echo as u8,
        vec![0; crate::frame::MAX_DATA_LENGTH],
    )
    .unwrap()
    .encode();
    request.push(0);

    let error = Frame::error(DeviceError::WrongLength).encode();
    assert_eq!(device.handle_encoded(&request), error);
    assert_eq!(
        device.handle_encoded_with(&request, |_, _| unreachable!()),
        error
    );
    assert_eq!(
        device.handle_encoded_observing(&request, |_, _, _| unreachable!()),
        error
    );
}

#[test]
fn generate_commands_reject_supplied_material_before_creating_objects() {
    let mut device = Device::factory_default(DeviceConfig::default());
    let admin = device.session_authorization(1).unwrap();
    let before = device.persistent_state().unwrap();
    for (command, algorithm, extra_header_bytes) in [
        (CommandCode::GenerateAsymmetricKey, Algorithm::EcP256, 0),
        (CommandCode::GenerateSymmetricKey, Algorithm::Aes128, 0),
        (CommandCode::GenerateHmacKey, Algorithm::HmacSha256, 0),
        (CommandCode::GenerateWrapKey, Algorithm::Aes128CcmWrap, 8),
        (
            CommandCode::GenerateOtpAeadKey,
            Algorithm::Aes128YubicoOtp,
            4,
        ),
    ] {
        let mut data = object_header(42, b"generate", 1, CapabilitySet::NONE, algorithm as u8);
        data.resize(data.len() + extra_header_bytes, 0);
        data.push(1);
        let frame = Frame::new(command as u8, data).unwrap();
        assert_eq!(
            device.execute_inner(admin, &frame),
            Frame::error(DeviceError::WrongLength),
            "{command:?}"
        );
    }
    assert_eq!(device.persistent_state().unwrap(), before);
}

#[test]
fn trusted_provisioning_preserves_and_seeds_an_explicit_sequence() {
    let mut device = Device::factory_default(DeviceConfig::default());
    let capabilities = CapabilitySet::from_capabilities([Capability::PutOpaque]);
    let key = ObjectKey {
        object_type: ObjectType::Opaque,
        id: 31,
    };
    device
        .provision_object(ObjectRecord {
            info: ObjectInfo {
                capabilities,
                id: key.id,
                length: 7,
                domains: 1,
                object_type: key.object_type,
                algorithm: OPAQUE_DATA_ALGORITHM,
                sequence: 73,
                origin: 2,
                label: b"state".to_vec(),
                delegated_capabilities: CapabilitySet::NONE,
            },
            material: ObjectMaterial::Opaque(b"fixture".to_vec()),
        })
        .unwrap();
    assert_eq!(device.object(key).unwrap().info.sequence, 73);
    assert_eq!(device.sequence_history.generation(key.id), Some(73));

    let admin = device.session_authorization(1).unwrap();
    assert_eq!(
        device
            .execute_inner(
                admin,
                &put_opaque_request_with_payload(key.id, 1, capabilities, b"runtime"),
            )
            .data,
        key.id.to_be_bytes()
    );
    assert_eq!(device.object(key).unwrap().info.sequence, 74);
}

#[test]
fn opaque_read_requires_get_opaque_on_session_and_matching_domain() {
    let mut device = Device::factory_default(DeviceConfig::default());
    let admin = device.session_authorization(1).unwrap();
    let object_caps = CapabilitySet::from_capabilities([Capability::GetOpaque]);
    let response = device.execute_inner(admin, &put_opaque_request(12, 2, object_caps));
    assert_eq!(response.data, 12_u16.to_be_bytes());

    let get = Frame::new(CommandCode::GetOpaque as u8, 12_u16.to_be_bytes()).unwrap();
    assert_eq!(device.execute_inner(admin, &get).data, b"payload");

    let without_get_opaque = SessionAuthorization {
        authentication_key_id: 2,
        capabilities: CapabilitySet::NONE,
        delegated_capabilities: CapabilitySet::NONE,
        domains: 2,
    };
    assert_eq!(
        device.execute_inner(without_get_opaque, &get),
        Frame::error(DeviceError::InsufficientPermissions)
    );

    let with_get_opaque = SessionAuthorization {
        capabilities: CapabilitySet::from_capabilities([Capability::GetOpaque]),
        ..without_get_opaque
    };
    assert_eq!(device.execute_inner(with_get_opaque, &get).data, b"payload");

    let response = device.execute_inner(admin, &put_opaque_request(13, 2, CapabilitySet::NONE));
    assert_eq!(response.data, 13_u16.to_be_bytes());
    let get_without_object_capability =
        Frame::new(CommandCode::GetOpaque as u8, 13_u16.to_be_bytes()).unwrap();
    assert_eq!(
        device
            .execute_inner(with_get_opaque, &get_without_object_capability)
            .data,
        b"payload"
    );

    let info = Frame::new(
        CommandCode::GetObjectInfo as u8,
        [12_u16.to_be_bytes().as_slice(), &[ObjectType::Opaque as u8]].concat(),
    )
    .unwrap();
    assert_eq!(device.execute_inner(admin, &info).data.len(), 66);
}

#[test]
fn put_opaque_updates_payload_in_place_under_existing_object_policy() {
    let mut device = Device::factory_default(DeviceConfig::default());
    let admin = device.session_authorization(1).unwrap();
    let capabilities =
        CapabilitySet::from_capabilities([Capability::GetOpaque, Capability::PutOpaque]);
    assert_eq!(
        device
            .execute_inner(
                admin,
                &put_opaque_request_with_payload(15, 3, capabilities, b"before"),
            )
            .data,
        15_u16.to_be_bytes()
    );
    let before = device
        .object(ObjectKey {
            object_type: ObjectType::Opaque,
            id: 15,
        })
        .unwrap()
        .info
        .clone();

    assert_eq!(
        device
            .execute_inner(
                admin,
                &put_opaque_request_with_payload(15, 3, capabilities, b"after update"),
            )
            .data,
        15_u16.to_be_bytes()
    );
    let updated = device
        .object(ObjectKey {
            object_type: ObjectType::Opaque,
            id: 15,
        })
        .unwrap();
    assert_eq!(
        updated.material,
        ObjectMaterial::Opaque(b"after update".to_vec())
    );
    assert_eq!(updated.info.id, before.id);
    assert_eq!(updated.info.domains, before.domains);
    assert_eq!(updated.info.capabilities, before.capabilities);
    assert_eq!(updated.info.label, before.label);
    assert_eq!(updated.info.algorithm, before.algorithm);
    assert_eq!(updated.info.sequence, before.sequence.wrapping_add(1));
    assert_eq!(updated.info.origin, before.origin);

    let mismatched =
        put_opaque_request_with_payload(15, 1, capabilities, b"must not replace the payload");
    assert_eq!(
        device.execute_inner(admin, &mismatched),
        Frame::error(DeviceError::InvalidData)
    );
    assert_eq!(
        device
            .object(ObjectKey {
                object_type: ObjectType::Opaque,
                id: 15,
            })
            .unwrap()
            .material,
        ObjectMaterial::Opaque(b"after update".to_vec())
    );
    assert_eq!(
        device
            .object(ObjectKey {
                object_type: ObjectType::Opaque,
                id: 15,
            })
            .unwrap()
            .info
            .sequence,
        before.sequence.wrapping_add(1)
    );
}

#[test]
fn object_generations_are_global_by_id_and_survive_deletion_and_persistence() {
    let config = DeviceConfig::default();
    let mut device = Device::factory_default(config.clone());
    let admin = device.session_authorization(1).unwrap();
    let capabilities = CapabilitySet::from_capabilities([
        Capability::GetOpaque,
        Capability::PutOpaque,
        Capability::DeleteOpaque,
    ]);
    let key = ObjectKey {
        object_type: ObjectType::Opaque,
        id: 18,
    };
    let other_key = ObjectKey {
        object_type: ObjectType::Opaque,
        id: 19,
    };
    let symmetric_key = ObjectKey {
        object_type: ObjectType::SymmetricKey,
        id: 18,
    };

    assert_eq!(
        device
            .execute_inner(admin, &put_opaque_request(18, 1, capabilities))
            .data,
        18_u16.to_be_bytes()
    );
    assert_eq!(device.object(key).unwrap().info.sequence, 0);
    assert_eq!(
        device
            .execute_inner(
                admin,
                &put_symmetric_key_request(
                    18,
                    1,
                    CapabilitySet::NONE,
                    Algorithm::Aes128,
                    &[0x18; 16],
                ),
            )
            .data,
        18_u16.to_be_bytes()
    );
    assert_eq!(device.object(symmetric_key).unwrap().info.sequence, 1);
    assert_eq!(
        device
            .execute_inner(admin, &put_opaque_request(19, 1, capabilities))
            .data,
        19_u16.to_be_bytes()
    );
    assert_eq!(device.object(other_key).unwrap().info.sequence, 0);

    let delete = Frame::new(
        CommandCode::DeleteObject as u8,
        [18_u16.to_be_bytes().as_slice(), &[ObjectType::Opaque as u8]].concat(),
    )
    .unwrap();
    assert!(device.execute_inner(admin, &delete).data.is_empty());
    let encoded = device.persistent_state().unwrap();

    let mut restored = Device::from_persistent_state(config, &encoded).unwrap();
    let restored_admin = restored.session_authorization(1).unwrap();
    assert_eq!(
        restored
            .execute_inner(restored_admin, &put_opaque_request(18, 1, capabilities))
            .data,
        18_u16.to_be_bytes()
    );
    assert_eq!(restored.object(key).unwrap().info.sequence, 2);
    assert_eq!(restored.object(symmetric_key).unwrap().info.sequence, 1);

    restored.sequence_history.record(key.id, 255);
    assert_eq!(
        restored
            .execute_inner(
                restored_admin,
                &put_opaque_request_with_payload(18, 1, capabilities, b"wrapped"),
            )
            .data,
        18_u16.to_be_bytes()
    );
    assert_eq!(restored.sequence_history.generation(key.id), Some(256));
    assert_eq!(restored.object(key).unwrap().info.sequence, 0);
}

#[test]
fn automatic_object_ids_are_random_valid_and_globally_unused() {
    let mut device = Device::factory_default(DeviceConfig::default());
    let admin = device.session_authorization(1).unwrap();
    let opaque_response =
        device.execute_inner(admin, &put_opaque_request(0, 1, CapabilitySet::NONE));
    let opaque_id = u16::from_be_bytes(opaque_response.data.try_into().unwrap());
    assert_ne!(opaque_id, 0);
    assert_ne!(opaque_id, u16::MAX);

    let symmetric_response = device.execute_inner(
        admin,
        &put_symmetric_key_request(0, 1, CapabilitySet::NONE, Algorithm::Aes128, &[0x42; 16]),
    );
    let symmetric_id = u16::from_be_bytes(symmetric_response.data.try_into().unwrap());
    assert_ne!(symmetric_id, 0);
    assert_ne!(symmetric_id, u16::MAX);
    assert_ne!(symmetric_id, opaque_id);
    assert!(
        device
            .objects
            .keys()
            .all(|key| key.id != 0 && key.id != u16::MAX)
    );
}

#[test]
fn automatic_id_sampling_rejects_reserved_and_cross_type_collisions() {
    let mut device = Device::factory_default(DeviceConfig::default());
    let admin = device.session_authorization(1).unwrap();
    assert_eq!(
        device
            .execute_inner(
                admin,
                &put_symmetric_key_request(
                    7,
                    1,
                    CapabilitySet::NONE,
                    Algorithm::Aes128,
                    &[0x07; 16],
                ),
            )
            .data,
        7_u16.to_be_bytes()
    );

    let mut candidates = [0, u16::MAX, 1, 7, 42].into_iter();
    assert_eq!(
        device
            .random_available_id_with(|| Ok(candidates.next().unwrap()))
            .unwrap(),
        42
    );
    // Explicit identifiers remain scoped by object type, as in the wire
    // protocol; only automatic allocation promises a globally unused ID.
    assert_eq!(device.resolve_id(ObjectType::Opaque, 7).unwrap(), 7);
}

#[test]
fn object_generation_history_retains_every_seen_id() {
    let mut history = SequenceHistory::default();
    for id in 1..=257 {
        history.record(id, u64::from(id));
    }
    history.record(1, 999);

    assert_eq!(history.entries.len(), 257);
    assert_eq!(history.generation(1), Some(999));
    assert_eq!(history.generation(2), Some(2));
    assert_eq!(history.generation(257), Some(257));
    assert!(history.validate());
}

#[test]
fn put_opaque_update_requires_put_opaque_on_session_and_object() {
    let mut device = Device::factory_default(DeviceConfig::default());
    let admin = device.session_authorization(1).unwrap();
    let get_only = CapabilitySet::from_capabilities([Capability::GetOpaque]);
    assert_eq!(
        device
            .execute_inner(admin, &put_opaque_request(16, 1, get_only))
            .data,
        16_u16.to_be_bytes()
    );
    assert_eq!(
        device.execute_inner(
            admin,
            &put_opaque_request_with_payload(16, 1, get_only, b"blocked"),
        ),
        Frame::error(DeviceError::InsufficientPermissions)
    );

    let both = CapabilitySet::from_capabilities([Capability::GetOpaque, Capability::PutOpaque]);
    assert_eq!(
        device
            .execute_inner(admin, &put_opaque_request(17, 1, both))
            .data,
        17_u16.to_be_bytes()
    );
    let without_put = SessionAuthorization {
        authentication_key_id: 2,
        capabilities: get_only,
        delegated_capabilities: CapabilitySet::NONE,
        domains: 1,
    };
    assert_eq!(
        device.execute_inner(
            without_put,
            &put_opaque_request_with_payload(17, 1, both, b"blocked"),
        ),
        Frame::error(DeviceError::InsufficientPermissions)
    );
}

#[test]
fn delegated_ceiling_rejects_excess_object_capabilities_and_domains() {
    let mut device = Device::factory_default(DeviceConfig::default());
    let restricted = SessionAuthorization {
        authentication_key_id: 2,
        capabilities: CapabilitySet::from_capabilities([Capability::PutOpaque]),
        delegated_capabilities: CapabilitySet::from_capabilities([Capability::GetOpaque]),
        domains: 0b0010,
    };
    let excessive_capability = put_opaque_request(
        12,
        0b0010,
        CapabilitySet::from_capabilities([Capability::SignEcdsa]),
    );
    assert_eq!(
        device.execute_inner(restricted, &excessive_capability),
        Frame::error(DeviceError::InsufficientPermissions)
    );
    let excessive_domain = put_opaque_request(
        12,
        0b0110,
        CapabilitySet::from_capabilities([Capability::GetOpaque]),
    );
    assert_eq!(
        device.execute_inner(restricted, &excessive_domain),
        Frame::error(DeviceError::InsufficientPermissions)
    );
}

#[test]
fn creation_preserves_meaningless_capabilities_within_the_delegated_ceiling() {
    let mut device = Device::factory_default(DeviceConfig::default());
    let put_opaque = CapabilitySet::from_capabilities([Capability::PutOpaque]);
    let authorization = SessionAuthorization {
        authentication_key_id: 2,
        capabilities: put_opaque,
        delegated_capabilities: put_opaque,
        domains: 1,
    };
    let response = device.execute_inner(authorization, &put_opaque_request(14, 1, put_opaque));
    assert_eq!(response.data, 14_u16.to_be_bytes());
    assert_eq!(
        device
            .object(ObjectKey {
                object_type: ObjectType::Opaque,
                id: 14,
            })
            .unwrap()
            .info
            .capabilities,
        put_opaque
    );
}

#[test]
fn list_objects_hides_objects_outside_session_domains() {
    let mut device = Device::factory_default(DeviceConfig::default());
    let admin = device.session_authorization(1).unwrap();
    device.execute_inner(
        admin,
        &put_opaque_request(
            12,
            0b0010,
            CapabilitySet::from_capabilities([Capability::GetOpaque]),
        ),
    );
    let restricted = SessionAuthorization {
        authentication_key_id: 2,
        capabilities: CapabilitySet::NONE,
        delegated_capabilities: CapabilitySet::NONE,
        domains: 0b0100,
    };
    let list = Frame::new(
        CommandCode::ListObjects as u8,
        [2, ObjectType::Opaque as u8],
    )
    .unwrap();
    assert!(device.execute_inner(restricted, &list).data.is_empty());
}

#[test]
fn debug_limits_device_and_session_output_to_public_metadata() {
    let mut device = Device::factory_default(DeviceConfig::default());
    let (secure, _, _) = SecureSession::begin_symmetric(
        1,
        &[213; 32],
        &[1; CHALLENGE_LENGTH],
        [2; CHALLENGE_LENGTH],
    )
    .unwrap();
    let entry = SessionEntry {
        authorization: device.session_authorization(1).unwrap(),
        secure,
        expected_host_cryptogram: Some([213; 8]),
        authenticated: false,
        last_activity: Instant::now(),
        objects: SessionObjects::default(),
    };
    device.sessions.insert(1, entry);
    let entry = &device.sessions[&1];
    for value in [&device as &dyn std::fmt::Debug, entry, &entry.secure] {
        for text in [format!("{value:?}"), format!("{value:#?}")] {
            assert!(!text.contains("213") && !text.contains("s_enc") && !text.contains("s_mac"));
        }
    }
}
