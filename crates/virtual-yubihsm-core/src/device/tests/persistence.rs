use super::*;

#[test]
fn persistent_state_round_trips_objects_options_audit_and_device_identity() {
    let config = DeviceConfig {
        serial: 77,
        ..DeviceConfig::default()
    };
    let mut device =
        Device::factory_default_with_device_static_private(config.clone(), [7; 32]).unwrap();
    let admin = device.session_authorization(1).unwrap();
    let put = put_opaque_request(
        42,
        1,
        CapabilitySet::from_capabilities([Capability::GetOpaque]),
    );
    assert_eq!(device.execute_inner(admin, &put).data, 42_u16.to_be_bytes());
    let set_audit = Frame::new(
        CommandCode::SetOption as u8,
        vec![
            OPTION_COMMAND_AUDIT,
            0,
            2,
            CommandCode::GetPseudoRandom as u8,
            OPTION_ON,
        ],
    )
    .unwrap();
    assert!(device.execute_inner(admin, &set_audit).data.is_empty());
    let random = Frame::new(CommandCode::GetPseudoRandom as u8, 4_u16.to_be_bytes()).unwrap();
    assert_eq!(device.execute_inner(admin, &random).data.len(), 4);
    assert_eq!(device.state_epoch(), 0);
    assert!(device.take_persistent_change().unwrap());
    assert_eq!(device.state_epoch(), 1);
    assert!(!device.take_persistent_change().unwrap());

    let encoded = device.persistent_state().unwrap();
    let mut restored = Device::from_persistent_state(config.clone(), &encoded).unwrap();
    assert_eq!(restored.state_epoch(), 1);
    assert_eq!(restored.active_session_count(), 0);
    assert!(
        restored
            .object(ObjectKey {
                object_type: ObjectType::Opaque,
                id: 42,
            })
            .is_some()
    );
    assert_eq!(restored.audit.entries.len(), 1);
    assert_eq!(
        restored.options.command_audit[&(CommandCode::GetPseudoRandom as u8)],
        OPTION_ON
    );
    assert_eq!(
        restored
            .device_static_private
            .serialized()
            .unwrap()
            .as_slice(),
        &[7; 32]
    );

    let reset = Frame::new(CommandCode::ResetDevice as u8, Vec::new()).unwrap();
    assert!(restored.execute_inner(admin, &reset).data.is_empty());
    assert_ne!(
        restored
            .device_static_private
            .serialized()
            .unwrap()
            .as_slice(),
        &[7; 32]
    );
    assert!(restored.take_persistent_change().unwrap());
    assert_eq!(restored.state_epoch(), 2);

    let reset_with_payload = Frame::new(CommandCode::ResetDevice as u8, vec![0xde]).unwrap();
    assert_eq!(
        DeviceError::from_byte(restored.execute_inner(admin, &reset_with_payload).data[0]).unwrap(),
        DeviceError::WrongLength
    );

    let foreign = DeviceConfig {
        serial: 78,
        ..config
    };
    assert_eq!(
        Device::from_persistent_state(foreign, &encoded).unwrap_err(),
        DeviceError::InvalidData
    );
}

#[test]
fn snapshots_keep_the_device_key_encoding_and_zeroizing_ownership() {
    fn guarded(_: &impl zeroize::ZeroizeOnDrop) {}
    let config = DeviceConfig::default();
    let mut device =
        Device::factory_default_with_device_static_private(config.clone(), [7; 32]).unwrap();
    let record = wrapped_test_record(
        42,
        ObjectType::Opaque,
        Algorithm::OpaqueData,
        ObjectMaterial::Opaque(vec![0xab; 5000]),
    );
    device.provision_object(record).unwrap();
    let mut image = device.persistent_state().unwrap();
    guarded(&image);
    let state: PersistentState = ciborium::from_reader(image.as_slice()).unwrap();
    guarded(&state.device_static_private);
    assert_eq!(
        secret_cbor::encode(&state.device_static_private).unwrap(),
        secret_cbor::encode(&[7u8; 32]).unwrap()
    );
    let restored = Device::from_persistent_state(config.clone(), &image).unwrap();
    assert_eq!(image, restored.persistent_state().unwrap());
    image.push(0);
    assert_eq!(
        Device::from_persistent_state(config, &image).unwrap_err(),
        DeviceError::InvalidData
    );
}

#[test]
fn persistent_state_uses_the_running_firmware_configuration() {
    let current = DeviceConfig::default();
    let mut previous = current.clone();
    previous.version = [2, 4, 1];
    previous
        .algorithms
        .retain(|algorithm| *algorithm != Algorithm::AesKwp as u8);
    let encoded = Device::factory_default(previous)
        .persistent_state()
        .unwrap();

    let restored = Device::from_persistent_state(current.clone(), &encoded).unwrap();
    let response =
        restored.execute_plain(&Frame::new(CommandCode::GetDeviceInfo as u8, vec![]).unwrap());
    assert_eq!(&response.data[..3], &current.version);
    assert!(
        response.data[9..].contains(&(Algorithm::AesKwp as u8)),
        "restored device must advertise capabilities of the running firmware"
    );

    let persisted: PersistentState =
        ciborium::from_reader(restored.persistent_state().unwrap().as_slice()).unwrap();
    assert_eq!(persisted.config.version, current.version);
    assert_eq!(persisted.config.algorithms, current.algorithms);
}

#[test]
fn version_one_state_migrates_legacy_asymmetric_object_lengths() {
    let config = DeviceConfig {
        serial: 78,
        ..DeviceConfig::default()
    };
    let mut device = Device::factory_default(config.clone());
    let admin = device.session_authorization(1).unwrap();
    let generate = generate_asymmetric_key_request(
        43,
        1,
        CapabilitySet::from_capabilities([Capability::DeriveEcdh]),
        Algorithm::EcP224 as u8,
    );
    assert_eq!(
        device.execute_inner(admin, &generate).data,
        43_u16.to_be_bytes()
    );

    let current = device.persistent_state().unwrap();
    let mut legacy: PersistentState = ciborium::from_reader(current.as_slice()).unwrap();
    legacy.version = 1;
    for object in &mut legacy.objects {
        object.info.length = object.material.len().try_into().unwrap();
    }
    let mut encoded_legacy = Vec::new();
    ciborium::into_writer(&legacy, &mut encoded_legacy).unwrap();

    let restored = Device::from_persistent_state(config, &encoded_legacy).unwrap();
    assert_eq!(
        restored
            .object(ObjectKey {
                object_type: ObjectType::AsymmetricKey,
                id: 43,
            })
            .unwrap()
            .info
            .length,
        84
    );
    let upgraded: PersistentState =
        ciborium::from_reader(restored.persistent_state().unwrap().as_slice()).unwrap();
    assert_eq!(upgraded.version, PERSISTENT_STATE_VERSION);
}

#[test]
fn version_two_state_migrates_measured_object_lengths() {
    let config = DeviceConfig {
        serial: 79,
        ..DeviceConfig::default()
    };
    let mut device = Device::factory_default(config.clone());
    let admin = device.session_authorization(1).unwrap();
    let generate = generate_asymmetric_key_request(
        44,
        1,
        CapabilitySet::from_capabilities([Capability::SignEddsa]),
        Algorithm::Ed25519 as u8,
    );
    assert_eq!(
        device.execute_inner(admin, &generate).data,
        44_u16.to_be_bytes()
    );

    let current = device.persistent_state().unwrap();
    let mut version_two: PersistentState = ciborium::from_reader(current.as_slice()).unwrap();
    version_two.version = 2;
    for object in &mut version_two.objects {
        let runtime = ObjectRecord::from_stored(object.clone()).unwrap();
        object.info.length = version_two_object_length(&runtime)
            .unwrap()
            .try_into()
            .unwrap();
    }
    let mut encoded_version_two = Vec::new();
    ciborium::into_writer(&version_two, &mut encoded_version_two).unwrap();

    let restored = Device::from_persistent_state(config, &encoded_version_two).unwrap();
    assert_eq!(
        restored
            .object(ObjectKey {
                object_type: ObjectType::AuthenticationKey,
                id: 1,
            })
            .unwrap()
            .info
            .length,
        40
    );
    assert_eq!(
        restored
            .object(ObjectKey {
                object_type: ObjectType::AsymmetricKey,
                id: 44,
            })
            .unwrap()
            .info
            .length,
        128
    );
}

#[test]
fn log_index_reclaims_only_the_acknowledged_prefix_across_rollover_and_restart() {
    let config = DeviceConfig {
        log_capacity: 3,
        ..DeviceConfig::default()
    };
    let mut device = Device::factory_default(config.clone());
    let admin = device.session_authorization(1).unwrap();
    device.audit.next_number = u16::MAX;
    device.options.force_audit = OPTION_ON;
    device
        .options
        .command_audit
        .insert(CommandCode::GetStorageInfo as u8, OPTION_ON);
    let read = Frame::new(CommandCode::GetStorageInfo as u8, []).unwrap();
    let ack = |index: u16| Frame::new(CommandCode::SetLogIndex as u8, index.to_be_bytes()).unwrap();
    for _ in 0..3 {
        assert_eq!(
            device.execute_inner(admin, &read).command,
            read.command | 0x80
        );
    }
    assert_eq!(
        device.execute_inner(admin, &read),
        Frame::error(DeviceError::LogFull)
    );
    let original = device.audit.entries.clone();
    assert_eq!(
        original.iter().map(|e| e.number).collect::<Vec<_>>(),
        [u16::MAX, 1, 2]
    );
    let mut device =
        Device::from_persistent_state(config, &device.persistent_state().unwrap()).unwrap();
    for index in [u16::MAX, u16::MAX, 3] {
        assert_eq!(
            device.execute_inner(admin, &ack(index)),
            Frame::response(CommandCode::SetLogIndex as u8, [])
        );
        assert_eq!(device.audit.entries, original[1..]);
    }
    assert_eq!(
        device.execute_inner(admin, &read).command,
        read.command | 0x80
    );
    assert_eq!(device.audit.entries[2].number, 3);
    device.execute_inner(admin, &ack(2));
    assert_eq!(device.audit.entries.len(), 1);
    assert_eq!(device.audit.entries[0].number, 3);
}

#[test]
fn authentication_commands_can_be_audited_but_session_message_cannot() {
    let mut device = Device::factory_default(DeviceConfig::default());
    let admin = device.session_authorization(1).unwrap();
    let enable_authentication_audit = Frame::new(
        CommandCode::SetOption as u8,
        vec![
            OPTION_COMMAND_AUDIT,
            0,
            4,
            CommandCode::CreateSession as u8,
            OPTION_ON,
            CommandCode::AuthenticateSession as u8,
            OPTION_ON,
        ],
    )
    .unwrap();
    assert!(
        device
            .execute_inner(admin, &enable_authentication_audit)
            .data
            .is_empty()
    );

    let mut create_data = 1_u16.to_be_bytes().to_vec();
    create_data.extend_from_slice(&[0; CHALLENGE_LENGTH]);
    let create = Frame::new(CommandCode::CreateSession as u8, create_data).unwrap();
    let create_response = device.handle_frame(create);
    assert_eq!(
        create_response.command,
        CommandCode::CreateSession as u8 | 0x80
    );
    let sid = create_response.data[0];

    let malformed_authenticate =
        Frame::new(CommandCode::AuthenticateSession as u8, vec![sid]).unwrap();
    assert_eq!(
        device.handle_frame(malformed_authenticate),
        Frame::error(DeviceError::AuthenticationFailed)
    );

    assert_eq!(device.audit.entries.len(), 2);
    assert_eq!(
        (
            device.audit.entries[0].command,
            device.audit.entries[0].session_key,
            device.audit.entries[0].target_key,
            device.audit.entries[0].result,
        ),
        (CommandCode::CreateSession as u8, 1, 1, 0)
    );
    assert_eq!(
        (
            device.audit.entries[1].command,
            device.audit.entries[1].session_key,
            device.audit.entries[1].target_key,
            device.audit.entries[1].result,
        ),
        (
            CommandCode::AuthenticateSession as u8,
            1,
            1,
            DeviceError::AuthenticationFailed as u8,
        )
    );

    let enable_session_message_audit = Frame::new(
        CommandCode::SetOption as u8,
        vec![
            OPTION_COMMAND_AUDIT,
            0,
            2,
            CommandCode::SessionMessage as u8,
            OPTION_ON,
        ],
    )
    .unwrap();
    assert_eq!(
        device.execute_inner(admin, &enable_session_message_audit),
        Frame::error(DeviceError::InvalidData)
    );

    for command in [
        CommandCode::Echo,
        CommandCode::GetDeviceInfo,
        CommandCode::GetDevicePublicKey,
        CommandCode::CloseSession,
    ] {
        let enable_audit = Frame::new(
            CommandCode::SetOption as u8,
            vec![OPTION_COMMAND_AUDIT, 0, 2, command as u8, OPTION_ON],
        )
        .unwrap();
        assert!(device.execute_inner(admin, &enable_audit).data.is_empty());
        assert_eq!(
            device.options.command_audit.get(&(command as u8)),
            Some(&OPTION_ON)
        );
        assert!(!device.should_audit(command));
    }
}

#[test]
fn authentication_commands_are_not_denied_when_force_audit_log_is_full() {
    let mut device = Device::factory_default(DeviceConfig {
        log_capacity: 1,
        ..DeviceConfig::default()
    });
    let admin = device.session_authorization(1).unwrap();
    let options = Frame::new(
        CommandCode::SetOption as u8,
        vec![
            OPTION_COMMAND_AUDIT,
            0,
            4,
            CommandCode::CreateSession as u8,
            OPTION_ON,
            CommandCode::AuthenticateSession as u8,
            OPTION_ON,
        ],
    )
    .unwrap();
    assert!(device.execute_inner(admin, &options).data.is_empty());
    let force = Frame::new(
        CommandCode::SetOption as u8,
        vec![OPTION_FORCE_AUDIT, 0, 1, OPTION_ON],
    )
    .unwrap();
    assert!(device.execute_inner(admin, &force).data.is_empty());

    let mut create_data = 1_u16.to_be_bytes().to_vec();
    create_data.extend_from_slice(&[0; CHALLENGE_LENGTH]);
    let create = Frame::new(CommandCode::CreateSession as u8, create_data).unwrap();
    let first = device.handle_frame(create.clone());
    assert_eq!(first.command, CommandCode::CreateSession as u8 | 0x80);
    assert_eq!(device.audit.entries.len(), 1);

    let second = device.handle_frame(create);
    assert_eq!(second.command, CommandCode::CreateSession as u8 | 0x80);
    let sid = second.data[0];
    let malformed_authenticate =
        Frame::new(CommandCode::AuthenticateSession as u8, vec![sid]).unwrap();
    assert_eq!(
        device.handle_frame(malformed_authenticate),
        Frame::error(DeviceError::AuthenticationFailed)
    );
    assert_eq!(device.audit.entries.len(), 1);
}

#[test]
fn blink_device_uses_the_official_one_byte_duration() {
    let mut device = Device::factory_default(DeviceConfig::default());
    let admin = device.session_authorization(1).unwrap();
    let blink = Frame::new(CommandCode::BlinkDevice as u8, vec![10]).unwrap();
    assert!(device.execute_inner(admin, &blink).data.is_empty());

    let missing_duration = Frame::new(CommandCode::BlinkDevice as u8, Vec::new()).unwrap();
    assert_eq!(
        device.execute_inner(admin, &missing_duration),
        Frame::error(DeviceError::WrongLength)
    );
}
