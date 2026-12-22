use super::*;

#[test]
fn provisioned_authentication_key_defines_the_exact_session_context() {
    let mut device = Device::factory_default(DeviceConfig::default());
    let admin = device.session_authorization(1).unwrap();
    let capabilities = CapabilitySet::from_capabilities([
        Capability::GetPseudoRandom,
        Capability::ChangeAuthenticationKey,
    ]);
    let delegated = CapabilitySet::from_capabilities([Capability::GetOpaque]);
    let request = put_authentication_key_request(23, 0b0010, capabilities, delegated, &[0x55; 32]);
    assert_eq!(
        device.execute_inner(admin, &request).data,
        23_u16.to_be_bytes()
    );

    let session = device.session_authorization(23).unwrap();
    assert_eq!(session.authentication_key_id, 23);
    assert_eq!(session.capabilities, capabilities);
    assert_eq!(session.delegated_capabilities, delegated);
    assert_eq!(session.domains, 0b0010);

    let mut change = vec![0, 23, AUTHENTICATION_ALGORITHM_AES128_YUBICO];
    change.extend_from_slice(&[0x77; 32]);
    let change = Frame::new(CommandCode::ChangeAuthenticationKey as u8, change).unwrap();
    assert_eq!(
        device.execute_inner(admin, &change),
        Frame::error(DeviceError::InvalidId)
    );
    assert_eq!(
        device.execute_inner(session, &change).data,
        23_u16.to_be_bytes()
    );
    assert_eq!(
        device.authentication_key_material(23).unwrap(),
        &AuthenticationKeyMaterial::Symmetric(vec![0x77; 32])
    );
    assert_eq!(
        device
            .object(ObjectKey {
                object_type: ObjectType::AuthenticationKey,
                id: 23,
            })
            .unwrap()
            .info
            .sequence,
        1
    );
    // Existing sessions keep their authorization snapshot; changing the
    // key material affects only future authentication handshakes.
    assert_eq!(session.domains, 0b0010);
}

#[test]
fn symmetric_handshake_and_secure_message_match_scp03_wire_semantics() {
    let mut device = Device::factory_default(DeviceConfig::default());
    let static_keys = match device.authentication_key_material(1).unwrap() {
        AuthenticationKeyMaterial::Symmetric(keys) => keys.clone(),
        _ => unreachable!(),
    };
    let host_challenge = [0x11; CHALLENGE_LENGTH];
    let mut create_data = 1_u16.to_be_bytes().to_vec();
    create_data.extend_from_slice(&host_challenge);
    let create = Frame::new(CommandCode::CreateSession as u8, create_data).unwrap();
    let create_response = Frame::parse(&device.handle_encoded(&create.encode())).unwrap();
    assert_eq!(
        create_response.command,
        CommandCode::CreateSession as u8 | 0x80
    );
    assert_eq!(create_response.data.len(), 1 + CHALLENGE_LENGTH + 8);
    let sid = create_response.data[0];

    let mut context = [0; CHALLENGE_LENGTH * 2];
    context[..CHALLENGE_LENGTH].copy_from_slice(&host_challenge);
    context[CHALLENGE_LENGTH..].copy_from_slice(&create_response.data[1..1 + CHALLENGE_LENGTH]);
    let s_enc: [u8; BLOCK_SIZE] = scp03_kdf(&static_keys[..16], 0x04, &context, 128)
        .unwrap()
        .try_into()
        .unwrap();
    let s_mac: [u8; BLOCK_SIZE] = scp03_kdf(&static_keys[16..], 0x06, &context, 128)
        .unwrap()
        .try_into()
        .unwrap();
    let s_rmac: [u8; BLOCK_SIZE] = scp03_kdf(&static_keys[16..], 0x07, &context, 128)
        .unwrap()
        .try_into()
        .unwrap();
    assert_eq!(
        &create_response.data[1 + CHALLENGE_LENGTH..],
        scp03_kdf(&s_mac, 0x00, &context, 64).unwrap()
    );

    let mut authenticate_payload = vec![sid];
    authenticate_payload.extend_from_slice(&scp03_kdf(&s_mac, 0x01, &context, 64).unwrap());
    let mut authenticate_without_mac = vec![CommandCode::AuthenticateSession as u8, 0, 17];
    authenticate_without_mac.extend_from_slice(&authenticate_payload);
    let mut authenticate_mac_input = vec![0; BLOCK_SIZE];
    authenticate_mac_input.extend_from_slice(&authenticate_without_mac);
    let command_mac = cmac(&s_mac, &authenticate_mac_input).unwrap();
    authenticate_payload.extend_from_slice(&command_mac[..8]);
    let authenticate =
        Frame::new(CommandCode::AuthenticateSession as u8, authenticate_payload).unwrap();
    assert_eq!(
        Frame::parse(&device.handle_encoded(&authenticate.encode())).unwrap(),
        Frame::response(CommandCode::AuthenticateSession as u8, Vec::new())
    );

    let mut counter = [0; BLOCK_SIZE];
    counter[BLOCK_SIZE - 1] = 1;
    let iv = encrypt_block(&s_enc, &counter).unwrap();
    let echo_payload = b"session keepalive".to_vec();
    let inner = Frame::new(CommandCode::Echo as u8, echo_payload.clone()).unwrap();
    let ciphertext = cbc_encrypt(&s_enc, &iv, &pad(&inner.encode())).unwrap();
    let mut message_payload = vec![sid];
    message_payload.extend_from_slice(&ciphertext);
    let total_length = message_payload.len() + 8;
    let mut message_without_mac = vec![
        CommandCode::SessionMessage as u8,
        (total_length >> 8) as u8,
        total_length as u8,
    ];
    message_without_mac.extend_from_slice(&message_payload);
    let mut message_mac_input = command_mac.to_vec();
    message_mac_input.extend_from_slice(&message_without_mac);
    let message_mac = cmac(&s_mac, &message_mac_input).unwrap();
    message_payload.extend_from_slice(&message_mac[..8]);
    let message = Frame::new(CommandCode::SessionMessage as u8, message_payload).unwrap();
    let prior_activity = Instant::now().checked_sub(Duration::from_secs(15)).unwrap();
    device.sessions.get_mut(&sid).unwrap().last_activity = prior_activity;
    let mut command_completed_at = None;
    let response = Frame::parse(
        &device.handle_encoded_observing(&message.encode(), |_, _, _| {
            command_completed_at = Some(Instant::now())
        }),
    )
    .unwrap();
    assert_eq!(response.command, CommandCode::SessionMessage as u8 | 0x80);
    assert!(device.sessions.get(&sid).unwrap().last_activity > prior_activity);
    assert!(
        device.sessions.get(&sid).unwrap().last_activity >= command_completed_at.unwrap(),
        "command execution must not consume the session inactivity window"
    );

    let response_payload_length = response.data.len() - 8;
    let response_without_mac = &response.encode()[..3 + response_payload_length];
    let mut rmac_input = message_mac.to_vec();
    rmac_input.extend_from_slice(response_without_mac);
    let expected_rmac = cmac(&s_rmac, &rmac_input).unwrap();
    assert_eq!(
        &response.data[response_payload_length..],
        &expected_rmac[..8]
    );
    assert_eq!(response.data[0], sid);
    let clear = cbc_decrypt(&s_enc, &iv, &response.data[1..response_payload_length]).unwrap();
    let inner_response = Frame::parse(&unpad(clear).unwrap()).unwrap();
    assert_eq!(inner_response.command, CommandCode::Echo as u8 | 0x80);
    assert_eq!(inner_response.data, echo_payload);
    assert_eq!(device.active_session_count(), 1);

    device.sessions.get_mut(&sid).unwrap().last_activity = Instant::now()
        .checked_sub(SESSION_INACTIVITY_TIMEOUT + Duration::from_millis(1))
        .unwrap();
    assert_eq!(
        Frame::parse(&device.handle_encoded(&message.encode())).unwrap(),
        Frame::error(DeviceError::InvalidSession)
    );
    assert_eq!(device.active_session_count(), 0);
}

#[test]
fn expired_sessions_are_reclaimed_before_allocating_a_new_session() {
    let mut device = Device::factory_default(DeviceConfig::default());
    let create = |challenge: u8| {
        let mut data = 1_u16.to_be_bytes().to_vec();
        data.extend_from_slice(&[challenge; CHALLENGE_LENGTH]);
        Frame::new(CommandCode::CreateSession as u8, data).unwrap()
    };

    for expected_sid in 0..MAX_SESSIONS {
        let response =
            Frame::parse(&device.handle_encoded(&create(expected_sid).encode())).unwrap();
        assert_eq!(response.command, CommandCode::CreateSession as u8 | 0x80);
        assert_eq!(response.data[0], expected_sid);
    }
    assert_eq!(device.active_session_count(), usize::from(MAX_SESSIONS));
    assert_eq!(
        Frame::parse(&device.handle_encoded(&create(0xff).encode())).unwrap(),
        Frame::error(DeviceError::SessionsFull)
    );

    let expired_at = Instant::now()
        .checked_sub(SESSION_INACTIVITY_TIMEOUT + Duration::from_millis(1))
        .unwrap();
    for session in device.sessions.values_mut() {
        session.last_activity = expired_at;
    }
    let response = Frame::parse(&device.handle_encoded(&create(0xfe).encode())).unwrap();
    assert_eq!(response.command, CommandCode::CreateSession as u8 | 0x80);
    assert_eq!(response.data[0], 0);
    assert_eq!(device.active_session_count(), 1);
}

#[test]
fn directly_available_commands_are_also_available_in_a_session() {
    let mut device = Device::factory_default(DeviceConfig::default());
    let authorization = device.session_authorization(1).unwrap();
    for request in [
        Frame::new(CommandCode::Echo as u8, b"echo".to_vec()).unwrap(),
        Frame::new(CommandCode::GetDeviceInfo as u8, Vec::new()).unwrap(),
        Frame::new(CommandCode::GetDevicePublicKey as u8, Vec::new()).unwrap(),
    ] {
        assert_eq!(
            device.execute_inner(authorization, &request),
            device.execute_plain(&request)
        );
    }
}
