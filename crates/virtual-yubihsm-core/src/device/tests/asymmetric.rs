use super::*;
use software_key_core::software_signing::SignatureScheme;
use x509_cert::Certificate;

fn attest(target: u16, issuer: u16) -> Frame {
    Frame::new(
        CommandCode::SignAttestationCertificate as u8,
        [target.to_be_bytes(), issuer.to_be_bytes()].concat(),
    )
    .unwrap()
}

fn verify_rsa_attestation(issuer: &Certificate, cert: &Certificate) {
    use rsa::pkcs8::DecodePublicKey;
    let tbs = cert.tbs_certificate();
    assert_eq!(tbs.issuer(), issuer.tbs_certificate().subject());
    assert_eq!(tbs.signature(), cert.signature_algorithm());
    assert_eq!(
        tbs.signature().oid,
        ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.11")
    );
    let spki = issuer
        .tbs_certificate()
        .subject_public_key_info()
        .to_der()
        .unwrap();
    let public = RsaPublicKey::from_public_key_der(&spki).unwrap();
    software_key_core::rsa_signing::rsa_verify_pkcs1v15_digest(
        &public,
        RsaHashAlgorithm::Sha256,
        &HashAlgorithm::Sha256.digest(&tbs.to_der().unwrap()),
        cert.signature().as_bytes().unwrap(),
    )
    .unwrap();
}

#[test]
fn factory_attestation_has_a_shared_issuer_and_device_specific_leaves() {
    use der::DecodePem;

    let mut device = Device::factory_default(DeviceConfig::default());
    let admin = device.session_authorization(1).unwrap();
    let get = Frame::new(CommandCode::GetOpaque as u8, [0, 0]).unwrap();
    let info = Frame::new(
        CommandCode::GetObjectInfo as u8,
        [0, 0, ObjectType::Opaque as u8],
    )
    .unwrap();
    let restricted = SessionAuthorization {
        capabilities: CapabilitySet::NONE,
        ..admin
    };
    assert_eq!(
        device.execute_inner(restricted, &get),
        Frame::error(DeviceError::InsufficientPermissions)
    );
    assert_eq!(
        device.execute_inner(admin, &info),
        Frame::error(DeviceError::ObjectNotFound)
    );
    let der = device.execute_inner(admin, &get).data;
    let issuer = Certificate::from_der(&der).unwrap();
    let root = Certificate::from_pem(include_bytes!("../../../attestation/test-root.pem")).unwrap();
    verify_rsa_attestation(&root, &issuer);
    let tbs = issuer.tbs_certificate();
    assert_eq!(
        tbs.subject().to_string(),
        "CN=Virtual YubiHSM Test Attestation"
    );
    assert!(
        tbs.extensions()
            .unwrap()
            .iter()
            .all(|ext| ext.extn_id != ObjectIdentifier::new_unwrap("1.3.6.1.4.1.41482.4.2"))
    );
    let ca = tbs
        .extensions()
        .unwrap()
        .iter()
        .find(|ext| ext.extn_id == ObjectIdentifier::new_unwrap("2.5.29.19"))
        .unwrap();
    let constraints = BasicConstraints::from_der(ca.extn_value.as_bytes()).unwrap();
    assert!(constraints.ca);
    assert_eq!(constraints.path_len_constraint, Some(0));
    let device_key = Frame::new(CommandCode::GetDevicePublicKey as u8, []).unwrap();
    let before = device.execute_plain(&device_key).data;
    assert_eq!(before[0], AUTHENTICATION_ALGORITHM_EC_P256);
    let reset = Frame::new(CommandCode::ResetDevice as u8, []).unwrap();
    assert_eq!(
        device.execute_inner(admin, &reset).command,
        reset.command | 0x80
    );
    assert_ne!(device.execute_plain(&device_key).data, before);
    let state = device.persistent_state().unwrap();
    let restored = Device::from_persistent_state(device.config.clone(), &state).unwrap();
    let other = Device::factory_default(DeviceConfig {
        serial: 734,
        ..DeviceConfig::default()
    });
    for mut device in [device, restored, other] {
        let admin = device.session_authorization(1).unwrap();
        assert_eq!(device.execute_inner(admin, &get).data, der);
        let generate =
            generate_asymmetric_key_request(42, 1, CapabilitySet::NONE, Algorithm::EcP256 as u8);
        assert_eq!(
            device.execute_inner(admin, &generate).data,
            42_u16.to_be_bytes()
        );
        let cert =
            Certificate::from_der(&device.execute_inner(admin, &attest(42, 0)).data).unwrap();
        let leaf = cert.tbs_certificate();
        verify_rsa_attestation(&issuer, &cert);
        assert_eq!(cert.signature().as_bytes().unwrap().len(), 256);
        assert_eq!(leaf.validity(), tbs.validity());
        let obj = device.asymmetric_object(admin, 42).unwrap();
        assert_eq!(
            leaf.subject_public_key_info(),
            &object_subject_public_key_info(obj).unwrap()
        );
        assert_attestation_metadata(leaf, &device.config, &obj.info);
        let device_cert =
            Certificate::from_der(&device.execute_inner(admin, &attest(0, 0)).data).unwrap();
        verify_rsa_attestation(&issuer, &device_cert);
        let spki = device_cert.tbs_certificate().subject_public_key_info();
        assert_eq!(
            &spki.subject_public_key.as_bytes().unwrap()[1..],
            &device.execute_plain(&device_key).data[1..]
        );
    }
}

#[test]
fn custom_attestation_rejects_invalid_templates() {
    let mut device = Device::factory_default(DeviceConfig::default());
    let admin = device.session_authorization(1).unwrap();
    for (id, algorithm, payload) in [
        (1, Algorithm::OpaqueData, FACTORY_ATTESTATION_CERTIFICATE),
        (2, Algorithm::OpaqueX509Certificate, &[0x30, 0x00][..]),
    ] {
        let generate = generate_asymmetric_key_request(
            id,
            1,
            CapabilitySet::from_capabilities([Capability::SignAttestationCertificate]),
            Algorithm::EcP256 as u8,
        );
        assert_eq!(
            device.execute_inner(admin, &generate).data,
            id.to_be_bytes()
        );
        let mut data = object_header(id, b"issuer", 1, CapabilitySet::NONE, algorithm as u8);
        data.extend_from_slice(payload);
        let put = Frame::new(CommandCode::PutOpaque as u8, data).unwrap();
        assert_eq!(device.execute_inner(admin, &put).data, id.to_be_bytes());
        assert_eq!(
            device.execute_inner(admin, &attest(0, id)),
            Frame::error(DeviceError::InvalidData)
        );
    }
}

#[test]
fn custom_attestation_uses_the_issuer_subject_and_the_target_key() {
    let mut device = Device::factory_default(DeviceConfig::default());
    let admin = device.session_authorization(1).unwrap();
    let target = 0x00ad_u16;
    let generate = generate_asymmetric_key_request(
        target,
        1,
        CapabilitySet::from_capabilities([Capability::SignEcdsa]),
        Algorithm::EcP256 as u8,
    );
    assert_eq!(
        device.execute_inner(admin, &generate).data,
        target.to_be_bytes()
    );
    let target_object = device.asymmetric_object(admin, target).unwrap();
    let target_spki = object_subject_public_key_info(target_object).unwrap();
    let target_info = target_object.info.clone();
    assert_eq!(
        device.execute_inner(admin, &attest(target, target)),
        Frame::error(DeviceError::InsufficientPermissions)
    );

    for algorithm in [
        Algorithm::Rsa2048,
        Algorithm::Rsa3072,
        Algorithm::Rsa4096,
        Algorithm::EcP224,
        Algorithm::EcP256,
        Algorithm::EcP384,
        Algorithm::EcP521,
        Algorithm::EcK256,
        Algorithm::EcBrainpoolP256,
        Algorithm::EcBrainpoolP384,
        Algorithm::EcBrainpoolP512,
        Algorithm::Ed25519,
        Algorithm::Ed448,
        Algorithm::MlDsa44,
        Algorithm::MlDsa65,
        Algorithm::MlDsa87,
        Algorithm::CompositeMlDsa44P256,
        Algorithm::CompositeMlDsa44Ed25519,
        Algorithm::CompositeMlDsa65P384,
        Algorithm::CompositeMlDsa87P384,
    ]
    .into_iter()
    .filter(|alg| alg.supported_by_firmware())
    {
        let id = 0x0200 + algorithm as u16;
        let generate = generate_asymmetric_key_request(
            id,
            1,
            CapabilitySet::from_capabilities([Capability::SignAttestationCertificate]),
            algorithm as u8,
        );
        assert_eq!(
            device.execute_inner(admin, &generate).data,
            id.to_be_bytes()
        );
        let request = attest(target, id);
        assert_eq!(
            device.execute_inner(admin, &request),
            Frame::error(DeviceError::ObjectNotFound)
        );
        // Hardware accepts a P-256 template even for a larger EC signer.
        // Use the actual signer below to verify the resulting signature.
        let template_id = match algorithm {
            Algorithm::EcP384 | Algorithm::EcP521 => 0x0200 + Algorithm::EcP256 as u16,
            _ => id,
        };
        let der = device.execute_inner(admin, &attest(template_id, 0)).data;
        let issuer = Certificate::from_der(&der).unwrap();
        let issuer_tbs = issuer.tbs_certificate();
        assert_ne!(issuer_tbs.subject(), issuer_tbs.issuer());
        let mut data = object_header(
            id,
            b"issuer",
            2,
            CapabilitySet::NONE,
            Algorithm::OpaqueX509Certificate as u8,
        );
        data.extend(der);
        let put = Frame::new(CommandCode::PutOpaque as u8, data).unwrap();
        assert_eq!(device.execute_inner(admin, &put).data, id.to_be_bytes());

        let restricted = SessionAuthorization {
            domains: 1,
            ..admin
        };
        assert_eq!(
            device.execute_inner(restricted, &request),
            Frame::error(DeviceError::ObjectNotFound)
        );
        let response = device.execute_inner(admin, &request);
        assert_eq!(
            response.command,
            CommandCode::SignAttestationCertificate as u8 | 0x80
        );
        let cert = Certificate::from_der(&response.data).unwrap();
        let tbs = cert.tbs_certificate();
        assert_eq!(tbs.issuer(), issuer_tbs.subject());
        assert_eq!(tbs.validity(), issuer_tbs.validity());
        assert_eq!(
            tbs.subject().to_string(),
            "CN=YubiHSM Attestation id:0x00ad"
        );
        assert_eq!(tbs.subject_public_key_info(), &target_spki);
        let second = Certificate::from_der(&device.execute_inner(admin, &request).data).unwrap();
        assert_ne!(
            tbs.serial_number(),
            second.tbs_certificate().serial_number()
        );
        assert_attestation_metadata(tbs, &device.config, &target_info);

        assert_eq!(cert.signature_algorithm(), tbs.signature());
        let object = device.asymmetric_object(admin, id).unwrap();
        verify_user_attestation(object, algorithm, &cert);
    }
}

fn verify_user_attestation(object: &ObjectRecord, algorithm: Algorithm, cert: &Certificate) {
    let tbs = cert.tbs_certificate();
    let body = tbs.to_der().unwrap();
    let signature = cert.signature().as_bytes().unwrap();
    let oid = cert.signature_algorithm().oid;
    if let ObjectMaterial::CompositeMlDsaKey(key) = &object.material {
        assert_eq!(oid, key.construction().oid());
        software_key_core::composite_ml_dsa::verify(
            key.construction(),
            &key.public_key(),
            &body,
            &[],
            signature,
        )
        .unwrap();
        return;
    }
    let public = signing_key(object).unwrap().public_key();
    match algorithm.signing_key_kind().unwrap() {
        KeyKind::Ec(curve) => {
            assert_eq!(oid, ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.2"));
            let raw = software_key_core::software_signing::ecdsa_signature_from_der(
                signature,
                curve.field_bytes(),
            )
            .unwrap();
            public
                .verify_prehash(
                    curve.signature_scheme(),
                    &HashAlgorithm::Sha256.digest(&body),
                    &raw,
                )
                .unwrap();
        }
        KeyKind::Rsa { .. } => {
            assert_eq!(oid, ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.11"));
            public
                .verify_message(SignatureScheme::RsaPkcs1Sha256, &body, signature)
                .unwrap();
        }
        KeyKind::Edwards(curve) => {
            assert_eq!(
                oid,
                object_subject_public_key_info(object)
                    .unwrap()
                    .algorithm
                    .oid
            );
            public
                .verify_message(curve.signature_scheme(), &body, signature)
                .unwrap();
        }
        KeyKind::MlDsa(set) => {
            assert_eq!(oid, set.oid());
            public
                .verify_message(SignatureScheme::MlDsa(set), &body, signature)
                .unwrap();
        }
    }
}

fn assert_attestation_metadata(tbs: &TbsCertificate, config: &DeviceConfig, target: &ObjectInfo) {
    let metadata = |suffix| {
        let oid = ObjectIdentifier::new_unwrap("1.3.6.1.4.1.41482.4")
            .push_arc(suffix)
            .unwrap();
        let mut matching = tbs
            .extensions()
            .unwrap()
            .iter()
            .filter(|ext| ext.extn_id == oid);
        let value = matching.next().unwrap().extn_value.as_bytes();
        assert_eq!(matching.next(), None);
        value
    };
    assert_eq!(
        OctetString::from_der(metadata(1)).unwrap().as_bytes(),
        config.version
    );
    assert_eq!(u32::from_der(metadata(2)).unwrap(), config.serial);
    let bits = |suffix| BitString::from_der(metadata(suffix)).unwrap();
    assert_eq!(bits(3).as_bytes().unwrap(), &[target.origin]);
    assert_eq!(bits(4).as_bytes().unwrap(), target.domains.to_be_bytes());
    assert_eq!(bits(5).as_bytes().unwrap(), target.capabilities.to_bytes());
    assert_eq!(u16::from_der(metadata(6)).unwrap(), target.id);
    assert_eq!(
        String::from_der(metadata(9)).unwrap().as_bytes(),
        target.label
    );
}

#[test]
fn sign_ecdsa_rejects_oversized_digests_for_each_curve() {
    for (algorithm, length) in [
        (Algorithm::EcP224, 32),
        (Algorithm::EcP256, 48),
        (Algorithm::EcP384, 64),
        (Algorithm::EcP521, 67),
        (Algorithm::EcK256, 48),
        (Algorithm::EcBrainpoolP256, 48),
        (Algorithm::EcBrainpoolP384, 64),
        (Algorithm::EcBrainpoolP512, 66),
    ] {
        let mut device = Device::factory_default(DeviceConfig::default());
        let admin = device.session_authorization(1).unwrap();
        let capabilities = CapabilitySet::from_capabilities([Capability::SignEcdsa]);
        let generate = generate_asymmetric_key_request(42, 2, capabilities, algorithm as u8);
        assert_eq!(
            device.execute_inner(admin, &generate).data,
            42_u16.to_be_bytes()
        );
        let data = [42_u16.to_be_bytes().as_slice(), &vec![0; length]].concat();
        let sign = Frame::new(CommandCode::SignEcdsa as u8, data).unwrap();
        assert_eq!(
            device.execute_inner(admin, &sign),
            Frame::error(DeviceError::WrongLength),
            "{algorithm:?}"
        );
    }
}

#[test]
fn shared_software_key_core_backs_asymmetric_generation_and_signing() {
    let mut device = Device::factory_default(DeviceConfig::default());
    let admin = device.session_authorization(1).unwrap();
    let object_capabilities =
        CapabilitySet::from_capabilities([Capability::SignEcdsa, Capability::DeriveEcdh]);
    let generate = generate_asymmetric_key_request(42, 0b0010, object_capabilities, 12);
    assert_eq!(
        device.execute_inner(admin, &generate).data,
        42_u16.to_be_bytes()
    );

    let get_public = Frame::new(CommandCode::GetPublicKey as u8, 42_u16.to_be_bytes()).unwrap();
    let public_response = device.execute_inner(admin, &get_public);
    assert_eq!(
        public_response.command,
        CommandCode::GetPublicKey as u8 | 0x80
    );
    assert_eq!(public_response.data[0], 12);
    let public = SoftwarePublicKey::Ec {
        curve: EcCurve::P256,
        uncompressed: [vec![0x04], public_response.data[1..].to_vec()].concat(),
    };

    let digest = software_key_core::digest::HashAlgorithm::Sha256
        .digest(b"protocol-neutral key implementation");
    let sign = Frame::new(
        CommandCode::SignEcdsa as u8,
        [42_u16.to_be_bytes().as_slice(), digest.as_slice()].concat(),
    )
    .unwrap();
    for length in [0, 31, 33, 48, 64, 66, 67] {
        let data = [42_u16.to_be_bytes().as_slice(), &vec![0; length]].concat();
        assert_eq!(
            device.sign_ecdsa(admin, &data),
            Err(DeviceError::WrongLength)
        );
    }
    let signature = device.execute_inner(admin, &sign);
    assert_eq!(signature.data.first(), Some(&0x30));
    let raw_signature =
        software_key_core::software_signing::ecdsa_signature_from_der(&signature.data, 32).unwrap();
    public
        .verify_prehash(SignatureScheme::EcdsaP256Sha256, &digest, &raw_signature)
        .unwrap();

    let wrong_domain = SessionAuthorization {
        authentication_key_id: 9,
        capabilities: CapabilitySet::from_capabilities([Capability::SignEcdsa]),
        delegated_capabilities: CapabilitySet::NONE,
        domains: 0b0100,
    };
    assert_eq!(
        device.execute_inner(wrong_domain, &sign),
        Frame::error(DeviceError::ObjectNotFound)
    );
}

#[test]
#[cfg(feature = "firmware-full")]
fn post_quantum_commands_sign_encapsulate_and_survive_persistence() {
    use software_key_core::post_quantum::{MlDsaParameterSet, verify_ml_dsa};

    const DSA_ID: u16 = 70;
    const KEM_ID: u16 = 71;
    let config = DeviceConfig::default();
    let mut device = Device::factory_default(config.clone());
    let admin = device.session_authorization(1).unwrap();

    let generate_dsa = generate_asymmetric_key_request(
        DSA_ID,
        1,
        CapabilitySet::from_capabilities([Capability::SignMlDsa]),
        Algorithm::MlDsa87 as u8,
    );
    assert_eq!(
        device.execute_inner(admin, &generate_dsa).data,
        DSA_ID.to_be_bytes()
    );
    let generate_kem = generate_asymmetric_key_request(
        KEM_ID,
        1,
        CapabilitySet::from_capabilities([
            Capability::EncapsulateMlKem,
            Capability::DecapsulateMlKem,
        ]),
        Algorithm::MlKem1024 as u8,
    );
    assert_eq!(
        device.execute_inner(admin, &generate_kem).data,
        KEM_ID.to_be_bytes()
    );

    let public_dsa = device.execute_inner(
        admin,
        &Frame::new(CommandCode::GetPublicKey as u8, DSA_ID.to_be_bytes()).unwrap(),
    );
    assert_eq!(public_dsa.data[0], Algorithm::MlDsa87 as u8);
    let context = b"virtual-yubihsm";
    let message = b"signature larger than the former transport ceiling";
    let set = MlDsaParameterSet::MlDsa87;
    let mut state = set.message_mu(&public_dsa.data[1..], context).unwrap();
    state.update(message);
    let mu = state.finalize();
    let sign_data = [DSA_ID.to_be_bytes().as_slice(), &[0], &mu].concat();
    let sign = Frame::new(CommandCode::SignMlDsa as u8, sign_data.clone()).unwrap();
    for (mode, length, error) in [
        (3, 67, DeviceError::InvalidData),
        (0, 66, DeviceError::WrongLength),
        (0, 68, DeviceError::WrongLength),
    ] {
        let mut data = sign_data.clone();
        data[2] = mode;
        data.resize(length, 0);
        let invalid = Frame::new(CommandCode::SignMlDsa as u8, data).unwrap();
        assert_eq!(device.execute_inner(admin, &invalid), Frame::error(error));
    }
    let signature = device.execute_inner(admin, &sign);
    assert_eq!(signature.command, CommandCode::SignMlDsa as u8 | 0x80);
    assert!(signature.data.len() > 3_136);
    verify_ml_dsa(
        MlDsaParameterSet::MlDsa87,
        &public_dsa.data[1..],
        message,
        context,
        &signature.data,
    )
    .unwrap();

    for id in [1, 2, 3, 4, 7, 8, 9, 10, 11, 12] {
        let hash = software_key_core::post_quantum::MlDsaPrehash::from_id(id).unwrap();
        let digest = vec![0x42; hash.digest_length()];
        let mu = set
            .prehash_mu(&public_dsa.data[1..], &digest, context, hash)
            .unwrap();
        for mode in [0, 1, 2] {
            let data = [DSA_ID.to_be_bytes().as_slice(), &[mode], &mu].concat();
            let frame = Frame::new(CommandCode::SignMlDsa as u8, data.clone()).unwrap();
            let response = device.execute_inner(admin, &frame);
            assert_eq!(response.command, CommandCode::SignMlDsa as u8 | 0x80);
            software_key_core::post_quantum::verify_ml_dsa_prehash(
                MlDsaParameterSet::MlDsa87,
                &public_dsa.data[1..],
                &digest,
                context,
                &response.data,
                hash,
            )
            .unwrap();
            assert!(
                verify_ml_dsa(
                    MlDsaParameterSet::MlDsa87,
                    &public_dsa.data[1..],
                    &digest,
                    context,
                    &response.data
                )
                .is_err()
            );
            let short = Frame::new(
                CommandCode::SignMlDsa as u8,
                data[..data.len() - 1].to_vec(),
            )
            .unwrap();
            assert_eq!(device.execute_inner(admin, &short).command, 0x7f);
        }
    }

    let encapsulate = Frame::new(
        CommandCode::EncapsulateMlKem as u8,
        KEM_ID.to_be_bytes().to_vec(),
    )
    .unwrap();
    let encapsulated = device.execute_inner(admin, &encapsulate);
    assert_eq!(
        encapsulated.command,
        CommandCode::EncapsulateMlKem as u8 | 0x80
    );
    assert_eq!(encapsulated.data.len(), 1_568 + 32);
    let (ciphertext, shared) = encapsulated.data.split_at(1_568);
    let decapsulate = Frame::new(
        CommandCode::DecapsulateMlKem as u8,
        [KEM_ID.to_be_bytes().as_slice(), ciphertext].concat(),
    )
    .unwrap();
    assert_eq!(device.execute_inner(admin, &decapsulate).data, shared);

    for (command, malformed) in [
        (CommandCode::EncapsulateMlKem, vec![]),
        (CommandCode::EncapsulateMlKem, vec![0, KEM_ID as u8, 0]),
        (CommandCode::DecapsulateMlKem, vec![]),
        (CommandCode::DecapsulateMlKem, vec![0, KEM_ID as u8]),
        (CommandCode::DecapsulateMlKem, vec![0, KEM_ID as u8, 1]),
    ] {
        let response = device.execute_inner(admin, &Frame::new(command as u8, malformed).unwrap());
        assert!(matches!(
            DeviceError::from_byte(response.data[0]),
            Some(DeviceError::WrongLength | DeviceError::InvalidData)
        ));
    }
    let restricted = SessionAuthorization {
        authentication_key_id: 2,
        capabilities: CapabilitySet::NONE,
        delegated_capabilities: CapabilitySet::NONE,
        domains: 1,
    };
    assert_eq!(
        device.execute_inner(restricted, &sign),
        Frame::error(DeviceError::InsufficientPermissions)
    );

    let state = device.persistent_state().unwrap();
    let mut restored = Device::from_persistent_state(config, &state).unwrap();
    assert_eq!(restored.execute_inner(admin, &decapsulate).data, shared);
    let restored_signature = restored.execute_inner(admin, &sign);
    assert_eq!(restored_signature.data, signature.data);
    verify_ml_dsa(
        MlDsaParameterSet::MlDsa87,
        &public_dsa.data[1..],
        message,
        context,
        &restored_signature.data,
    )
    .unwrap();
}

#[test]
#[cfg(feature = "firmware-full")]
fn post_quantum_expanded_and_combined_imports_survive_persistence() {
    use software_key_core::post_quantum::{
        MlDsaPrivateKey, MlKemPrivateKey, ml_kem_encapsulate, verify_ml_dsa,
    };
    for algorithm in [
        Algorithm::MlDsa44,
        Algorithm::MlDsa65,
        Algorithm::MlDsa87,
        Algorithm::MlKem512,
        Algorithm::MlKem768,
        Algorithm::MlKem1024,
    ] {
        let (seed, expanded, public) = if let Some(parameters) = algorithm.ml_dsa() {
            let key = MlDsaPrivateKey::from_seed(parameters, [7; 32]);
            (vec![7; 32], key.expanded_private_key(), key.public_key())
        } else {
            let parameters = algorithm.ml_kem().unwrap();
            let key = MlKemPrivateKey::from_seed(parameters, [7; 64]);
            let unrelated = MlKemPrivateKey::from_seed(parameters, [8; 64]);
            let seedless =
                MlKemPrivateKey::from_expanded_private_key(parameters, &key.expanded_private_key())
                    .unwrap();
            let unrelated_seedless = MlKemPrivateKey::from_expanded_private_key(
                parameters,
                &unrelated.expanded_private_key(),
            )
            .unwrap();
            assert_ne!(
                ObjectMaterial::MlKemKey(seedless),
                ObjectMaterial::MlKemKey(unrelated_seedless)
            );
            (vec![7; 64], key.expanded_private_key(), key.public_key())
        };
        let both = [seed.as_slice(), expanded.as_slice()].concat();
        for (encoded, has_seed) in [
            (seed.as_slice(), true),
            (expanded.as_slice(), false),
            (both.as_slice(), true),
        ] {
            let config = DeviceConfig::default();
            let mut device = Device::factory_default(config.clone());
            let admin = device.session_authorization(1).unwrap();
            let capabilities = CapabilitySet::from_capabilities([
                Capability::SignMlDsa,
                Capability::EncapsulateMlKem,
                Capability::DecapsulateMlKem,
            ]);
            let request = put_asymmetric_key_request(74, 1, capabilities, algorithm, encoded);
            assert_eq!(
                device.execute_inner(admin, &request).data,
                74_u16.to_be_bytes()
            );
            let state = device.persistent_state().unwrap();
            let mut inconsistent = both.clone();
            inconsistent[0] ^= 1;
            for malformed in [
                inconsistent.as_slice(),
                &expanded[..expanded.len() - 1],
                &vec![0; expanded.len()],
            ] {
                let request = put_asymmetric_key_request(75, 1, capabilities, algorithm, malformed);
                assert!(
                    device.execute_inner(admin, &request).command == crate::frame::ERROR_COMMAND
                );
                assert_eq!(device.persistent_state().unwrap(), state);
            }
            for _ in 0..2 {
                let record = device
                    .objects
                    .get(&ObjectKey {
                        object_type: ObjectType::AsymmetricKey,
                        id: 74,
                    })
                    .unwrap();
                let stored = record.to_stored().unwrap();
                let crate::object::StoredObjectMaterial::Secret(ref bytes) = stored.material else {
                    panic!("private record");
                };
                assert_eq!(
                    bytes.as_slice(),
                    if has_seed {
                        seed.as_slice()
                    } else {
                        expanded.as_slice()
                    }
                );
                assert_eq!(record.info.length as usize, seed.len());
                if let Some(parameters) = algorithm.ml_dsa() {
                    // Standard wrapped-object PKCS #8 preserves seedless keys too.
                    let wrapped = encode_wrapped_object(record).unwrap();
                    assert_eq!(decode_wrapped_object(&wrapped).unwrap(), *record);
                    let mut state = parameters.message_mu(&public, &[]).unwrap();
                    state.update(b"expanded import");
                    let sign = Frame::new(
                        CommandCode::SignMlDsa as u8,
                        [74_u16.to_be_bytes().as_slice(), &[0], &state.finalize()].concat(),
                    )
                    .unwrap();
                    let response = device.execute_inner(admin, &sign);
                    verify_ml_dsa(parameters, &public, b"expanded import", &[], &response.data)
                        .unwrap();
                } else {
                    let (ciphertext, shared) =
                        ml_kem_encapsulate(algorithm.ml_kem().unwrap(), &public).unwrap();
                    let request = Frame::new(
                        CommandCode::DecapsulateMlKem as u8,
                        [74_u16.to_be_bytes().as_slice(), ciphertext.as_slice()].concat(),
                    )
                    .unwrap();
                    assert_eq!(
                        device.execute_inner(admin, &request).data,
                        shared.as_slice()
                    );
                }
                let state = device.persistent_state().unwrap();
                device = Device::from_persistent_state(config.clone(), &state).unwrap();
            }
        }
    }
}

#[test]
#[cfg(feature = "firmware-full")]
fn post_quantum_seed_imports_use_existing_asymmetric_object_commands() {
    use software_key_core::post_quantum::{MlDsaParameterSet, verify_ml_dsa};

    let mut device = Device::factory_default(DeviceConfig::default());
    let admin = device.session_authorization(1).unwrap();
    let dsa_capabilities = CapabilitySet::from_capabilities([Capability::SignMlDsa]);
    let kem_capabilities = CapabilitySet::from_capabilities([
        Capability::EncapsulateMlKem,
        Capability::DecapsulateMlKem,
    ]);

    let put_dsa =
        put_asymmetric_key_request(72, 1, dsa_capabilities, Algorithm::MlDsa44, &[0x44; 32]);
    assert_eq!(
        device.execute_inner(admin, &put_dsa).data,
        72_u16.to_be_bytes()
    );
    let put_kem =
        put_asymmetric_key_request(73, 1, kem_capabilities, Algorithm::MlKem512, &[0x51; 64]);
    assert_eq!(
        device.execute_inner(admin, &put_kem).data,
        73_u16.to_be_bytes()
    );

    let public = device.execute_inner(
        admin,
        &Frame::new(CommandCode::GetPublicKey as u8, 72_u16.to_be_bytes()).unwrap(),
    );
    assert_eq!(public.data.len(), 1 + 1_312);
    let mut state = MlDsaParameterSet::MlDsa44
        .message_mu(&public.data[1..], &[])
        .unwrap();
    state.update(b"seed import");
    let sign = Frame::new(
        CommandCode::SignMlDsa as u8,
        [72_u16.to_be_bytes().as_slice(), &[0], &state.finalize()].concat(),
    )
    .unwrap();
    let signature = device.execute_inner(admin, &sign).data;
    verify_ml_dsa(
        MlDsaParameterSet::MlDsa44,
        &public.data[1..],
        b"seed import",
        &[],
        &signature,
    )
    .unwrap();

    for (algorithm, seed) in [
        (Algorithm::MlDsa44, vec![0; 31]),
        (Algorithm::MlKem512, vec![0; 63]),
    ] {
        let request = put_asymmetric_key_request(74, 1, CapabilitySet::NONE, algorithm, &seed);
        assert_eq!(
            device.execute_inner(admin, &request),
            Frame::error(DeviceError::WrongLength)
        );
    }
}

#[test]
#[cfg(feature = "firmware-full")]
fn concrete_hybrid_kems_generate_import_operate_attest_and_persist() {
    use der::Decode;

    let config = DeviceConfig::default();
    let mut device = Device::factory_default(config.clone());
    let admin = device.session_authorization(1).unwrap();
    let capabilities = CapabilitySet::from_capabilities([
        Capability::EncapsulateHybridKem,
        Capability::DecapsulateHybridKem,
        // Deliberately grant the standalone capability too: algorithm
        // binding, not merely missing authorization, must reject cross-use.
        Capability::DecapsulateMlKem,
    ]);

    for (offset, algorithm, ciphertext_length, public_length, expected_oid) in [
        (
            0,
            Algorithm::HybridMlKem768P256,
            1_153,
            1_249,
            "1.3.6.1.4.1.41482.12.1",
        ),
        (
            1,
            Algorithm::HybridMlKem768X25519,
            1_120,
            1_216,
            "1.3.6.1.4.1.41482.12.2",
        ),
        (
            2,
            Algorithm::HybridMlKem1024P384,
            1_665,
            1_665,
            "1.3.6.1.4.1.41482.12.3",
        ),
    ] {
        let id = 80 + offset;
        let generate = generate_asymmetric_key_request(id, 1, capabilities, algorithm as u8);
        assert_eq!(
            device.execute_inner(admin, &generate).data,
            id.to_be_bytes()
        );
        let public = device.execute_inner(
            admin,
            &Frame::new(CommandCode::GetPublicKey as u8, id.to_be_bytes()).unwrap(),
        );
        assert_eq!(public.data[0], algorithm as u8);
        assert_eq!(public.data.len(), 1 + public_length);

        let encapsulate = Frame::new(
            CommandCode::EncapsulateHybridKem as u8,
            id.to_be_bytes().to_vec(),
        )
        .unwrap();
        let encapsulated = device.execute_inner(admin, &encapsulate);
        let (ciphertext, shared) = encapsulated.data.split_at(ciphertext_length);
        assert_eq!(shared.len(), 32);
        let decapsulate = Frame::new(
            CommandCode::DecapsulateHybridKem as u8,
            [id.to_be_bytes().as_slice(), ciphertext].concat(),
        )
        .unwrap();
        assert_eq!(device.execute_inner(admin, &decapsulate).data, shared);

        let cross_use = Frame::new(
            CommandCode::DecapsulateMlKem as u8,
            [id.to_be_bytes().as_slice(), ciphertext].concat(),
        )
        .unwrap();
        assert_eq!(
            device.execute_inner(admin, &cross_use),
            Frame::error(DeviceError::InvalidData)
        );

        let attestation = Frame::new(
            CommandCode::SignAttestationCertificate as u8,
            [id.to_be_bytes(), 0_u16.to_be_bytes()].concat(),
        )
        .unwrap();
        let certificate =
            Certificate::from_der(&device.execute_inner(admin, &attestation).data).unwrap();
        assert_eq!(
            certificate
                .tbs_certificate()
                .subject_public_key_info()
                .algorithm
                .oid,
            ObjectIdentifier::new_unwrap(expected_oid)
        );

        let state = device.persistent_state().unwrap();
        let mut restored = Device::from_persistent_state(config.clone(), &state).unwrap();
        assert_eq!(restored.execute_inner(admin, &decapsulate).data, shared);
    }

    let import = put_asymmetric_key_request(
        90,
        1,
        capabilities,
        Algorithm::HybridMlKem768X25519,
        &[0x42; 32],
    );
    assert_eq!(
        device.execute_inner(admin, &import).data,
        90_u16.to_be_bytes()
    );
    let malformed = put_asymmetric_key_request(
        91,
        1,
        capabilities,
        Algorithm::HybridMlKem768X25519,
        &[0x42; 31],
    );
    assert_eq!(
        device.execute_inner(admin, &malformed),
        Frame::error(DeviceError::WrongLength)
    );
}

#[test]
fn asymmetric_authentication_key_exposes_its_public_key() {
    let mut device = Device::factory_default(DeviceConfig::default());
    let admin = device.session_authorization(1).unwrap();
    let host_static = p256::SecretKey::from_slice(&[1; 32]).unwrap();
    let host_public = host_static.public_key().to_sec1_point(false);
    let raw_public = &host_public.as_bytes()[1..];
    let put = put_asymmetric_authentication_key_request(
        44,
        1,
        CapabilitySet::NONE,
        CapabilitySet::NONE,
        raw_public,
    );
    assert_eq!(device.execute_inner(admin, &put).data, 44_u16.to_be_bytes());

    let get_public = Frame::new(
        CommandCode::GetPublicKey as u8,
        [
            44_u16.to_be_bytes().as_slice(),
            &[ObjectType::AuthenticationKey as u8],
        ]
        .concat(),
    )
    .unwrap();
    let response = device.execute_inner(admin, &get_public);
    assert_eq!(response.command, CommandCode::GetPublicKey as u8 | 0x80);
    assert_eq!(response.data[0], AUTHENTICATION_ALGORITHM_EC_P256);
    assert_eq!(&response.data[1..], raw_public);
}

#[test]
fn rsa_generation_and_pkcs1_signing_use_the_official_wire_format() {
    let mut device = Device::factory_default(DeviceConfig::default());
    let admin = device.session_authorization(1).unwrap();
    let capabilities = CapabilitySet::from_capabilities([
        Capability::SignPkcs,
        Capability::SignPss,
        Capability::DecryptPkcs,
        Capability::DecryptOaep,
    ]);
    let generate = generate_asymmetric_key_request(43, 1, capabilities, Algorithm::Rsa2048 as u8);
    assert_eq!(
        device.execute_inner(admin, &generate).data,
        43_u16.to_be_bytes()
    );
    assert_eq!(
        device
            .object(ObjectKey {
                object_type: ObjectType::AsymmetricKey,
                id: 43,
            })
            .unwrap()
            .info
            .length,
        896
    );

    let get_public = Frame::new(CommandCode::GetPublicKey as u8, 43_u16.to_be_bytes()).unwrap();
    let public_response = device.execute_inner(admin, &get_public);
    assert_eq!(public_response.data[0], Algorithm::Rsa2048 as u8);
    assert_eq!(public_response.data.len(), 257);
    let public = SoftwarePublicKey::Rsa {
        modulus: public_response.data[1..].to_vec(),
        exponent: vec![1, 0, 1],
    };
    let digest =
        software_key_core::digest::HashAlgorithm::Sha256.digest(b"virtual YubiHSM RSA command");
    let sign = Frame::new(
        CommandCode::SignPkcs1 as u8,
        [43_u16.to_be_bytes().as_slice(), digest.as_slice()].concat(),
    )
    .unwrap();
    let signature = device.execute_inner(admin, &sign);
    assert_eq!(signature.data.len(), 256);
    public
        .verify_prehash(SignatureScheme::RsaPkcs1Sha256, &digest, &signature.data)
        .unwrap();

    // The official command infers SHA-1/SHA-2 from raw digest lengths.
    // Hashes with colliding lengths, such as SHA3-256, remain unambiguous
    // when the caller supplies the complete DigestInfo payload.
    let sha3_digest = RsaHashAlgorithm::Sha3_256.digest(b"encoded SHA3 DigestInfo");
    let sha3_digest_info =
        software_key_core::rsa_signing::digest_info(RsaHashAlgorithm::Sha3_256, &sha3_digest)
            .unwrap();
    let sign_encoded = Frame::new(
        CommandCode::SignPkcs1 as u8,
        [43_u16.to_be_bytes().as_slice(), sha3_digest_info.as_slice()].concat(),
    )
    .unwrap();
    let encoded_signature = device.execute_inner(admin, &sign_encoded).data;
    let rsa_public = RsaPublicKey::new(
        BoxedUint::from_be_slice_vartime(&public_response.data[1..]),
        BoxedUint::from(65_537_u32),
    )
    .unwrap();
    software_key_core::rsa_signing::rsa_verify_pkcs1v15_payload(
        &rsa_public,
        &sha3_digest_info,
        &encoded_signature,
    )
    .unwrap();

    let plaintext = b"RSA decryption command";
    let ciphertext = public.encrypt_rsa_pkcs1v15(plaintext).unwrap();
    let decrypt = Frame::new(
        CommandCode::DecryptPkcs1 as u8,
        [43_u16.to_be_bytes().as_slice(), ciphertext.as_slice()].concat(),
    )
    .unwrap();
    assert_eq!(device.execute_inner(admin, &decrypt).data, plaintext);

    let label_digest = RsaHashAlgorithm::Sha256.digest(b"OAEP label");
    let ciphertext = public
        .encrypt_rsa_oaep_digest(plaintext, &label_digest, RsaHashAlgorithm::Sha384)
        .unwrap();
    let decrypt = Frame::new(
        CommandCode::DecryptOaep as u8,
        [
            43_u16.to_be_bytes().as_slice(),
            &[Algorithm::Mgf1Sha384 as u8],
            ciphertext.as_slice(),
            label_digest.as_slice(),
        ]
        .concat(),
    )
    .unwrap();
    assert_eq!(device.execute_inner(admin, &decrypt).data, plaintext);
}

#[test]
fn rsa_creation_is_authorized_before_processing_private_material() {
    let mut device = Device::factory_default(DeviceConfig::default());
    let admin = device.session_authorization(1).unwrap();
    let restricted = SessionAuthorization {
        capabilities: CapabilitySet::NONE,
        ..admin
    };
    let before = device.persistent_state().unwrap();
    for command in [CommandCode::PutAsymmetricKey, CommandCode::PutWrapKey] {
        let mut data = 402u16.to_be_bytes().to_vec();
        data.resize(42, 0);
        data.extend_from_slice(&1u16.to_be_bytes());
        data.extend_from_slice(&CapabilitySet::NONE.to_bytes());
        data.push(Algorithm::Rsa2048 as u8);
        if command == CommandCode::PutWrapKey {
            data.extend_from_slice(&CapabilitySet::NONE.to_bytes());
        }
        // Both factors are composite but pass basic exponent reconstruction.
        data.extend_from_slice(&[0xff; 256]);
        let frame = Frame::new(command as u8, data).unwrap();
        assert_eq!(
            device.execute_inner(restricted, &frame),
            Frame::error(DeviceError::InsufficientPermissions)
        );
        assert_eq!(
            device.execute_inner(admin, &frame),
            Frame::error(DeviceError::InvalidData)
        );
        assert_eq!(device.persistent_state().unwrap(), before);
    }
    let malformed = wrapped_test_record(
        403,
        ObjectType::AsymmetricKey,
        Algorithm::Rsa2048,
        ObjectMaterial::Secret(vec![0xff; 256]),
    );
    assert_eq!(
        device.write_imported_object(malformed),
        Err(DeviceError::InvalidData)
    );
    assert_eq!(device.persistent_state().unwrap(), before);
}
