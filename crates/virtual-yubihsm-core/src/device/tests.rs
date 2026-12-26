mod asymmetric;
mod objects;
mod persistence;
mod sessions;
mod wrapping;

#[test]
#[cfg(feature = "firmware-full")]
fn composite_ml_dsa_generate_import_sign_attest_and_persist() {
    use software_key_core::composite_ml_dsa::{CompositeMlDsaPrivateKey, verify};
    let config = DeviceConfig::default();
    let mut device = Device::factory_default(config.clone());
    let admin = device.session_authorization(1).unwrap();
    let caps =
        CapabilitySet::from_capabilities([Capability::SignCompositeMlDsa, Capability::SignMlDsa]);
    for (index, algorithm) in [
        Algorithm::CompositeMlDsa44P256,
        Algorithm::CompositeMlDsa65P384,
        Algorithm::CompositeMlDsa87P384,
        Algorithm::CompositeMlDsa44Ed25519,
    ]
    .into_iter()
    .enumerate()
    {
        let suite = algorithm.composite_ml_dsa().unwrap();
        let id = 100 + index as u16;
        let generate = generate_asymmetric_key_request(id, 1, caps, algorithm as u8);
        assert_eq!(
            device.execute_inner(admin, &generate).data,
            id.to_be_bytes()
        );
        let public_request = Frame::new(CommandCode::GetPublicKey as u8, id.to_be_bytes()).unwrap();
        let public = device.execute_inner(admin, &public_request);
        assert_eq!(public.data.len(), 1 + suite.public_key_length());
        let digest = suite.prehash().digest(b"composite HSM lifecycle");
        let hash_id = if index == 0 { 1 } else { 3 };
        let mut payload = id.to_be_bytes().to_vec();
        payload.extend_from_slice(&[0, hash_id, 3]);
        payload.extend_from_slice(b"ctx");
        payload.extend_from_slice(&digest);
        let sign = Frame::new(CommandCode::SignCompositeMlDsa as u8, payload.clone()).unwrap();
        let signature = device.execute_inner(admin, &sign);
        assert_eq!(
            signature.command,
            CommandCode::SignCompositeMlDsa as u8 | 0x80
        );
        verify(
            suite,
            &public.data[1..],
            b"composite HSM lifecycle",
            b"ctx",
            &signature.data,
        )
        .unwrap();
        // A well-formed standalone request cannot sign with a composite key.
        let standalone = [id.to_be_bytes().as_slice(), &[0], &[0; 64]].concat();
        assert_eq!(
            device.execute_inner(
                admin,
                &Frame::new(CommandCode::SignMlDsa as u8, standalone).unwrap()
            ),
            Frame::error(DeviceError::InvalidData)
        );
        payload[3] = if hash_id == 1 { 8 } else { 10 };
        assert_eq!(
            device.execute_inner(
                admin,
                &Frame::new(CommandCode::SignCompositeMlDsa as u8, payload).unwrap()
            ),
            Frame::error(DeviceError::InvalidData)
        );
        let attestation = Frame::new(
            CommandCode::SignAttestationCertificate as u8,
            [id.to_be_bytes(), 0u16.to_be_bytes()].concat(),
        )
        .unwrap();
        let certificate =
            x509_cert::Certificate::from_der(&device.execute_inner(admin, &attestation).data)
                .unwrap();
        assert_eq!(
            certificate
                .tbs_certificate()
                .subject_public_key_info()
                .algorithm
                .oid,
            suite.oid()
        );
        let state = device.persistent_state().unwrap();
        let mut restored = Device::from_persistent_state(config.clone(), &state).unwrap();
        assert_eq!(restored.execute_inner(admin, &sign), signature);
        let key = CompositeMlDsaPrivateKey::generate(suite).unwrap();
        let import_id = id + 10;
        let import =
            put_asymmetric_key_request(import_id, 1, caps, algorithm, &key.serialized().unwrap());
        assert_eq!(
            restored.execute_inner(admin, &import).data,
            import_id.to_be_bytes()
        );
        let public = restored.execute_inner(
            admin,
            &Frame::new(CommandCode::GetPublicKey as u8, import_id.to_be_bytes()).unwrap(),
        );
        assert_eq!(&public.data[1..], key.public_key());
        let restricted =
            generate_asymmetric_key_request(id + 20, 1, CapabilitySet::NONE, algorithm as u8);
        assert_eq!(
            restored.execute_inner(admin, &restricted).data,
            (id + 20).to_be_bytes()
        );
        let mut denied = sign.clone();
        denied.data[..2].copy_from_slice(&(id + 20).to_be_bytes());
        assert_eq!(
            restored.execute_inner(admin, &denied),
            Frame::error(DeviceError::InsufficientPermissions)
        );
    }
}

use super::*;
use crate::secure_channel_crypto::{
    BLOCK_SIZE, cbc_decrypt, cbc_encrypt, cmac, encrypt_block, pad, scp03_kdf, unpad,
};
#[cfg(any(
    feature = "firmware-protected-derivation",
    feature = "firmware-full",
    feature = "test-firmware-prefixed-ecdh",
    feature = "test-firmware-session-objects"
))]
use p256::ecdh::diffie_hellman;
use p256::elliptic_curve::sec1::ToSec1Point;
use rsa::{BoxedUint, PublicKey as RsaPublicKey};
#[cfg(any(
    feature = "firmware-protected-derivation",
    feature = "firmware-full",
    feature = "test-firmware-session-objects"
))]
use software_key_core::counter_kdf::{CounterKdfField, IntegerFormat, LengthMethod};
use software_key_core::software_signing::EcCurve;

fn wrapped_test_record(
    id: u16,
    object_type: ObjectType,
    algorithm: Algorithm,
    material: ObjectMaterial,
) -> ObjectRecord {
    let mut record = ObjectRecord {
        info: ObjectInfo {
            capabilities: CapabilitySet::from_capabilities([
                Capability::ExportableUnderWrap,
                Capability::DeleteOpaque,
            ]),
            id,
            length: 0,
            domains: 0x8001,
            object_type,
            algorithm: algorithm as u8,
            sequence: 37,
            origin: 0x12,
            label: b"wrapped\0object".to_vec(),
            delegated_capabilities: CapabilitySet::from_capabilities([
                Capability::GetOpaque,
                Capability::SignEcdsa,
            ]),
        },
        material,
    };
    record.normalize_info_length().unwrap();
    record
}

fn put_opaque_request(id: u16, domains: u16, capabilities: CapabilitySet) -> Frame {
    put_opaque_request_with_payload(id, domains, capabilities, b"payload")
}

fn put_opaque_request_with_payload(
    id: u16,
    domains: u16,
    capabilities: CapabilitySet,
    payload: &[u8],
) -> Frame {
    let mut data = Vec::new();
    data.extend_from_slice(&id.to_be_bytes());
    data.extend_from_slice(b"state");
    data.resize(42, 0);
    data.extend_from_slice(&domains.to_be_bytes());
    data.extend_from_slice(&capabilities.to_bytes());
    data.push(OPAQUE_DATA_ALGORITHM);
    data.extend_from_slice(payload);
    Frame::new(CommandCode::PutOpaque as u8, data).unwrap()
}

fn put_authentication_key_request(
    id: u16,
    domains: u16,
    capabilities: CapabilitySet,
    delegated_capabilities: CapabilitySet,
    key: &[u8],
) -> Frame {
    let mut data = Vec::new();
    data.extend_from_slice(&id.to_be_bytes());
    data.extend_from_slice(b"session auth");
    data.resize(42, 0);
    data.extend_from_slice(&domains.to_be_bytes());
    data.extend_from_slice(&capabilities.to_bytes());
    data.push(AUTHENTICATION_ALGORITHM_AES128_YUBICO);
    data.extend_from_slice(&delegated_capabilities.to_bytes());
    data.extend_from_slice(key);
    Frame::new(CommandCode::PutAuthenticationKey as u8, data).unwrap()
}

fn put_asymmetric_authentication_key_request(
    id: u16,
    domains: u16,
    capabilities: CapabilitySet,
    delegated_capabilities: CapabilitySet,
    public_key: &[u8],
) -> Frame {
    let mut data = Vec::new();
    data.extend_from_slice(&id.to_be_bytes());
    data.extend_from_slice(b"asymmetric auth");
    data.resize(42, 0);
    data.extend_from_slice(&domains.to_be_bytes());
    data.extend_from_slice(&capabilities.to_bytes());
    data.push(AUTHENTICATION_ALGORITHM_EC_P256);
    data.extend_from_slice(&delegated_capabilities.to_bytes());
    data.extend_from_slice(public_key);
    Frame::new(CommandCode::PutAuthenticationKey as u8, data).unwrap()
}

#[cfg(any(
    feature = "firmware-protected-derivation",
    feature = "firmware-full",
    feature = "test-firmware-prefixed-ecdh"
))]
fn put_asymmetric_key_request(
    id: u16,
    domains: u16,
    capabilities: CapabilitySet,
    algorithm: Algorithm,
    private_key: &[u8],
) -> Frame {
    let mut data = Vec::new();
    data.extend_from_slice(&id.to_be_bytes());
    data.extend_from_slice(b"private key");
    data.resize(42, 0);
    data.extend_from_slice(&domains.to_be_bytes());
    data.extend_from_slice(&capabilities.to_bytes());
    data.push(algorithm as u8);
    data.extend_from_slice(private_key);
    Frame::new(CommandCode::PutAsymmetricKey as u8, data).unwrap()
}

fn generate_asymmetric_key_request(
    id: u16,
    domains: u16,
    capabilities: CapabilitySet,
    algorithm: u8,
) -> Frame {
    let mut data = Vec::new();
    data.extend_from_slice(&id.to_be_bytes());
    data.extend_from_slice(b"signing key");
    data.resize(42, 0);
    data.extend_from_slice(&domains.to_be_bytes());
    data.extend_from_slice(&capabilities.to_bytes());
    data.push(algorithm);
    Frame::new(CommandCode::GenerateAsymmetricKey as u8, data).unwrap()
}

fn put_symmetric_key_request(
    id: u16,
    domains: u16,
    capabilities: CapabilitySet,
    algorithm: Algorithm,
    key: &[u8],
) -> Frame {
    let mut data = Vec::new();
    data.extend_from_slice(&id.to_be_bytes());
    data.extend_from_slice(b"symmetric key");
    data.resize(42, 0);
    data.extend_from_slice(&domains.to_be_bytes());
    data.extend_from_slice(&capabilities.to_bytes());
    data.push(algorithm as u8);
    data.extend_from_slice(key);
    Frame::new(CommandCode::PutSymmetricKey as u8, data).unwrap()
}

#[cfg(any(
    feature = "firmware-protected-derivation",
    feature = "firmware-full",
    feature = "test-firmware-session-objects"
))]
fn session_derive_request(
    operation: u8,
    flags: u8,
    kind: SessionObjectKind,
    output_length: u16,
    tail: &[u8],
) -> Frame {
    let mut data = vec![operation, flags, kind as u8];
    data.extend_from_slice(&output_length.to_be_bytes());
    data.extend_from_slice(tail);
    Frame::new(CommandCode::SessionObject as u8, data).unwrap()
}

#[cfg(any(
    feature = "firmware-protected-derivation",
    feature = "firmware-full",
    feature = "test-firmware-session-objects"
))]
fn session_object_handle(response: &Frame) -> u64 {
    assert_eq!(response.command, CommandCode::SessionObject as u8 | 0x80);
    u64::from_be_bytes(response.data[..8].try_into().unwrap())
}

#[cfg(any(
    feature = "firmware-protected-derivation",
    feature = "firmware-full",
    feature = "test-firmware-session-objects"
))]
fn read_session_object(
    device: &mut Device,
    authorization: SessionAuthorization,
    objects: &mut SessionObjects,
    handle: u64,
) -> Frame {
    let mut data = vec![SessionObjectCommand::Read as u8];
    data.extend_from_slice(&handle.to_be_bytes());
    let request = Frame::new(CommandCode::SessionObject as u8, data).unwrap();
    device.execute_inner_with_session(authorization, &request, Some(objects))
}

#[test]
#[cfg(any(
    feature = "firmware-protected-derivation",
    feature = "firmware-full",
    feature = "test-firmware-session-objects"
))]
fn volatile_ecdh_objects_are_scoped_protected_and_right_truncated() {
    let mut device = Device::factory_default(DeviceConfig::default());
    let authorization = device.session_authorization(1).unwrap();
    let mut objects = SessionObjects::default();

    let generate = Frame::new(
        CommandCode::SessionObject as u8,
        vec![
            SessionObjectCommand::GenerateAsymmetricKey as u8,
            FLAG_DERIVE,
            Algorithm::EcP256 as u8,
        ],
    )
    .unwrap();
    let generated = device.execute_inner_with_session(authorization, &generate, Some(&mut objects));
    assert_eq!(generated.data.len(), 8 + 65);
    let private_handle = session_object_handle(&generated);
    let generated_public = p256::PublicKey::from_sec1_bytes(&generated.data[8..]).unwrap();

    let peer = p256::SecretKey::from_slice(&[0x42; 32]).unwrap();
    let peer_public = peer.public_key().to_sec1_point(false);
    let expected = diffie_hellman(peer.to_nonzero_scalar(), generated_public.as_affine());
    let expected = &expected.raw_secret_bytes()[16..];
    let mut tail = vec![0];
    tail.extend_from_slice(&private_handle.to_be_bytes());
    tail.extend_from_slice(&(peer_public.as_bytes().len() as u16).to_be_bytes());
    tail.extend_from_slice(peer_public.as_bytes());
    let derive = session_derive_request(
        SessionObjectCommand::DeriveEcdh as u8,
        FLAG_READABLE | FLAG_DERIVE,
        SessionObjectKind::GenericSecret,
        16,
        &tail,
    );
    let derived = device.execute_inner_with_session(authorization, &derive, Some(&mut objects));
    let secret_handle = session_object_handle(&derived);
    assert_eq!(
        read_session_object(&mut device, authorization, &mut objects, secret_handle).data,
        expected
    );

    let mut other_session = SessionObjects::default();
    assert_eq!(
        read_session_object(
            &mut device,
            authorization,
            &mut other_session,
            secret_handle,
        ),
        Frame::error(DeviceError::ObjectNotFound)
    );

    let protected = session_derive_request(
        SessionObjectCommand::ConcatenateData as u8,
        FLAG_DERIVE,
        SessionObjectKind::GenericSecret,
        16,
        &[secret_handle.to_be_bytes().as_slice(), b"ignored"].concat(),
    );
    let protected =
        device.execute_inner_with_session(authorization, &protected, Some(&mut objects));
    let protected_handle = session_object_handle(&protected);
    assert_eq!(objects.len(), 3);
    assert_eq!(
        read_session_object(&mut device, authorization, &mut objects, protected_handle,),
        Frame::error(DeviceError::InsufficientPermissions)
    );

    let delete = Frame::new(
        CommandCode::SessionObject as u8,
        [
            &[SessionObjectCommand::DeleteObject as u8],
            secret_handle.to_be_bytes().as_slice(),
        ]
        .concat(),
    )
    .unwrap();
    assert!(
        device
            .execute_inner_with_session(authorization, &delete, Some(&mut objects))
            .data
            .is_empty()
    );
    assert_eq!(
        read_session_object(&mut device, authorization, &mut objects, secret_handle),
        Frame::error(DeviceError::ObjectNotFound)
    );
    assert_eq!(objects.len(), 2);
}

#[test]
#[cfg(any(
    feature = "firmware-protected-derivation",
    feature = "firmware-full",
    feature = "test-firmware-session-objects"
))]
fn volatile_counter_kdf_and_cmac_verify_enforce_native_policy() {
    let mut device = Device::factory_default(DeviceConfig::default());
    let authorization = device.session_authorization(1).unwrap();
    let aes = [0x5a; 16];
    let capabilities = CapabilitySet::from_capabilities([Capability::EncryptEcb]);
    assert_eq!(
        device
            .execute_inner(
                authorization,
                &put_symmetric_key_request(40, 1, capabilities, Algorithm::Aes128, &aes),
            )
            .data,
        40_u16.to_be_bytes()
    );

    let mut tail = vec![2];
    tail.extend_from_slice(&40_u16.to_be_bytes());
    tail.push(3);
    tail.extend_from_slice(&[1, 8, 0]);
    tail.extend_from_slice(&[0, 0, 3]);
    tail.extend_from_slice(b"SCP");
    tail.extend_from_slice(&[2, 16, 0, 0]);
    let derive = session_derive_request(
        SessionObjectCommand::CounterKdf as u8,
        FLAG_READABLE | FLAG_VERIFY,
        SessionObjectKind::Aes,
        16,
        &tail,
    );
    let mut objects = SessionObjects::default();
    let response = device.execute_inner_with_session(authorization, &derive, Some(&mut objects));
    let handle = session_object_handle(&response);

    let fields = [
        CounterKdfField::Counter(IntegerFormat {
            width_bits: 8,
            little_endian: false,
        }),
        CounterKdfField::Bytes(b"SCP"),
        CounterKdfField::Length(
            IntegerFormat {
                width_bits: 16,
                little_endian: false,
            },
            LengthMethod::Key,
        ),
    ];
    let expected = cmac_counter_kdf(&aes, &fields, 16).unwrap();
    assert_eq!(
        read_session_object(&mut device, authorization, &mut objects, handle).data,
        expected.as_slice()
    );

    let message = b"receipt input";
    let signature = cmac(&expected, message).unwrap();
    let mut verify_data = handle.to_be_bytes().to_vec();
    verify_data.push(8);
    verify_data.extend_from_slice(&signature[..8]);
    verify_data.extend_from_slice(message);
    verify_data.insert(0, SessionObjectCommand::VerifyCmac as u8);
    let verify = Frame::new(CommandCode::SessionObject as u8, verify_data).unwrap();
    assert_eq!(
        device
            .execute_inner_with_session(authorization, &verify, Some(&mut objects))
            .data,
        [1]
    );

    let insufficient = SessionAuthorization {
        authentication_key_id: 2,
        capabilities: CapabilitySet::NONE,
        delegated_capabilities: CapabilitySet::NONE,
        domains: 1,
    };
    assert_eq!(
        device.execute_inner_with_session(insufficient, &derive, Some(&mut objects)),
        Frame::error(DeviceError::InsufficientPermissions)
    );
}
