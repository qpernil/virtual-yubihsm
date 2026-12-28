use crate::{DeviceError, Result};
use software_key_core::{
    software_key_agreement::MontgomeryCurve,
    software_signing::{EcCurve, EdwardsCurve, KeyKind},
};

wire_enum! {
    /// Algorithm identifiers from the YubiHSM 2 protocol.
    ///
    /// The published registry ends at `AesKwp`. The following values are
    /// project-supported virtual extensions.
    #[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
    pub enum Algorithm {
        RsaPkcs1Sha1 = 1,
        RsaPkcs1Sha256 = 2,
        RsaPkcs1Sha384 = 3,
        RsaPkcs1Sha512 = 4,
        RsaPssSha1 = 5,
        RsaPssSha256 = 6,
        RsaPssSha384 = 7,
        RsaPssSha512 = 8,
        Rsa2048 = 9,
        Rsa3072 = 10,
        Rsa4096 = 11,
        EcP256 = 12,
        EcP384 = 13,
        EcP521 = 14,
        EcK256 = 15,
        EcBrainpoolP256 = 16,
        EcBrainpoolP384 = 17,
        EcBrainpoolP512 = 18,
        HmacSha1 = 19,
        HmacSha256 = 20,
        HmacSha384 = 21,
        HmacSha512 = 22,
        EcdsaSha1 = 23,
        Ecdh = 24,
        RsaOaepSha1 = 25,
        RsaOaepSha256 = 26,
        RsaOaepSha384 = 27,
        RsaOaepSha512 = 28,
        Aes128CcmWrap = 29,
        OpaqueData = 30,
        OpaqueX509Certificate = 31,
        Mgf1Sha1 = 32,
        Mgf1Sha256 = 33,
        Mgf1Sha384 = 34,
        Mgf1Sha512 = 35,
        TemplateSsh = 36,
        Aes128YubicoOtp = 37,
        Aes128YubicoAuthentication = 38,
        Aes192YubicoOtp = 39,
        Aes256YubicoOtp = 40,
        Aes192CcmWrap = 41,
        Aes256CcmWrap = 42,
        EcdsaSha256 = 43,
        EcdsaSha384 = 44,
        EcdsaSha512 = 45,
        Ed25519 = 46,
        EcP224 = 47,
        RsaPkcs1Decrypt = 48,
        EcP256YubicoAuthentication = 49,
        Aes128 = 50,
        Aes192 = 51,
        Aes256 = 52,
        AesEcb = 53,
        AesCbc = 54,
        AesKwp = 55,
        X25519 = 56,
        X448 = 57,
        Ed448 = 58,
        MlDsa44 = 59,
        MlDsa65 = 60,
        MlDsa87 = 61,
        MlKem512 = 62,
        MlKem768 = 63,
        MlKem1024 = 64,
        HybridMlKem768P256 = 65,
        HybridMlKem768X25519 = 66,
        HybridMlKem1024P384 = 67,
        CompositeMlDsa44P256 = 68,
        CompositeMlDsa65P384 = 69,
        CompositeMlDsa87P384 = 70,
        CompositeMlDsa44Ed25519 = 71,
    }
}

impl Algorithm {
    pub const OFFICIAL: [Self; Self::AesKwp as usize] = {
        let mut entries = [Self::RsaPkcs1Sha1; Self::AesKwp as usize];
        let mut i = 0;
        while i < entries.len() {
            entries[i] = Self::from_byte((i + 1) as u8).unwrap();
            i += 1;
        }
        entries
    };

    /// Whether the compiled firmware profile exposes this algorithm.
    pub const fn supported_by_firmware(self) -> bool {
        match self {
            Self::X25519 | Self::X448 | Self::Ed448 => {
                crate::FirmwareProfile::compiled().extended_curves()
            }
            _ if self.ml_dsa().is_some()
                || self.ml_kem().is_some()
                || self.composite_ml_dsa().is_some()
                || self.hybrid_kem().is_some() =>
            {
                crate::FirmwareProfile::compiled().post_quantum()
            }
            _ => true,
        }
    }

    pub const fn ml_dsa(self) -> Option<software_key_core::post_quantum::MlDsaParameterSet> {
        use software_key_core::post_quantum::MlDsaParameterSet::*;
        match self {
            Self::MlDsa44 => Some(MlDsa44),
            Self::MlDsa65 => Some(MlDsa65),
            Self::MlDsa87 => Some(MlDsa87),
            _ => None,
        }
    }

    pub const fn ml_kem(self) -> Option<software_key_core::post_quantum::MlKemParameterSet> {
        use software_key_core::post_quantum::MlKemParameterSet::*;
        match self {
            Self::MlKem512 => Some(MlKem512),
            Self::MlKem768 => Some(MlKem768),
            Self::MlKem1024 => Some(MlKem1024),
            _ => None,
        }
    }

    pub const fn composite_ml_dsa(
        self,
    ) -> Option<software_key_core::composite_ml_dsa::CompositeMlDsaConstruction> {
        use software_key_core::composite_ml_dsa::CompositeMlDsaConstruction::*;
        match self {
            Self::CompositeMlDsa44P256 => Some(MlDsa44P256),
            Self::CompositeMlDsa65P384 => Some(MlDsa65P384),
            Self::CompositeMlDsa87P384 => Some(MlDsa87P384),
            Self::CompositeMlDsa44Ed25519 => Some(MlDsa44Ed25519),
            _ => None,
        }
    }

    pub const fn hybrid_kem(self) -> Option<software_key_core::hybrid_kem::HybridKemConstruction> {
        use software_key_core::hybrid_kem::HybridKemConstruction::*;
        match self {
            Self::HybridMlKem768P256 => Some(MlKem768P256),
            Self::HybridMlKem768X25519 => Some(MlKem768X25519),
            Self::HybridMlKem1024P384 => Some(MlKem1024P384),
            _ => None,
        }
    }

    pub(crate) const fn signing_key_kind(self) -> Result<KeyKind> {
        if let Some(parameters) = self.ml_dsa() {
            return Ok(KeyKind::MlDsa(parameters));
        }
        Ok(match self {
            Self::EcP224 => KeyKind::Ec(EcCurve::P224),
            Self::EcP256 => KeyKind::Ec(EcCurve::P256),
            Self::EcP384 => KeyKind::Ec(EcCurve::P384),
            Self::EcP521 => KeyKind::Ec(EcCurve::P521),
            Self::EcK256 => KeyKind::Ec(EcCurve::Secp256k1),
            Self::EcBrainpoolP256 => KeyKind::Ec(EcCurve::BrainpoolP256),
            Self::EcBrainpoolP384 => KeyKind::Ec(EcCurve::BrainpoolP384),
            Self::EcBrainpoolP512 => KeyKind::Ec(EcCurve::BrainpoolP512),
            Self::Ed25519 => KeyKind::Edwards(EdwardsCurve::Ed25519),
            Self::Ed448 => KeyKind::Edwards(EdwardsCurve::Ed448),
            Self::Rsa2048 => KeyKind::Rsa { modulus_bits: 2048 },
            Self::Rsa3072 => KeyKind::Rsa { modulus_bits: 3072 },
            Self::Rsa4096 => KeyKind::Rsa { modulus_bits: 4096 },
            _ => return Err(DeviceError::InvalidData),
        })
    }

    pub(crate) const fn montgomery_curve(self) -> Option<MontgomeryCurve> {
        match self {
            Self::X25519 => Some(MontgomeryCurve::X25519),
            Self::X448 => Some(MontgomeryCurve::X448),
            _ => None,
        }
    }

    pub const fn is_rsa_key(self) -> bool {
        matches!(self.signing_key_kind(), Ok(KeyKind::Rsa { .. }))
    }

    pub const fn is_weierstrass_key(self) -> bool {
        matches!(self.signing_key_kind(), Ok(KeyKind::Ec(_)))
    }

    /// Logical private material length, independent of expanded PQ encodings.
    pub const fn asymmetric_key_length(self) -> Option<usize> {
        if let Ok(kind) = self.signing_key_kind() {
            return Some(signing_key_length(kind));
        }
        if let Some(suite) = self.composite_ml_dsa() {
            return Some(suite.private_key_length());
        }
        if let Some(curve) = self.montgomery_curve() {
            return Some(montgomery_key_length(curve));
        }
        if self.ml_kem().is_some() {
            Some(64)
        } else if self.hybrid_kem().is_some() {
            Some(32)
        } else {
            None
        }
    }

    /// Object size reported by a physical YubiHSM through `GetObjectInfo`.
    /// This is metadata only and must not be used as a key or wire length.
    pub const fn asymmetric_object_length(self) -> Option<usize> {
        match self {
            Self::Rsa2048 => Some(896),
            Self::Rsa3072 => Some(1_344),
            Self::Rsa4096 => Some(1_792),
            Self::X25519 => Some(64),
            Self::X448 => Some(112),
            Self::Ed25519 => Some(128),
            Self::Ed448 => Some(228),
            _ => match self.signing_key_kind() {
                Ok(KeyKind::Ec(curve)) => Some(3 * curve.field_bytes()),
                _ => self.asymmetric_key_length(),
            },
        }
    }

    /// Object size reported by a physical YubiHSM through `GetObjectInfo`.
    pub const fn hmac_object_length(self) -> Option<usize> {
        match self {
            Self::HmacSha1 | Self::HmacSha256 => Some(128),
            Self::HmacSha384 | Self::HmacSha512 => Some(256),
            _ => None,
        }
    }

    pub const fn aes_key_length(self) -> Option<usize> {
        match self {
            Self::Aes128 | Self::Aes128CcmWrap | Self::Aes128YubicoOtp => Some(16),
            Self::Aes192 | Self::Aes192CcmWrap | Self::Aes192YubicoOtp => Some(24),
            Self::Aes256 | Self::Aes256CcmWrap | Self::Aes256YubicoOtp => Some(32),
            _ => None,
        }
    }
}

pub(crate) const fn montgomery_key_length(curve: MontgomeryCurve) -> usize {
    match curve {
        MontgomeryCurve::X25519 => 32,
        MontgomeryCurve::X448 => 56,
    }
}

pub(crate) const fn signing_key_length(kind: KeyKind) -> usize {
    match kind {
        KeyKind::Ec(curve) => curve.field_bytes(),
        KeyKind::Edwards(curve) => curve.private_key_length(),
        KeyKind::Rsa { modulus_bits } => modulus_bits / 8,
        KeyKind::MlDsa(_) => 32,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn published_registry_is_contiguous_before_x25519() {
        assert_eq!(Algorithm::OFFICIAL.len(), 55);
        for (index, algorithm) in Algorithm::OFFICIAL.into_iter().enumerate() {
            assert_eq!(algorithm as usize, index + 1);
            assert_eq!(Algorithm::from_byte(algorithm as u8), Some(algorithm));
        }
        assert_eq!(Algorithm::X25519 as u8, 56);
        assert_eq!(Algorithm::from_byte(56), Some(Algorithm::X25519));
        assert_eq!(Algorithm::from_byte(57), Some(Algorithm::X448));
        assert_eq!(Algorithm::from_byte(58), Some(Algorithm::Ed448));
        assert_eq!(Algorithm::from_byte(59), Some(Algorithm::MlDsa44));
        assert_eq!(Algorithm::from_byte(60), Some(Algorithm::MlDsa65));
        assert_eq!(Algorithm::from_byte(64), Some(Algorithm::MlKem1024));
        assert_eq!(
            Algorithm::from_byte(65),
            Some(Algorithm::HybridMlKem768P256)
        );
        assert_eq!(
            Algorithm::from_byte(67),
            Some(Algorithm::HybridMlKem1024P384)
        );
        assert_eq!(
            Algorithm::from_byte(68),
            Some(Algorithm::CompositeMlDsa44P256)
        );
        assert_eq!(
            Algorithm::from_byte(70),
            Some(Algorithm::CompositeMlDsa87P384)
        );
        assert_eq!(
            Algorithm::from_byte(71),
            Some(Algorithm::CompositeMlDsa44Ed25519)
        );
        assert_eq!(Algorithm::from_byte(72), None);
    }

    #[test]
    fn asymmetric_wire_material_and_internal_object_sizes_are_distinct() {
        for (algorithm, material_length, object_length) in [
            (Algorithm::Rsa2048, 256, 896),
            (Algorithm::Rsa3072, 384, 1_344),
            (Algorithm::Rsa4096, 512, 1_792),
            (Algorithm::EcP224, 28, 84),
            (Algorithm::EcP256, 32, 96),
            (Algorithm::EcP384, 48, 144),
            (Algorithm::EcP521, 66, 198),
            (Algorithm::EcBrainpoolP512, 64, 192),
            (Algorithm::Ed25519, 32, 128),
            (Algorithm::X25519, 32, 64),
            (Algorithm::X448, 56, 112),
            (Algorithm::Ed448, 57, 228),
        ] {
            assert_eq!(algorithm.asymmetric_key_length(), Some(material_length));
            assert_eq!(algorithm.asymmetric_object_length(), Some(object_length));
        }
    }
}
