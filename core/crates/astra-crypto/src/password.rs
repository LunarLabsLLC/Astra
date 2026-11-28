#[cfg(feature = "argon2-libsodium")]
compile_error!(
    "the libsodium Argon2id backend is not implemented; ADR 0002 keeps it as a gated fallback"
);

#[cfg(not(any(feature = "argon2-rustcrypto", feature = "argon2-libsodium")))]
compile_error!("select an Argon2id backend: enable the argon2-rustcrypto feature");

use crate::{CryptoError, KEY_LEN, SymmetricKey};

pub const SALT_LEN: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Argon2Profile {
    Standard,
    Constrained,
}

impl Argon2Profile {
    pub const fn memory_kib(self) -> u32 {
        match self {
            Self::Standard => 64 * 1024,
            Self::Constrained => 19 * 1024,
        }
    }

    pub const fn iterations(self) -> u32 {
        match self {
            Self::Standard => 3,
            Self::Constrained => 2,
        }
    }

    pub const fn parallelism(self) -> u32 {
        match self {
            Self::Standard => 4,
            Self::Constrained => 1,
        }
    }
}

#[cfg(feature = "argon2-rustcrypto")]
pub fn derive_password_key(
    password: &[u8],
    salt: &[u8; SALT_LEN],
    profile: Argon2Profile,
) -> Result<SymmetricKey, CryptoError> {
    use argon2::{Algorithm, Argon2, Params, Version};

    let params = Params::new(
        profile.memory_kib(),
        profile.iterations(),
        profile.parallelism(),
        Some(KEY_LEN),
    )
    .map_err(|_| CryptoError::PasswordKdf)?;
    let mut key = SymmetricKey::zeroed();
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(password, salt, key.expose_mut())
        .map_err(|_| CryptoError::PasswordKdf)?;
    Ok(key)
}

#[cfg(all(test, feature = "argon2-rustcrypto"))]
mod tests {
    use super::*;
    use argon2::{Algorithm, Argon2, AssociatedData, ParamsBuilder, Version};

    #[derive(serde::Deserialize)]
    struct Vectors {
        rfc9106: Rfc9106,
        profiles: Vec<ProfileCase>,
    }

    #[derive(serde::Deserialize)]
    struct Rfc9106 {
        memory_kib: u32,
        iterations: u32,
        parallelism: u32,
        password_hex: String,
        salt_hex: String,
        secret_hex: String,
        associated_data_hex: String,
        tag_hex: String,
    }

    #[derive(serde::Deserialize)]
    struct ProfileCase {
        profile: String,
        memory_kib: u32,
        iterations: u32,
        parallelism: u32,
        password_hex: String,
        salt_hex: String,
        key_hex: String,
    }

    fn vectors() -> Vectors {
        serde_json::from_str(include_str!(
            "../../../../spec/vectors/crypto/argon2id.json"
        ))
        .unwrap()
    }

    fn bytes(hex_text: &str) -> Vec<u8> {
        hex::decode(hex_text).unwrap()
    }

    #[test]
    fn library_matches_rfc9106_argon2id_vector() {
        let vector = vectors().rfc9106;
        let associated_data = bytes(&vector.associated_data_hex);
        let params = ParamsBuilder::new()
            .m_cost(vector.memory_kib)
            .t_cost(vector.iterations)
            .p_cost(vector.parallelism)
            .output_len(32)
            .data(AssociatedData::new(&associated_data).unwrap())
            .build()
            .unwrap();
        let secret = bytes(&vector.secret_hex);
        let mut tag = [0u8; 32];
        Argon2::new_with_secret(&secret, Algorithm::Argon2id, Version::V0x13, params)
            .unwrap()
            .hash_password_into(
                &bytes(&vector.password_hex),
                &bytes(&vector.salt_hex),
                &mut tag,
            )
            .unwrap();
        assert_eq!(hex::encode(tag), vector.tag_hex);
    }

    #[test]
    fn profiles_match_adr_0002_and_the_shared_vectors() {
        let cases = vectors().profiles;
        assert_eq!(cases.len(), 2);
        for case in cases {
            let profile = match case.profile.as_str() {
                "standard" => Argon2Profile::Standard,
                "constrained" => Argon2Profile::Constrained,
                other => panic!("unknown profile {other}"),
            };
            assert_eq!(profile.memory_kib(), case.memory_kib);
            assert_eq!(profile.iterations(), case.iterations);
            assert_eq!(profile.parallelism(), case.parallelism);
            let salt: [u8; SALT_LEN] = bytes(&case.salt_hex).try_into().unwrap();
            let mut key = derive_password_key(&bytes(&case.password_hex), &salt, profile).unwrap();
            assert_eq!(
                hex::encode(key.expose_mut()),
                case.key_hex,
                "{}",
                case.profile
            );
        }
    }
}
