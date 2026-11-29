use astra_crypto::{CryptoError, NONCE_LEN, Nonce, Plaintext, Purpose, SubKey, Suite, TAG_LEN};
use ciborium::Value;

pub const FORMAT_VERSION: u64 = 1;
pub const ID_LEN: usize = 16;
pub const MAX_ENVELOPE_LEN: usize = 1024 * 1024;
pub const AAD_LABEL: &[u8] = b"astra/v1/record";

const KEY_V: &str = "v";
const KEY_SUITE: &str = "suite";
const KEY_KID: &str = "kid";
const KEY_NONCE: &str = "nonce";
const KEY_CT: &str = "ct";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct KeyId(pub [u8; ID_LEN]);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct VaultId(pub [u8; ID_LEN]);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ItemId(pub [u8; ID_LEN]);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecordContext {
    pub vault_id: VaultId,
    pub item_id: ItemId,
    pub item_version: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum EnvelopeError {
    #[error("envelope exceeds the size limit")]
    TooLarge,
    #[error("envelope is not valid CBOR")]
    Malformed,
    #[error("envelope is not in deterministic CBOR encoding")]
    NonCanonical,
    #[error("unsupported envelope format version")]
    UnsupportedVersion,
    #[error("unsupported cryptographic suite")]
    UnsupportedSuite,
    #[error("the key is not a record key")]
    WrongPurpose,
    #[error(transparent)]
    Crypto(#[from] CryptoError),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Envelope {
    suite: Suite,
    kid: KeyId,
    nonce: Nonce,
    ciphertext: Vec<u8>,
}

impl Envelope {
    pub fn seal(
        key: &SubKey,
        kid: KeyId,
        context: &RecordContext,
        plaintext: &[u8],
    ) -> Result<Self, EnvelopeError> {
        Self::seal_with_nonce(key, kid, context, Nonce::generate()?, plaintext)
    }

    pub(crate) fn seal_with_nonce(
        key: &SubKey,
        kid: KeyId,
        context: &RecordContext,
        nonce: Nonce,
        plaintext: &[u8],
    ) -> Result<Self, EnvelopeError> {
        require_record_key(key)?;
        if plaintext.len() > MAX_ENVELOPE_LEN {
            return Err(EnvelopeError::TooLarge);
        }
        let suite = Suite::One;
        let ciphertext = astra_crypto::encrypt(key, &nonce, &aad(suite, &kid, context), plaintext)?;
        let envelope = Self {
            suite,
            kid,
            nonce,
            ciphertext,
        };
        if envelope.to_cbor().len() > MAX_ENVELOPE_LEN {
            return Err(EnvelopeError::TooLarge);
        }
        Ok(envelope)
    }

    pub fn open(&self, key: &SubKey, context: &RecordContext) -> Result<Plaintext, EnvelopeError> {
        require_record_key(key)?;
        Ok(astra_crypto::decrypt(
            key,
            &self.nonce,
            &aad(self.suite, &self.kid, context),
            &self.ciphertext,
        )?)
    }

    pub fn suite(&self) -> Suite {
        self.suite
    }

    pub fn kid(&self) -> &KeyId {
        &self.kid
    }

    pub fn to_cbor(&self) -> Vec<u8> {
        encode(&Value::Map(vec![
            entry(KEY_V, Value::Integer(FORMAT_VERSION.into())),
            entry(KEY_CT, Value::Bytes(self.ciphertext.clone())),
            entry(KEY_KID, Value::Bytes(self.kid.0.to_vec())),
            entry(KEY_NONCE, Value::Bytes(self.nonce.as_bytes().to_vec())),
            entry(KEY_SUITE, Value::Integer(self.suite.id().into())),
        ]))
    }

    pub fn from_cbor(bytes: &[u8]) -> Result<Self, EnvelopeError> {
        if bytes.len() > MAX_ENVELOPE_LEN {
            return Err(EnvelopeError::TooLarge);
        }
        let value: Value = ciborium::from_reader(bytes).map_err(|_| EnvelopeError::Malformed)?;
        let Value::Map(entries) = value else {
            return Err(EnvelopeError::Malformed);
        };
        let field = |name: &str| {
            entries
                .iter()
                .find(|(key, _)| key.as_text() == Some(name))
                .map(|(_, value)| value)
        };
        if unsigned(field(KEY_V))? != FORMAT_VERSION {
            return Err(EnvelopeError::UnsupportedVersion);
        }
        let suite =
            Suite::from_id(unsigned(field(KEY_SUITE))?).ok_or(EnvelopeError::UnsupportedSuite)?;
        let kid = KeyId(fixed(field(KEY_KID))?);
        let nonce = Nonce::from_bytes(fixed::<NONCE_LEN>(field(KEY_NONCE))?);
        let ciphertext = field(KEY_CT)
            .and_then(Value::as_bytes)
            .filter(|ct| ct.len() >= TAG_LEN)
            .ok_or(EnvelopeError::Malformed)?
            .clone();
        let envelope = Self {
            suite,
            kid,
            nonce,
            ciphertext,
        };
        if envelope.to_cbor() != bytes {
            return Err(EnvelopeError::NonCanonical);
        }
        Ok(envelope)
    }
}

fn require_record_key(key: &SubKey) -> Result<(), EnvelopeError> {
    if key.purpose() == Purpose::Item {
        Ok(())
    } else {
        Err(EnvelopeError::WrongPurpose)
    }
}

fn aad(suite: Suite, kid: &KeyId, context: &RecordContext) -> Vec<u8> {
    let header = encode(&Value::Map(vec![
        entry(KEY_V, Value::Integer(FORMAT_VERSION.into())),
        entry(KEY_KID, Value::Bytes(kid.0.to_vec())),
        entry(KEY_SUITE, Value::Integer(suite.id().into())),
    ]));
    let mut aad = Vec::with_capacity(AAD_LABEL.len() + 2 * ID_LEN + 8 + header.len());
    aad.extend_from_slice(AAD_LABEL);
    aad.extend_from_slice(&context.vault_id.0);
    aad.extend_from_slice(&context.item_id.0);
    aad.extend_from_slice(&context.item_version.to_be_bytes());
    aad.extend_from_slice(&header);
    aad
}

fn entry(key: &str, value: Value) -> (Value, Value) {
    (Value::Text(key.to_owned()), value)
}

fn encode(value: &Value) -> Vec<u8> {
    let mut bytes = Vec::new();
    ciborium::into_writer(value, &mut bytes).expect("writing CBOR into a Vec cannot fail");
    bytes
}

fn unsigned(value: Option<&Value>) -> Result<u64, EnvelopeError> {
    value
        .and_then(Value::as_integer)
        .and_then(|integer| u64::try_from(integer).ok())
        .ok_or(EnvelopeError::Malformed)
}

fn fixed<const N: usize>(value: Option<&Value>) -> Result<[u8; N], EnvelopeError> {
    value
        .and_then(Value::as_bytes)
        .and_then(|bytes| <[u8; N]>::try_from(bytes.as_slice()).ok())
        .ok_or(EnvelopeError::Malformed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use astra_crypto::{Purpose, SymmetricKey};

    #[derive(serde::Deserialize)]
    struct Vectors {
        item_key_hex: String,
        kid_hex: String,
        nonce_hex: String,
        context: Context,
        plaintext_hex: String,
        aad_hex: String,
        envelope_hex: String,
        decode_failures: Vec<DecodeFailure>,
        open_failures: Vec<OpenFailure>,
    }

    #[derive(serde::Deserialize)]
    struct Context {
        vault_id_hex: String,
        item_id_hex: String,
        item_version: u64,
    }

    #[derive(serde::Deserialize)]
    struct DecodeFailure {
        name: String,
        envelope_hex: String,
        error: String,
    }

    #[derive(serde::Deserialize)]
    struct OpenFailure {
        name: String,
        envelope_hex: String,
        context: Context,
    }

    fn vectors() -> Vectors {
        serde_json::from_str(include_str!(
            "../../../../spec/vectors/vault/envelope-suite1.json"
        ))
        .unwrap()
    }

    fn array<const N: usize>(hex_text: &str) -> [u8; N] {
        hex::decode(hex_text).unwrap().try_into().unwrap()
    }

    fn context(context: &Context) -> RecordContext {
        RecordContext {
            vault_id: VaultId(array(&context.vault_id_hex)),
            item_id: ItemId(array(&context.item_id_hex)),
            item_version: context.item_version,
        }
    }

    fn record_key(vectors: &Vectors) -> SubKey {
        SymmetricKey::from_bytes(array(&vectors.item_key_hex)).derive(Purpose::Item)
    }

    fn error_name(error: EnvelopeError) -> &'static str {
        match error {
            EnvelopeError::TooLarge => "too_large",
            EnvelopeError::Malformed => "malformed",
            EnvelopeError::NonCanonical => "non_canonical",
            EnvelopeError::UnsupportedVersion => "unsupported_version",
            EnvelopeError::UnsupportedSuite => "unsupported_suite",
            EnvelopeError::WrongPurpose => "wrong_purpose",
            EnvelopeError::Crypto(_) => "crypto",
        }
    }

    #[test]
    fn sealing_matches_the_shared_vector() {
        let vectors = vectors();
        let kid = KeyId(array(&vectors.kid_hex));
        let context = context(&vectors.context);
        assert_eq!(
            hex::encode(aad(Suite::One, &kid, &context)),
            vectors.aad_hex
        );
        let envelope = Envelope::seal_with_nonce(
            &record_key(&vectors),
            kid,
            &context,
            Nonce::from_bytes(array(&vectors.nonce_hex)),
            &hex::decode(&vectors.plaintext_hex).unwrap(),
        )
        .unwrap();
        assert_eq!(hex::encode(envelope.to_cbor()), vectors.envelope_hex);
    }

    #[test]
    fn opening_the_shared_vector_returns_the_plaintext() {
        let vectors = vectors();
        let envelope = Envelope::from_cbor(&hex::decode(&vectors.envelope_hex).unwrap()).unwrap();
        assert_eq!(envelope.suite(), Suite::One);
        assert_eq!(envelope.kid(), &KeyId(array(&vectors.kid_hex)));
        let plaintext = envelope
            .open(&record_key(&vectors), &context(&vectors.context))
            .unwrap();
        assert_eq!(hex::encode(plaintext.as_bytes()), vectors.plaintext_hex);
    }

    #[test]
    fn decode_failures_are_rejected_with_the_expected_error() {
        let vectors = vectors();
        assert!(!vectors.decode_failures.is_empty());
        for case in &vectors.decode_failures {
            let error = Envelope::from_cbor(&hex::decode(&case.envelope_hex).unwrap())
                .err()
                .unwrap_or_else(|| panic!("accepted {}", case.name));
            assert_eq!(error_name(error), case.error, "{}", case.name);
        }
    }

    #[test]
    fn open_failures_are_rejected() {
        let vectors = vectors();
        assert!(!vectors.open_failures.is_empty());
        for case in &vectors.open_failures {
            let envelope = Envelope::from_cbor(&hex::decode(&case.envelope_hex).unwrap()).unwrap();
            assert_eq!(
                envelope
                    .open(&record_key(&vectors), &context(&case.context))
                    .err(),
                Some(EnvelopeError::Crypto(CryptoError::Decrypt)),
                "{}",
                case.name
            );
        }
    }

    #[test]
    fn oversized_input_is_rejected_before_parsing() {
        assert_eq!(
            Envelope::from_cbor(&vec![0u8; MAX_ENVELOPE_LEN + 1]).err(),
            Some(EnvelopeError::TooLarge)
        );
    }

    #[test]
    fn sealing_accepts_exactly_the_size_limit_and_nothing_larger() {
        let key = SymmetricKey::generate().unwrap().derive(Purpose::Item);
        let context = RecordContext {
            vault_id: VaultId([1; ID_LEN]),
            item_id: ItemId([2; ID_LEN]),
            item_version: 1,
        };
        let kid = KeyId([3; ID_LEN]);
        let probe = 1 << 16;
        let overhead = Envelope::seal(&key, kid, &context, &vec![0; probe])
            .unwrap()
            .to_cbor()
            .len()
            - probe;
        let largest = vec![0x5a; MAX_ENVELOPE_LEN - overhead];
        let envelope = Envelope::seal(&key, kid, &context, &largest).unwrap();
        let bytes = envelope.to_cbor();
        assert_eq!(bytes.len(), MAX_ENVELOPE_LEN);
        let decoded = Envelope::from_cbor(&bytes).unwrap();
        assert_eq!(
            decoded.open(&key, &context).unwrap().as_bytes(),
            largest.as_slice()
        );
        assert_eq!(
            Envelope::seal(&key, kid, &context, &vec![0; largest.len() + 1]).err(),
            Some(EnvelopeError::TooLarge)
        );
        assert_eq!(
            Envelope::seal(&key, kid, &context, &vec![0; MAX_ENVELOPE_LEN + 1]).err(),
            Some(EnvelopeError::TooLarge)
        );
    }

    #[test]
    fn only_item_keys_seal_or_open_records() {
        let root = SymmetricKey::generate().unwrap();
        let context = RecordContext {
            vault_id: VaultId([1; ID_LEN]),
            item_id: ItemId([2; ID_LEN]),
            item_version: 1,
        };
        let kid = KeyId([3; ID_LEN]);
        let sealed = Envelope::seal(&root.derive(Purpose::Item), kid, &context, b"record").unwrap();
        for purpose in Purpose::ALL
            .into_iter()
            .filter(|purpose| *purpose != Purpose::Item)
        {
            let key = root.derive(purpose);
            assert_eq!(
                Envelope::seal(&key, kid, &context, b"record").err(),
                Some(EnvelopeError::WrongPurpose),
                "{purpose:?}"
            );
            assert_eq!(
                sealed.open(&key, &context).err(),
                Some(EnvelopeError::WrongPurpose),
                "{purpose:?}"
            );
        }
    }

    #[test]
    fn sealed_envelopes_round_trip_with_fresh_nonces() {
        let key = SymmetricKey::generate().unwrap().derive(Purpose::Item);
        let context = RecordContext {
            vault_id: VaultId([1; ID_LEN]),
            item_id: ItemId([2; ID_LEN]),
            item_version: 1,
        };
        let first = Envelope::seal(&key, KeyId([3; ID_LEN]), &context, b"payload").unwrap();
        let second = Envelope::seal(&key, KeyId([3; ID_LEN]), &context, b"payload").unwrap();
        assert_ne!(first.to_cbor(), second.to_cbor());
        let decoded = Envelope::from_cbor(&first.to_cbor()).unwrap();
        assert_eq!(decoded, first);
        assert_eq!(decoded.open(&key, &context).unwrap().as_bytes(), b"payload");
    }
}
