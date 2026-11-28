mod envelope;

pub use envelope::{
    AAD_LABEL, Envelope, EnvelopeError, FORMAT_VERSION, ID_LEN, ItemId, KeyId, MAX_ENVELOPE_LEN,
    RecordContext, VaultId,
};
