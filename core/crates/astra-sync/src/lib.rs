pub mod api;
pub mod cbor;
mod client;
mod connect;
mod error;
pub mod pairing;
mod pairing_session;
pub mod proof;
mod rotation;
pub mod url;

pub use api::{
    AccountCreateRequest, AccountCreateResponse, AccountLinkOutcome, AccountLinkRequest,
    AccountLinkResponse, AccountLinkStatusResponse, CommitWriteRequest, CommitWriteResponse,
    CommitsReadResponse, DEFAULT_STORAGE_QUOTA_BYTES, DeviceLabelRequest, DeviceSeen,
    DevicesResponse, HeadRef, HeadsResponse, MAX_ACCOUNT_LINK_REQUEST_LEN, MAX_COMMIT_BATCH,
    MAX_COMMIT_REQUEST_LEN, MAX_DEVICES_PER_ACCOUNT, MAX_ENVELOPE_WIRE_LEN, MAX_INVITE_LEN,
    MAX_MAILBOX_BLOB_LEN, MAX_PAGE_TOKEN_LEN, MAX_PAIRING_CHALLENGE_LEN, MAX_PAIRING_REVEAL_LEN,
    MAX_RECORDS_PER_VAULT, MAX_REGISTRY_BATCH_ENTRIES, MAX_VAULTS_PER_ACCOUNT, MAX_VERSIONS_LEN,
    MAX_WRAPPED_KEY_WIRE_LEN, MailboxCreateRequest, MailboxCreateResponse, MailboxKind,
    MailboxReadResponse, PairingRevealRequest, RegistryAppendRequest, RegistryAppendResponse,
    RegistryResponse, ServerInfo, ServerLimits, SignupMode, SnapshotPageResponse, SyncErrorBody,
    SyncErrorCode, UploadChunkRequest, UploadCreateResponse, VaultHead, VaultPin, WIRE_VERSION,
    WireRecord, WireRecordState,
};
pub use astra_vault::{
    CounterDrift, Hash, JTI_LEN, MAX_RECEIPT_LEN, RECEIPT_LABEL, Receipt, ReceiptVault,
    ServerReceipt, counter_drift,
};
pub use client::{
    Client, ClientRequest, DeleteAccountError, DeleteAccountOutcome, Pull, PushOutcome,
    RequestStamp, VaultPush, parse_delete_account_response,
};
pub use connect::{
    ConnectError, ConnectFlow, ConnectSession, MAX_CONNECT_TOKEN_LEN, MAX_GATEWAY_RESPONSE_LEN,
    SCALA_CLOUD_CONNECT_URL, SCALA_CLOUD_ENROL_TOKEN_URL, SCALA_CLOUD_LINK_TOKEN_URL,
    SCALA_CLOUD_SYNC_ADDRESS, SCALA_CLOUD_SYNC_URL, sync_address, sync_identity,
};
pub use error::SyncError;
pub use pairing::{
    MAX_PAIRING_PAYLOAD_LEN, MAX_PAIRING_QR_LEN, MAX_PAIRING_RECEIPTS, PAIRING_BLOB_INFO,
    PAIRING_CHALLENGE_ID_LABEL, PAIRING_COMMIT_LABEL, PAIRING_DEK_HASH_LABEL, PAIRING_ID_LEN,
    PAIRING_OFFLINE_SERVER, PAIRING_TRANSCRIPT_LABEL, PAIRING_VERSION, PAIRING_VERSION_XWING,
    PairingPayload, PairingQr, READ_SECRET_LEN, SealedPairingPayload, VerificationCode,
    pairing_aad, pairing_commitment, pairing_dek_hash, pairing_transcript_hash,
    pairing_verification_code,
};
pub use pairing_session::{
    PAIRING_TTL_MS, PairingAppend, PairingBootstrap, PairingMailbox, PairingOffer, PairingRead,
    PairingScan, PendingPairing, VerifiedPairing,
};
pub use proof::{
    HttpMethod, MAX_PROOF_HEADER_LEN, PROOF_CLOCK_WINDOW_SECS, PROOF_VERSION, RECOVERY_PROOF_LABEL,
    REQUEST_PROOF_LABEL, RecoveryProof, RequestProof, check_proof_window,
};
pub use rotation::{APPEND_VAULT_HEADS_LABEL, append_vault_heads_digest};
pub use url::{MAX_URL_LEN, validate_htu, validate_server_url};
