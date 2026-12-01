use astra_crypto::{RecoveryId, RecoveryKey, SealingKey, SigningKey, SymmetricKey, sha256};
use astra_sync::{
    AccountCreateRequest, AccountCreateResponse, CommitWriteRequest, CommitWriteResponse,
    CommitsReadResponse, CounterDrift, HeadMovedError, HeadRef, HeadsResponse, HttpMethod, JTI_LEN,
    MAX_ENVELOPE_WIRE_LEN, MAX_INVITE_LEN, MAX_MAILBOX_BLOB_LEN, MAX_URL_LEN, MailboxCreateRequest,
    MailboxCreateResponse, MailboxKind, MailboxReadResponse, PAIRING_OFFLINE_SERVER,
    PROOF_CLOCK_WINDOW_SECS, PairingPayload, PairingQr, ReceiptVault, RecoveryProof,
    RegistryAppendRequest, RegistryAppendResponse, RegistryResponse, RequestProof,
    SealedPairingPayload, ServerInfo, ServerLimits, ServerReceipt, SignupMode,
    SnapshotPageResponse, SyncError, SyncErrorBody, SyncErrorCode, VaultHead, VaultPin, WireRecord,
    WireRecordState, cbor, check_proof_window, counter_drift, pairing_verification_code,
    validate_htu, validate_server_url,
};
use astra_vault::{AccountId, DeviceId, ID_LEN, ItemId, VaultId};

static_assertions::assert_not_impl_any!(PairingQr: std::fmt::Debug, std::fmt::Display);
static_assertions::assert_not_impl_any!(PairingPayload: std::fmt::Debug, std::fmt::Display, Clone);
static_assertions::assert_not_impl_any!(RecoveryProof: std::fmt::Debug, std::fmt::Display);

const SERVER: &str = "https://sync.scala.gg/astra";
const ACCOUNT: AccountId = AccountId([0x0a; ID_LEN]);
const DEVICE: DeviceId = DeviceId([0x44; ID_LEN]);
const VAULT_A: VaultId = VaultId([0xa0; ID_LEN]);
const VAULT_B: VaultId = VaultId([0xa3; ID_LEN]);
const ITEM_A: ItemId = ItemId([0x11; ID_LEN]);
const ITEM_B: ItemId = ItemId([0x22; ID_LEN]);

fn signing_key(byte: u8) -> SigningKey {
    SigningKey::from_seed(SymmetricKey::from_bytes([byte; 32]))
}

fn sealing_key(byte: u8) -> SealingKey {
    SealingKey::from_seed(&SymmetricKey::from_bytes([byte; 32])).unwrap()
}

fn sample_receipt(key: &SigningKey) -> ServerReceipt {
    ServerReceipt::sign(
        key,
        SERVER,
        ACCOUNT,
        DEVICE,
        [0x7c; JTI_LEN],
        1_700_000_000_000,
        (13, [0x93; 32]),
        vec![
            ReceiptVault {
                vault: VAULT_A,
                seq: 4,
                hash: [0x91; 32],
                counter: 2,
            },
            ReceiptVault {
                vault: VAULT_B,
                seq: 1,
                hash: [0x92; 32],
                counter: 7,
            },
        ],
    )
    .unwrap()
}

#[test]
fn server_url_and_htu_validation_rules() {
    for valid in [
        "https://sync.scala.gg",
        "https://sync.scala.gg/astra",
        "https://sync.scala.gg:8443/astra",
        "https://[2001:db8::1]/astra",
        "https://[2001:db8::1]:8443/astra",
    ] {
        validate_server_url(valid).unwrap();
        validate_htu(valid).unwrap();
    }

    for htu_only in [
        "https://sync.scala.gg/astra/v1/registry?after=5",
        "https://sync.scala.gg/astra/v1/vaults/aa/snapshot?page=abc&limit=100",
        "https://sync.scala.gg?after=0",
    ] {
        assert_eq!(
            validate_server_url(htu_only).err(),
            Some(SyncError::InvalidField)
        );
        validate_htu(htu_only).unwrap();
    }

    let oversized = format!("https://sync.scala.gg/{}", "a".repeat(MAX_URL_LEN));
    for bad in [
        "local",
        "offline",
        "http://sync.scala.gg/astra",
        "https://",
        "https:///path",
        "https://?after=1",
        "https://user@sync.scala.gg/astra",
        "https://user:pass@sync.scala.gg/astra?after=1",
        "https://sync.scala.gg/astra#frag",
        "https://sync.scala.gg/astra?x=1#frag",
        "https://sync.scala.gg/a b",
        "https://sync.scala.gg/a\tb",
        "https://sync.scala.gg/a\nb",
        "https://sync.scala.gg/a\x00b",
        "https://sync.scala.gg:/astra",
        "https://sync.scala.gg:0/astra",
        "https://sync.scala.gg:70000/astra",
        "https://sync.scala.gg:abc/astra",
        "https://:443/astra",
        "https://[2001:db8::1/astra",
        "https://[]/astra",
        "https://[2001:db8::1]bad/astra",
        "https://host]/astra",
        oversized.as_str(),
    ] {
        assert_eq!(
            validate_server_url(bad).err(),
            Some(SyncError::InvalidField),
            "{bad}"
        );
        assert_eq!(
            validate_htu(bad).err(),
            Some(SyncError::InvalidField),
            "{bad}"
        );
    }
}

#[test]
fn request_and_recovery_proofs_enforce_binding_window_and_base64url() {
    let key = signing_key(0x21);
    let other = signing_key(0x22);
    let url = "https://sync.scala.gg/astra/v1/registry?after=5";
    let body = b"";
    let iat = 1_700_000_000;
    let proof = RequestProof::sign(
        &key,
        HttpMethod::Get,
        url,
        iat,
        [0x55; JTI_LEN],
        body,
        ACCOUNT,
        DEVICE,
    )
    .unwrap();
    let header = proof.to_header();
    let parsed = RequestProof::from_header(&header).unwrap();
    assert_eq!(parsed, proof);
    parsed
        .verify(
            &key.verifying_key(),
            HttpMethod::Get,
            url,
            body,
            ACCOUNT,
            DEVICE,
            iat,
        )
        .unwrap();
    parsed
        .verify(
            &key.verifying_key(),
            HttpMethod::Get,
            url,
            body,
            ACCOUNT,
            DEVICE,
            iat + PROOF_CLOCK_WINDOW_SECS,
        )
        .unwrap();
    parsed
        .verify(
            &key.verifying_key(),
            HttpMethod::Get,
            url,
            body,
            ACCOUNT,
            DEVICE,
            iat - PROOF_CLOCK_WINDOW_SECS,
        )
        .unwrap();
    assert_eq!(
        parsed
            .verify(
                &key.verifying_key(),
                HttpMethod::Get,
                url,
                body,
                ACCOUNT,
                DEVICE,
                iat + PROOF_CLOCK_WINDOW_SECS + 1,
            )
            .err(),
        Some(SyncError::Expired)
    );
    assert_eq!(
        parsed
            .verify(
                &key.verifying_key(),
                HttpMethod::Get,
                url,
                body,
                ACCOUNT,
                DEVICE,
                iat - PROOF_CLOCK_WINDOW_SECS - 1,
            )
            .err(),
        Some(SyncError::Expired)
    );
    assert_eq!(
        parsed
            .verify(
                &other.verifying_key(),
                HttpMethod::Get,
                url,
                body,
                ACCOUNT,
                DEVICE,
                iat
            )
            .err(),
        Some(SyncError::Tampered)
    );
    assert_eq!(
        parsed
            .verify(
                &key.verifying_key(),
                HttpMethod::Post,
                url,
                body,
                ACCOUNT,
                DEVICE,
                iat
            )
            .err(),
        Some(SyncError::InvalidField)
    );
    assert_eq!(
        parsed
            .verify(
                &key.verifying_key(),
                HttpMethod::Get,
                "https://sync.scala.gg/astra/v1/registry?after=6",
                body,
                ACCOUNT,
                DEVICE,
                iat,
            )
            .err(),
        Some(SyncError::InvalidField)
    );
    assert_eq!(
        parsed
            .verify(
                &key.verifying_key(),
                HttpMethod::Get,
                url,
                b"x",
                ACCOUNT,
                DEVICE,
                iat
            )
            .err(),
        Some(SyncError::InvalidField)
    );
    assert_eq!(
        parsed
            .verify(
                &key.verifying_key(),
                HttpMethod::Get,
                url,
                body,
                AccountId([0x0b; ID_LEN]),
                DEVICE,
                iat,
            )
            .err(),
        Some(SyncError::InvalidField)
    );
    assert_eq!(
        parsed
            .verify(
                &key.verifying_key(),
                HttpMethod::Get,
                url,
                body,
                ACCOUNT,
                DeviceId([0x45; ID_LEN]),
                iat,
            )
            .err(),
        Some(SyncError::InvalidField)
    );

    let (body_b64, sig_b64) = header.split_once('.').unwrap();
    let padded = format!("{body_b64}.{sig_b64}==");
    assert_eq!(
        RequestProof::from_header(&padded).err(),
        Some(SyncError::Malformed)
    );
    let mut non_canonical_sig = sig_b64.as_bytes().to_vec();
    let alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let last = non_canonical_sig.last_mut().unwrap();
    let index = alphabet.iter().position(|ch| ch == last).unwrap();
    *last = alphabet[index ^ 1];
    let bad_trailing = format!(
        "{body_b64}.{}",
        std::str::from_utf8(&non_canonical_sig).unwrap()
    );
    assert_eq!(
        RequestProof::from_header(&bad_trailing).err(),
        Some(SyncError::Malformed)
    );
    assert_eq!(
        RequestProof::from_header(&format!("{header}.extra")).err(),
        Some(SyncError::Malformed)
    );
    assert_eq!(check_proof_window(100, 160), Ok(()));
    assert_eq!(check_proof_window(100, 161), Err(SyncError::Expired));

    let rk = RecoveryKey::from_key(SymmetricKey::from_bytes([0x61; 32]));
    let recovery_id = rk.recovery_id();
    let recovery_sign = rk.signing_key();
    let claim_url = "https://sync.scala.gg/astra/v1/recovery/claim";
    let rec = RecoveryProof::sign(
        &recovery_sign,
        HttpMethod::Post,
        claim_url,
        iat,
        [0x66; JTI_LEN],
        b"claim",
        recovery_id,
    )
    .unwrap();
    let rec_parsed = RecoveryProof::from_header(&rec.to_header()).unwrap();
    assert!(rec_parsed.recovery_id() == recovery_id);
    rec_parsed
        .verify(
            &recovery_sign.verifying_key(),
            HttpMethod::Post,
            claim_url,
            b"claim",
            recovery_id,
            iat,
        )
        .unwrap();
    assert_eq!(
        rec_parsed
            .verify(
                &recovery_sign.verifying_key(),
                HttpMethod::Post,
                claim_url,
                b"claim",
                RecoveryId::from_bytes([0x99; 32]),
                iat,
            )
            .err(),
        Some(SyncError::InvalidField)
    );
}

#[test]
fn server_receipt_is_reexported_and_verified() {
    let key = signing_key(0x71);
    let receipt = sample_receipt(&key);
    let decoded = ServerReceipt::from_cbor(&receipt.to_cbor()).unwrap();
    decoded
        .verify_for_pin(SERVER, &key.verifying_key(), ACCOUNT)
        .unwrap();
    assert_eq!(counter_drift(2, 2), None);
    assert_eq!(counter_drift(1, 2), Some(CounterDrift::RolledBack));
    assert_eq!(counter_drift(3, 2), Some(CounterDrift::Disputed));
}

#[test]
fn api_messages_round_trip_and_enforce_caps() {
    let receipt_key = signing_key(0x71);
    let receipt_bytes = sample_receipt(&receipt_key).to_cbor();

    let info = ServerInfo {
        versions: vec![1],
        signup_mode: SignupMode::Invite,
        connect_url: Some("https://portal.scala.gg/connect/astra".to_owned()),
        receipt_key: receipt_key.verifying_key(),
        limits: ServerLimits::default(),
    };
    assert_eq!(
        ServerInfo::from_cbor(&info.to_cbor().unwrap()).unwrap(),
        info
    );

    let create = AccountCreateRequest {
        entries: vec![vec![0xa1, 0x61, 0x61, 0x01]],
        invite: Some(vec![0xab; MAX_INVITE_LEN]),
    };
    assert_eq!(
        AccountCreateRequest::from_cbor(&create.to_cbor().unwrap()).unwrap(),
        create
    );
    assert_eq!(
        AccountCreateRequest {
            entries: vec![vec![1]],
            invite: Some(vec![]),
        }
        .to_cbor()
        .err(),
        Some(SyncError::InvalidField)
    );
    assert_eq!(
        AccountCreateRequest {
            entries: vec![vec![1]],
            invite: Some(vec![0xab; MAX_INVITE_LEN + 1]),
        }
        .to_cbor()
        .err(),
        Some(SyncError::TooLarge)
    );

    let create_resp = AccountCreateResponse {
        receipt: receipt_bytes.clone(),
    };
    let decoded_resp = AccountCreateResponse::from_cbor(&create_resp.to_cbor().unwrap()).unwrap();
    assert_eq!(decoded_resp, create_resp);
    decoded_resp
        .parsed_receipt()
        .unwrap()
        .verify_for_pin(SERVER, &receipt_key.verifying_key(), ACCOUNT)
        .unwrap();

    let reg_resp = RegistryResponse {
        entries: vec![vec![1, 2, 3]],
        receipt: Some(receipt_bytes.clone()),
    };
    assert_eq!(
        RegistryResponse::from_cbor(&reg_resp.to_cbor().unwrap()).unwrap(),
        reg_resp
    );

    let reg_append = RegistryAppendRequest {
        entries: vec![vec![1, 2, 3]],
    };
    assert_eq!(
        RegistryAppendRequest::from_cbor(&reg_append.to_cbor().unwrap()).unwrap(),
        reg_append
    );
    let reg_append_resp = RegistryAppendResponse {
        receipt: receipt_bytes.clone(),
    };
    assert_eq!(
        RegistryAppendResponse::from_cbor(&reg_append_resp.to_cbor().unwrap()).unwrap(),
        reg_append_resp
    );

    let heads = HeadsResponse {
        registry: HeadRef {
            seq: 13,
            hash: [0x93; 32],
        },
        vaults: vec![
            VaultHead {
                vault: VAULT_A,
                seq: 4,
                hash: [0x91; 32],
                counter: 2,
            },
            VaultHead {
                vault: VAULT_B,
                seq: 1,
                hash: [0x92; 32],
                counter: 7,
            },
        ],
        receipt: receipt_bytes.clone(),
    };
    assert_eq!(
        HeadsResponse::from_cbor(&heads.to_cbor().unwrap()).unwrap(),
        heads
    );

    let records = vec![
        WireRecord {
            item: ITEM_A,
            version: 2,
            state: WireRecordState::Live {
                envelope: vec![0xee; 256],
                wrapped_key: vec![0xdd; 64],
            },
        },
        WireRecord {
            item: ITEM_B,
            version: 3,
            state: WireRecordState::Deleted,
        },
    ];
    let commits_read = CommitsReadResponse {
        commits: vec![vec![0xaa, 0xbb]],
        records: records.clone(),
        receipt: Some(receipt_bytes.clone()),
    };
    assert_eq!(
        CommitsReadResponse::from_cbor(&commits_read.to_cbor().unwrap()).unwrap(),
        commits_read
    );

    let commit_write = CommitWriteRequest {
        commit: vec![0xcc, 0xdd],
        records: records.clone(),
        upload: None,
    };
    assert_eq!(
        CommitWriteRequest::from_cbor(&commit_write.to_cbor().unwrap()).unwrap(),
        commit_write
    );
    let commit_write_staged = CommitWriteRequest {
        commit: vec![0xcc, 0xdd],
        records: vec![],
        upload: Some([0x77; ID_LEN]),
    };
    assert_eq!(
        CommitWriteRequest::from_cbor(&commit_write_staged.to_cbor().unwrap()).unwrap(),
        commit_write_staged
    );
    assert_eq!(
        CommitWriteRequest {
            commit: vec![0xcc],
            records: records.clone(),
            upload: Some([0x77; ID_LEN]),
        }
        .to_cbor()
        .err(),
        Some(SyncError::InvalidField)
    );
    assert_eq!(
        CommitWriteRequest {
            commit: vec![0xcc],
            records: vec![WireRecord {
                item: ITEM_A,
                version: 1,
                state: WireRecordState::Live {
                    envelope: vec![0xee; MAX_ENVELOPE_WIRE_LEN + 1],
                    wrapped_key: vec![0xdd; 64],
                },
            }],
            upload: None,
        }
        .to_cbor()
        .err(),
        Some(SyncError::TooLarge)
    );

    let commit_write_resp = CommitWriteResponse {
        receipt: receipt_bytes.clone(),
    };
    assert_eq!(
        CommitWriteResponse::from_cbor(&commit_write_resp.to_cbor().unwrap()).unwrap(),
        commit_write_resp
    );

    let moved = HeadMovedError {
        seq: 9,
        hash: [0x55; 32],
    };
    assert_eq!(HeadMovedError::from_cbor(&moved.to_cbor()).unwrap(), moved);

    let snap = SnapshotPageResponse {
        commit: vec![0x01, 0x02],
        records,
        next_page: Some("cursor-001".to_owned()),
        receipt: receipt_bytes,
    };
    assert_eq!(
        SnapshotPageResponse::from_cbor(&snap.to_cbor().unwrap()).unwrap(),
        snap
    );

    let mb_pair = MailboxCreateRequest {
        kind: MailboxKind::Pairing {
            id: [0x12; ID_LEN],
            read_secret_hash: sha256(b"secret"),
        },
        blob: vec![0xaa; 128],
    };
    assert_eq!(
        MailboxCreateRequest::from_cbor(&mb_pair.to_cbor().unwrap()).unwrap(),
        mb_pair
    );
    let mb_rot = MailboxCreateRequest {
        kind: MailboxKind::Rotation { device: DEVICE },
        blob: vec![0xbb; MAX_MAILBOX_BLOB_LEN],
    };
    assert_eq!(
        MailboxCreateRequest::from_cbor(&mb_rot.to_cbor().unwrap()).unwrap(),
        mb_rot
    );
    assert_eq!(
        MailboxCreateRequest {
            kind: MailboxKind::Rotation { device: DEVICE },
            blob: vec![0xbb; MAX_MAILBOX_BLOB_LEN + 1],
        }
        .to_cbor()
        .err(),
        Some(SyncError::TooLarge)
    );
    let mb_resp = MailboxCreateResponse {
        id: [0x12; ID_LEN],
        expires_at: Some(1_700_000_600_000),
    };
    assert_eq!(
        MailboxCreateResponse::from_cbor(&mb_resp.to_cbor()).unwrap(),
        mb_resp
    );
    let mb_read = MailboxReadResponse {
        blob: vec![0xfe; 48],
    };
    assert_eq!(
        MailboxReadResponse::from_cbor(&mb_read.to_cbor().unwrap()).unwrap(),
        mb_read
    );

    let err_body = SyncErrorBody {
        error: SyncErrorCode::AccountGone,
        head: None,
        retry_after: None,
    };
    assert_eq!(
        SyncErrorBody::from_cbor(&err_body.to_cbor().unwrap()).unwrap(),
        err_body
    );
    let err_rate = SyncErrorBody {
        error: SyncErrorCode::RateLimited,
        head: None,
        retry_after: Some(30),
    };
    assert_eq!(
        SyncErrorBody::from_cbor(&err_rate.to_cbor().unwrap()).unwrap(),
        err_rate
    );
}

#[test]
fn pairing_qr_code_and_hpke_seal_round_trip_and_bind_transcript() {
    let dek = sealing_key(0x41);
    let other_dek = sealing_key(0x42);
    let dsk = signing_key(0x43);
    let receipt_key = signing_key(0x71);
    let qr = PairingQr::new(
        [0x88; ID_LEN],
        [0x99; 32],
        dek.public_key(),
        dsk.verifying_key(),
        SERVER.to_owned(),
        1_700_000_600_000,
    )
    .unwrap();
    let encoded_qr = qr.to_cbor().unwrap();
    let decoded_qr = PairingQr::from_cbor(encoded_qr.as_slice()).unwrap();
    assert!(decoded_qr == qr);
    assert_eq!(decoded_qr.read_secret_hash(), sha256(&[0x99; 32]));

    let code = pairing_verification_code(&qr).unwrap();
    assert!(code.as_u32() < 1_000_000);
    assert_eq!(code.formatted().len(), 7);
    assert_eq!(code.to_string(), code.formatted());

    let offline = PairingQr::new(
        [0x88; ID_LEN],
        [0x99; 32],
        dek.public_key(),
        dsk.verifying_key(),
        PAIRING_OFFLINE_SERVER.to_owned(),
        1_700_000_600_000,
    )
    .unwrap();
    assert_ne!(
        pairing_verification_code(&offline).unwrap(),
        pairing_verification_code(&qr).unwrap()
    );

    let payload = PairingPayload::new(
        [0x55; 32],
        2,
        ACCOUNT,
        HeadRef {
            seq: 13,
            hash: [0x93; 32],
        },
        vec![VaultPin {
            vault: VAULT_A,
            seq: 4,
            hash: [0x91; 32],
        }],
        vec![sample_receipt(&receipt_key).to_cbor()],
    )
    .unwrap();
    let sealed = SealedPairingPayload::seal(&qr, &payload).unwrap();
    let raw_sealed = sealed.to_cbor();
    let parsed_sealed = SealedPairingPayload::from_cbor(&raw_sealed).unwrap();
    let opened = parsed_sealed.open(&dek, &qr).unwrap();
    assert_eq!(opened.user_key_bytes(), &[0x55; 32]);
    assert_eq!(opened.epoch(), 2);
    assert_eq!(opened.account(), ACCOUNT);
    assert_eq!(opened.vaults().len(), 1);
    assert_eq!(opened.receipts().len(), 1);

    assert_eq!(
        parsed_sealed.open(&other_dek, &qr).err(),
        Some(SyncError::Tampered)
    );
    assert_eq!(
        parsed_sealed.open(&dek, &offline).err(),
        Some(SyncError::Tampered)
    );
    let mut tampered = parsed_sealed.clone();
    tampered.ciphertext[0] ^= 1;
    assert_eq!(tampered.open(&dek, &qr).err(), Some(SyncError::Tampered));

    let different_id_qr = PairingQr::new(
        [0x89; ID_LEN],
        [0x99; 32],
        dek.public_key(),
        dsk.verifying_key(),
        SERVER.to_owned(),
        1_700_000_600_000,
    )
    .unwrap();
    assert_eq!(
        parsed_sealed.open(&dek, &different_id_qr).err(),
        Some(SyncError::InvalidField)
    );

    assert_eq!(
        cbor::validate_canonical(&[0xa1, 0x61, 0x61, 0x01], 64),
        Ok(())
    );
}
