use astra_import::{Candidate, Format, SkipReason, Skipped, Warning};
use astra_otp::{Algorithm, OtpKind, OtpUri};
use astra_vault::{AddOutcome, EntryEdit, Match, VaultId, classify};
use zeroize::Zeroizing;

use super::{existing, hex, item, vault};
use crate::{AstraError, AstraStore, EntryKind, ExistingEntry, OtpAlgorithm, SecretBytes};

pub(super) struct PendingImport {
    ticket: String,
    vault: VaultId,
    entries: Vec<Option<OtpUri>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum ImportFormat {
    BitwardenJson,
    BitwardenPasswordProtectedJson,
    BitwardenCsv,
    BitwardenAuthenticatorJson,
    BitwardenAuthenticatorCsv,
    ProtonAuthenticatorJson,
    ProtonAuthenticatorEncryptedJson,
    ProtonPassZip,
    ProtonPassJson,
    ProtonPassCsv,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum ImportWarning {
    HotpCounterMayBeBehind,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum ImportMatch {
    New,
    Duplicate { existing: ExistingEntry },
    DuplicateInFile { index: u32 },
    PossibleSeedSwap { existing: Vec<ExistingEntry> },
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct ImportCandidate {
    pub index: u32,
    pub issuer: Option<String>,
    pub label: String,
    pub source_name: Option<String>,
    pub kind: EntryKind,
    pub algorithm: OtpAlgorithm,
    pub digits: u8,
    pub warnings: Vec<ImportWarning>,
    pub matched: ImportMatch,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum ImportSkipReason {
    SteamUnsupported,
    InvalidOtp,
    MissingName,
    InTrash,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct ImportSkipped {
    pub source_name: Option<String>,
    pub reason: ImportSkipReason,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct ImportPreview {
    pub ticket: String,
    pub vault_id: String,
    pub format: ImportFormat,
    pub candidates: Vec<ImportCandidate>,
    pub skipped: Vec<ImportSkipped>,
    pub without_otp: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Record)]
pub struct ImportSummary {
    pub added: u32,
    pub duplicates: u32,
}

#[uniffi::export]
impl AstraStore {
    pub fn preview_import(
        &self,
        vault_id: String,
        file: Vec<u8>,
        password: Option<SecretBytes>,
    ) -> Result<ImportPreview, AstraError> {
        let file = Zeroizing::new(file);
        let target = vault(&vault_id)?;
        self.with(|session| {
            session.pending_import = None;
            session.store.vault(target).ok_or(AstraError::NotFound)?;
            Ok(())
        })?;
        let import = astra_import::parse(&file, password.as_ref().map(SecretBytes::bytes))?;
        let ticket = hex(&astra_crypto::random_bytes::<16>()?);
        self.with(|session| {
            let mut candidates = Vec::with_capacity(import.candidates.len());
            for (index, candidate) in import.candidates.iter().enumerate() {
                let found = session.store.match_entry(target, &candidate.otp)?;
                let matched = match (found, in_file(&import.candidates[..index], &candidate.otp)) {
                    (Some(AddOutcome::Duplicate(found)), _) => ImportMatch::Duplicate {
                        existing: existing(found),
                    },
                    (_, Some(first)) => ImportMatch::DuplicateInFile { index: first },
                    (Some(AddOutcome::PossibleSeedSwap(found)), None) => {
                        ImportMatch::PossibleSeedSwap {
                            existing: found.into_iter().map(existing).collect(),
                        }
                    }
                    _ => ImportMatch::New,
                };
                candidates.push(view(index, candidate, matched));
            }
            session.pending_import = Some(PendingImport {
                ticket: ticket.clone(),
                vault: target,
                entries: import
                    .candidates
                    .into_iter()
                    .map(|candidate| Some(candidate.otp))
                    .collect(),
            });
            Ok(ImportPreview {
                ticket,
                vault_id,
                format: format(import.format),
                candidates,
                skipped: import.skipped.iter().map(skipped).collect(),
                without_otp: import.without_otp,
            })
        })
    }

    pub fn apply_import(
        &self,
        ticket: String,
        selected: Vec<u32>,
        folder_id: Option<String>,
    ) -> Result<ImportSummary, AstraError> {
        self.with(|session| {
            let folder = folder_id.as_deref().map(item).transpose()?;
            let Some(mut pending) = session
                .pending_import
                .take_if(|pending| pending.ticket == ticket)
            else {
                return Err(AstraError::NoPendingImport);
            };
            if selected
                .iter()
                .any(|&index| index as usize >= pending.entries.len())
            {
                session.pending_import = Some(pending);
                return Err(AstraError::InvalidInput);
            }
            if let Some(folder) = folder {
                let exists = session
                    .store
                    .folders(pending.vault)?
                    .iter()
                    .any(|(id, _)| *id == folder);
                if !exists {
                    session.pending_import = Some(pending);
                    return Err(AstraError::NotFound);
                }
            }
            let mut summary = ImportSummary {
                added: 0,
                duplicates: 0,
            };
            for index in selected {
                let Some(otp) = pending.entries[index as usize].take() else {
                    continue;
                };
                match session.store.add_entry(pending.vault, otp, true)? {
                    AddOutcome::Added(entry_id) => {
                        if folder.is_some() {
                            session.store.edit_entry(
                                pending.vault,
                                entry_id,
                                EntryEdit::Folder(folder),
                            )?;
                        }
                        summary.added += 1;
                    }
                    AddOutcome::Duplicate(_) | AddOutcome::PossibleSeedSwap(_) => {
                        summary.duplicates += 1;
                    }
                }
            }
            Ok(summary)
        })
    }
}

fn in_file(earlier: &[Candidate], otp: &OtpUri) -> Option<u32> {
    earlier
        .iter()
        .position(|candidate| classify(&candidate.otp, otp) == Match::Duplicate)
        .map(|index| index as u32)
}

fn view(index: usize, candidate: &Candidate, matched: ImportMatch) -> ImportCandidate {
    let otp = &candidate.otp;
    ImportCandidate {
        index: index as u32,
        issuer: otp.issuer().map(str::to_owned),
        label: otp.account().to_owned(),
        source_name: candidate.source_name.clone(),
        kind: match otp.kind() {
            OtpKind::Totp { period } => EntryKind::Totp {
                period_seconds: period.seconds(),
            },
            OtpKind::Hotp { counter } => EntryKind::Hotp { counter },
        },
        algorithm: match otp.algorithm() {
            Algorithm::Sha1 => OtpAlgorithm::Sha1,
            Algorithm::Sha256 => OtpAlgorithm::Sha256,
            Algorithm::Sha512 => OtpAlgorithm::Sha512,
        },
        digits: otp.digits().get(),
        warnings: candidate
            .warnings
            .iter()
            .map(|warning| match warning {
                Warning::HotpCounterMayBeBehind => ImportWarning::HotpCounterMayBeBehind,
            })
            .collect(),
        matched,
    }
}

fn skipped(skipped: &Skipped) -> ImportSkipped {
    ImportSkipped {
        source_name: skipped.source_name.clone(),
        reason: match skipped.reason {
            SkipReason::SteamUnsupported => ImportSkipReason::SteamUnsupported,
            SkipReason::InvalidOtp(_) => ImportSkipReason::InvalidOtp,
            SkipReason::MissingName => ImportSkipReason::MissingName,
            SkipReason::InTrash => ImportSkipReason::InTrash,
        },
    }
}

fn format(format: Format) -> ImportFormat {
    match format {
        Format::BitwardenJson => ImportFormat::BitwardenJson,
        Format::BitwardenPasswordProtectedJson => ImportFormat::BitwardenPasswordProtectedJson,
        Format::BitwardenCsv => ImportFormat::BitwardenCsv,
        Format::BitwardenAuthenticatorJson => ImportFormat::BitwardenAuthenticatorJson,
        Format::BitwardenAuthenticatorCsv => ImportFormat::BitwardenAuthenticatorCsv,
        Format::ProtonAuthenticatorJson => ImportFormat::ProtonAuthenticatorJson,
        Format::ProtonAuthenticatorEncryptedJson => ImportFormat::ProtonAuthenticatorEncryptedJson,
        Format::ProtonPassZip => ImportFormat::ProtonPassZip,
        Format::ProtonPassJson => ImportFormat::ProtonPassJson,
        Format::ProtonPassCsv => ImportFormat::ProtonPassCsv,
    }
}
