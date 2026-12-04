use serde::{Deserialize, Serialize};
use serde_bytes::ByteArray;

use crate::cbor::{decode_canonical, encode};
use crate::hlc::{Hlc, WireHlc};
use crate::model::entry::{MAX_RECORD_LEN, is_valid_display_text};
use crate::{ID_LEN, ItemId, VaultError};

const FOLDER_TYPE: &str = "folder";

#[derive(Clone, PartialEq, Eq)]
pub struct Folder {
    name: String,
    parent: Option<ItemId>,
    order: u64,
    clocks: [Option<Hlc>; 3],
}

impl Folder {
    pub fn new(name: String, parent: Option<ItemId>, order: u64) -> Result<Self, VaultError> {
        if is_valid_display_text(&name) {
            Ok(Self {
                name,
                parent,
                order,
                clocks: [None; 3],
            })
        } else {
            Err(VaultError::InvalidField)
        }
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn parent(&self) -> Option<ItemId> {
        self.parent
    }

    pub fn order(&self) -> u64 {
        self.order
    }

    pub(crate) fn set_name(&mut self, name: String) -> Result<(), VaultError> {
        if !is_valid_display_text(&name) {
            return Err(VaultError::InvalidField);
        }
        if self.name != name {
            self.name = name;
            self.clocks[0] = None;
        }
        Ok(())
    }

    pub(crate) fn set_parent(&mut self, parent: Option<ItemId>) {
        if self.parent != parent {
            self.parent = parent;
            self.clocks[1] = None;
        }
    }

    pub(crate) fn set_order(&mut self, order: u64) {
        if self.order != order {
            self.order = order;
            self.clocks[2] = None;
        }
    }

    pub(crate) fn clocks(&self) -> Option<[Hlc; 3]> {
        let [name, parent, order] = self.clocks;
        Some([name?, parent?, order?])
    }

    pub(crate) fn set_clocks(&mut self, clocks: [Hlc; 3]) {
        self.clocks = clocks.map(Some);
    }

    pub(crate) fn prepare_write(&mut self, enabled: bool, hlc: Hlc) {
        self.clocks = self
            .clocks
            .map(|clock| enabled.then_some(clock.unwrap_or(hlc)));
    }

    pub(crate) fn same_fields(&self, other: &Self) -> bool {
        self.name == other.name && self.parent == other.parent && self.order == other.order
    }

    pub(crate) fn to_cbor(&self) -> Vec<u8> {
        encode(&WireFolder {
            name: self.name.clone(),
            kind: FOLDER_TYPE.to_owned(),
            order: self.order,
            parent: self.parent.map(|parent| ByteArray::new(parent.0)),
            clocks: self.clocks().map(|clocks| clocks.map(Hlc::wire)),
        })
    }

    pub(crate) fn from_cbor(bytes: &[u8]) -> Result<Self, VaultError> {
        let wire: WireFolder = decode_canonical(bytes, MAX_RECORD_LEN)?;
        if wire.kind != FOLDER_TYPE {
            return Err(VaultError::InvalidField);
        }
        let mut folder = Self::new(
            wire.name,
            wire.parent.map(|parent| ItemId(parent.into_array())),
            wire.order,
        )?;
        if let Some([name, parent, order]) = wire.clocks {
            folder.set_clocks([
                Hlc::from_wire(name)?,
                Hlc::from_wire(parent)?,
                Hlc::from_wire(order)?,
            ]);
        }
        Ok(folder)
    }
}

#[derive(Serialize, Deserialize)]
struct WireFolder {
    name: String,
    #[serde(rename = "type")]
    kind: String,
    order: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    parent: Option<ByteArray<ID_LEN>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    clocks: Option<[WireHlc; 3]>,
}

#[derive(Deserialize)]
struct RecordType {
    #[serde(rename = "type")]
    kind: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RecordKind {
    Entry,
    Folder,
}

pub(crate) fn record_kind(bytes: &[u8]) -> Result<RecordKind, VaultError> {
    let record: RecordType = crate::cbor::decode_prefix(bytes, MAX_RECORD_LEN)?;
    match record.kind.as_str() {
        FOLDER_TYPE => Ok(RecordKind::Folder),
        "totp" | "hotp" => Ok(RecordKind::Entry),
        _ => Err(VaultError::InvalidField),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ciborium::Value;

    #[test]
    fn both_folder_encodings_round_trip_and_reject_unknown_fields() {
        let mut folder = Folder::new("Work".to_owned(), Some(ItemId([1; ID_LEN])), 5).unwrap();
        let legacy = hex::decode(concat!(
            "a4646e616d6564576f726b647479706566666f6c646572656f7264657205",
            "66706172656e745001010101010101010101010101010101"
        ))
        .unwrap();
        assert_eq!(folder.to_cbor(), legacy);
        let clocks = [10, 20, 30].map(|ms| Hlc::at(ms, crate::DeviceId([2; ID_LEN])));
        folder.set_clocks(clocks);
        for (bytes, expected_clocks) in [(legacy, None), (folder.to_cbor(), Some(clocks))] {
            let decoded = Folder::from_cbor(&bytes).unwrap();
            assert!(decoded.same_fields(&folder));
            assert_eq!(decoded.clocks(), expected_clocks);
            assert_eq!(decoded.to_cbor(), bytes);

            let mut value: Value = ciborium::from_reader(bytes.as_slice()).unwrap();
            let Value::Map(fields) = &mut value else {
                panic!("expected folder map");
            };
            fields.push((Value::Text("extra".to_owned()), Value::Bool(true)));
            assert_eq!(
                Folder::from_cbor(&encode(&value)).err(),
                Some(VaultError::NonCanonical)
            );
        }
    }
}
