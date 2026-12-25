use crate::{ENCAPPED_KEY_LEN, XWING_ENCAPPED_KEY_LEN};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Suite {
    One,
    Two,
}

impl Suite {
    pub const SEALING: Self = if cfg!(feature = "xwing-writes") {
        Self::Two
    } else {
        Self::One
    };

    pub const fn id(self) -> u64 {
        match self {
            Self::One => 1,
            Self::Two => 2,
        }
    }

    const fn encapped_key_len(self) -> usize {
        match self {
            Self::One => ENCAPPED_KEY_LEN,
            Self::Two => XWING_ENCAPPED_KEY_LEN,
        }
    }

    pub const fn from_id(id: u64) -> Option<Self> {
        match id {
            1 => Some(Self::One),
            _ => None,
        }
    }

    pub const fn from_sealing_id(id: u64) -> Option<Self> {
        match id {
            2 => Some(Self::Two),
            _ => Self::from_id(id),
        }
    }

    pub fn from_sealed(id: u64, encapped: &[u8]) -> Option<Self> {
        Self::from_sealing_id(id).filter(|suite| encapped.len() == suite.encapped_key_len())
    }
}
