use crate::VaultError;

pub const MIN_PASSWORD_CHARS: usize = 15;
pub const MIN_DISTINCT_CHARS: usize = 5;
const STRONG_PASSWORD_CHARS: usize = 20;
const VERY_STRONG_PASSWORD_CHARS: usize = 30;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum PasswordStrength {
    Weak,
    Fair,
    Strong,
    VeryStrong,
}

pub fn password_strength(password: &[u8]) -> PasswordStrength {
    let Ok(text) = std::str::from_utf8(password) else {
        return PasswordStrength::Weak;
    };
    let length = text.chars().count();
    if length < MIN_PASSWORD_CHARS || !has_distinct_chars(text) {
        PasswordStrength::Weak
    } else if length < STRONG_PASSWORD_CHARS {
        PasswordStrength::Fair
    } else if length < VERY_STRONG_PASSWORD_CHARS {
        PasswordStrength::Strong
    } else {
        PasswordStrength::VeryStrong
    }
}

pub(crate) fn require_strength(password: &[u8]) -> Result<(), VaultError> {
    match password_strength(password) {
        PasswordStrength::Weak => Err(VaultError::WeakPassword),
        _ => Ok(()),
    }
}

fn has_distinct_chars(text: &str) -> bool {
    let mut seen = ['\0'; MIN_DISTINCT_CHARS];
    let mut count = 0;
    for symbol in text.chars() {
        if !seen[..count].contains(&symbol) {
            seen[count] = symbol;
            count += 1;
            if count == MIN_DISTINCT_CHARS {
                return true;
            }
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ratings_follow_the_length_and_distinct_character_minimums() {
        let cases: [(&[u8], PasswordStrength); 10] = [
            (b"", PasswordStrength::Weak),
            (b"correct horse", PasswordStrength::Weak),
            (
                b"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                PasswordStrength::Weak,
            ),
            (b"abababababababababababab", PasswordStrength::Weak),
            (b"abcdabcdabcdabcdabcd", PasswordStrength::Weak),
            (b"\xff\xfe password over fifteen", PasswordStrength::Weak),
            (b"backup password", PasswordStrength::Fair),
            (b"correct horse battery", PasswordStrength::Strong),
            (
                b"correct horse battery staple again",
                PasswordStrength::VeryStrong,
            ),
            (
                "\u{00e9}t\u{00e9} \u{00e0} l'\u{00ee}le verte".as_bytes(),
                PasswordStrength::Fair,
            ),
        ];
        for (password, strength) in cases {
            assert_eq!(
                password_strength(password),
                strength,
                "{}",
                String::from_utf8_lossy(password)
            );
        }
        assert_eq!(
            require_strength(b"fourteen chars"),
            Err(VaultError::WeakPassword)
        );
        assert_eq!(require_strength(b"fifteen letters"), Ok(()));
        assert_eq!(
            password_strength("\u{1f511}".repeat(14).as_bytes()),
            PasswordStrength::Weak
        );
    }
}
