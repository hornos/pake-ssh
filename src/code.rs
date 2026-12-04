//! One-time PAKE code: `<slot_id>-<word_1>-<word_2>-<word_3>[-<word_n>]`.
//!
//! Spec §5.1: the slot is a CSPRNG-chosen 4-digit integer (1000–9999), and the
//! words are drawn uniformly from the EFF long wordlist (7,776 words) using the
//! OS CSPRNG. Three words give ~38.8 bits of entropy. The full lowercase
//! normalized code string is the SPAKE2 password.

use crate::error::{AppError, Result};
use crate::wordlist;
use std::fmt;

pub const MIN_WORDS: usize = 3;
pub const MAX_WORDS: usize = 12;
/// Minimum word count for post-quantum mode (protocol v2, the default). Ten
/// EFF words carry
/// ~129.2 bits, plus ~13.1 bits from the slot id, so the PSK has ≥128 bits.
pub const PQC_MIN_WORDS: usize = 10;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PakeCode {
    pub slot: u16,
    pub words: Vec<&'static str>,
}

impl PakeCode {
    /// Generate a fresh code: random slot in 1000..=9999 plus `n` random words.
    pub fn generate(n: usize) -> Result<Self> {
        if !(MIN_WORDS..=MAX_WORDS).contains(&n) {
            return Err(AppError::Usage(format!(
                "--words must be between {MIN_WORDS} and {MAX_WORDS} (got {n})"
            )));
        }
        let slot: u16 = rand::random_range(1000..=9999);
        let words = (0..n).map(|_| wordlist::random_word()).collect();
        Ok(PakeCode { slot, words })
    }

    /// Parse and normalize a code entered by the remote helper.
    ///
    /// Tolerates surrounding whitespace, uppercase letters and spaces around
    /// separators. Every word must be part of the EFF list so that typos fail
    /// fast with exit code 2 instead of burning the single PAKE attempt.
    pub fn parse(input: &str) -> Result<Self> {
        let normalized: String = input.trim().to_lowercase();
        if normalized.is_empty() {
            return Err(AppError::Usage("empty PAKE code".into()));
        }
        // Accept '-' and whitespace as separators.
        let parts: Vec<String> = normalized
            .split(|c: char| c == '-' || c.is_whitespace())
            .filter(|s| !s.is_empty())
            .map(|s| s.to_string())
            .collect();

        let slot_str = &parts[0];
        let slot: u16 = slot_str
            .parse()
            .map_err(|_| AppError::Usage(format!("invalid slot id `{slot_str}` in PAKE code")))?;
        if !(1..=9999).contains(&slot) {
            return Err(AppError::Usage(format!(
                "slot id `{slot}` out of range 1-9999"
            )));
        }

        let word_strs = &parts[1..];
        if word_strs.len() < MIN_WORDS {
            return Err(AppError::Usage(format!(
                "PAKE code needs at least {MIN_WORDS} words (got {}); \
                 codes look like `4321-amber-falcon-velvet`",
                word_strs.len()
            )));
        }
        if word_strs.len() > MAX_WORDS {
            return Err(AppError::Usage(format!(
                "PAKE code has more than {MAX_WORDS} words"
            )));
        }
        let mut words = Vec::with_capacity(word_strs.len());
        for w in word_strs {
            match wordlist::words().iter().find(|x| **x == w.as_str()) {
                Some(word) => words.push(*word),
                None => {
                    return Err(AppError::Usage(format!(
                        "`{w}` is not a valid word of the EFF long wordlist — check for typos"
                    )))
                }
            }
        }
        Ok(PakeCode { slot, words })
    }

    /// The canonical lowercase code string, used directly as the SPAKE2
    /// password (spec §5.3: `P = utf8(lowercase(trim(pake_code)))`) or as the
    /// PSK input in protocol v2.
    pub fn password(&self) -> Vec<u8> {
        self.to_string().into_bytes()
    }

    /// Reject codes that are too short to be post-quantum keys. v2 derives
    /// its PSK from this string, so <128 bits is a guessable password, not a
    /// key. This is a hard usage error (exit code 2).
    pub fn require_pq(&self) -> Result<()> {
        if self.words.len() < PQC_MIN_WORDS {
            return Err(AppError::Usage(format!(
                "post-quantum mode needs at least {PQC_MIN_WORDS} EFF words (got {}); \
                 pass --no-pqc for a shorter code that is NOT post-quantum safe",
                self.words.len()
            )));
        }
        Ok(())
    }

    /// Total entropy of the code in bits (slot + words).
    pub fn entropy_bits(&self) -> f64 {
        let word_bits = self.words.len() as f64 * (wordlist::generatable_len() as f64).log2();
        let slot_bits = (9000.0f64).log2();
        word_bits + slot_bits
    }
}

impl fmt::Display for PakeCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}-{}", self.slot, self.words.join("-"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generate_and_roundtrip() {
        for n in MIN_WORDS..=MAX_WORDS {
            let code = PakeCode::generate(n).unwrap();
            assert!((1000..=9999).contains(&code.slot));
            assert_eq!(code.words.len(), n);
            let parsed = PakeCode::parse(&code.to_string()).unwrap();
            assert_eq!(code, parsed);
            assert_eq!(parsed.password(), code.to_string().into_bytes());
        }
    }

    #[test]
    fn rejects_fewer_than_three_words() {
        let err = PakeCode::parse("4321-amber-falcon").unwrap_err();
        assert_eq!(err.exit_code(), 2);
    }

    #[test]
    fn rejects_unknown_word_typo() {
        let err = PakeCode::parse("4321-amber-falken-velvet").unwrap_err();
        assert!(err.to_string().contains("EFF"));
        assert_eq!(err.exit_code(), 2);
    }

    #[test]
    fn many_generated_codes_roundtrip() {
        // Regression: four EFF words contain a hyphen and used to produce
        // codes that could not be parsed back (~0.5% of 10-word codes).
        for _ in 0..2_000 {
            let code = PakeCode::generate(PQC_MIN_WORDS).unwrap();
            assert_eq!(PakeCode::parse(&code.to_string()).unwrap(), code);
        }
        let err = PakeCode::parse("4321-drop-down-falcon-velvet").unwrap_err();
        assert_eq!(err.exit_code(), 2);
    }

    #[test]
    fn normalizes_user_input() {
        let code = PakeCode::parse(" 4321-Amber-Falcon-Velvet ").unwrap();
        assert_eq!(code.to_string(), "4321-amber-falcon-velvet");
        let code = PakeCode::parse("4321 amber falcon velvet").unwrap();
        assert_eq!(code.to_string(), "4321-amber-falcon-velvet");
    }

    #[test]
    fn entropy_budget() {
        // 3 words from the 7,772-word generatable list ≈ 38.77 bits.
        let bits = 3.0 * (wordlist::generatable_len() as f64).log2();
        assert!((bits - 38.77).abs() < 0.01);
    }

    #[test]
    fn pq_mode_requires_ten_words() {
        let short = PakeCode::generate(9).unwrap();
        let err = short.require_pq().unwrap_err();
        assert_eq!(err.exit_code(), 2);
        let ok = PakeCode::generate(PQC_MIN_WORDS).unwrap();
        ok.require_pq().unwrap();
        assert!(ok.entropy_bits() >= 128.0);
        assert!(PakeCode::generate(MAX_WORDS).unwrap().require_pq().is_ok());
    }

    #[test]
    fn rejects_more_than_twelve_words() {
        let mut parts = vec!["4321".to_string()];
        parts.extend((0..13).map(|_| wordlist::random_word().to_string()));
        let err = PakeCode::parse(&parts.join("-")).unwrap_err();
        assert_eq!(err.exit_code(), 2);
    }
}
