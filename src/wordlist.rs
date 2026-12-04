//! Embedded EFF Large Wordlist (7,776 words, ~12.93 bits per word).
//!
//! Source: https://www.eff.org/files/2016/07/18/eff_large_wordlist.txt
//! The dice-roll prefixes are stripped; only the words are embedded.
//!
//! Four list entries contain a hyphen (`drop-down`, `felt-tip`, `t-shirt`,
//! `yo-yo`). Codes are hyphen-separated, so such a word could not be read
//! back unambiguously (`drop-down` would parse as the two words `drop` and
//! `down`). They are therefore never generated; 7,772 words remain.

use std::sync::LazyLock;

const WORDLIST_RAW: &str = include_str!("wordlists/eff_large_wordlist.txt");

static WORDS: LazyLock<Vec<&'static str>> =
    LazyLock::new(|| WORDLIST_RAW.lines().map(|l| l.trim()).collect());

/// The words that may appear in a generated code: every list entry without
/// a hyphen (see the module notes).
static GENERATABLE: LazyLock<Vec<&'static str>> =
    LazyLock::new(|| WORDS.iter().copied().filter(|w| !w.contains('-')).collect());

#[cfg(test)]
static WORD_SET: LazyLock<std::collections::HashSet<&'static str>> =
    LazyLock::new(|| WORDS.iter().copied().collect());

/// The full EFF long wordlist (7,776 entries).
pub fn words() -> &'static [&'static str] {
    &WORDS
}

/// Number of words that can appear in a generated code (7,772).
pub fn generatable_len() -> usize {
    GENERATABLE.len()
}

/// Uniform random word drawn via the OS CSPRNG. Never returns a word that
/// contains the code separator.
pub fn random_word() -> &'static str {
    let idx = rand::random_range(0..GENERATABLE.len());
    GENERATABLE[idx]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wordlist_shape() {
        assert_eq!(WORDS.len(), 7776);
        assert!(WORDS.contains(&"abacus"));
        assert!(WORDS.contains(&"zoom"));
        // All words unique.
        let mut sorted = WORDS.to_vec();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(sorted.len(), WORDS.len());
        assert!(WORD_SET.contains(&"falcon"));
        assert!(!WORD_SET.contains(&"notaword"));
    }

    #[test]
    fn hyphenated_words_are_never_generated() {
        // These cannot round-trip through a hyphen-separated code.
        for w in ["drop-down", "felt-tip", "t-shirt", "yo-yo"] {
            assert!(WORD_SET.contains(w), "{w} is an EFF word");
        }
        assert_eq!(generatable_len(), WORDS.len() - 4);
        for _ in 0..20_000 {
            let w = random_word();
            assert!(!w.contains('-'), "generated `{w}`");
            assert!(WORD_SET.contains(w));
        }
    }
}
