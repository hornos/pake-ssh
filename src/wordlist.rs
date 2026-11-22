//! Embedded EFF Large Wordlist (7,776 words, ~6.5 bits per word).
//!
//! Source: https://www.eff.org/files/2016/07/18/eff_large_wordlist.txt
//! The dice-roll prefixes are stripped; only the words are embedded.

use std::sync::LazyLock;

const WORDLIST_RAW: &str = include_str!("wordlists/eff_large_wordlist.txt");

static WORDS: LazyLock<Vec<&'static str>> =
    LazyLock::new(|| WORDLIST_RAW.lines().map(|l| l.trim()).collect());

#[cfg(test)]
static WORD_SET: LazyLock<std::collections::HashSet<&'static str>> =
    LazyLock::new(|| WORDS.iter().copied().collect());

/// The full EFF long wordlist (7,776 entries).
pub fn words() -> &'static [&'static str] {
    &WORDS
}

/// Uniform random word drawn via the OS CSPRNG.
pub fn random_word() -> &'static str {
    let idx = rand::random_range(0..WORDS.len());
    WORDS[idx]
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
}
