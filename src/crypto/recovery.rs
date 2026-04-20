use bip39::{Mnemonic, Language};
use anyhow::{Result, anyhow};
use rand::{rng, RngCore};  // Added RngCore

/// Generate a 24-word BIP39 recovery phrase
pub fn generate_recovery_phrase() -> Result<String> {
    let mut entropy = [0u8; 32];
    rng().fill_bytes(&mut entropy);
    
    let mnemonic = Mnemonic::from_entropy_in(Language::English, &entropy)
        .map_err(|e| anyhow!("Failed to generate recovery phrase: {}", e))?;
    
    Ok(mnemonic.to_string())
}

/// Verify if a string is a valid recovery phrase
pub fn is_valid_recovery_phrase(phrase: &str) -> bool {
    Mnemonic::parse_in(Language::English, phrase).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    
    #[test]
    fn test_generate_24_words() {
        let phrase = generate_recovery_phrase().unwrap();
        let words: Vec<&str> = phrase.split_whitespace().collect();
        assert_eq!(words.len(), 24);
    }
    
    #[test]
    fn test_valid_phrase() {
        let phrase = generate_recovery_phrase().unwrap();
        assert!(is_valid_recovery_phrase(&phrase));
        assert!(!is_valid_recovery_phrase("invalid phrase here"));
    }
}