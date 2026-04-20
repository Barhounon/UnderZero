use std::io::Write;
use argon2::{
    Argon2, Algorithm, Version, Params,
    password_hash::{SaltString, PasswordHasher},
};
use rand::{rng, RngCore};
use zeroize::Zeroizing;
use anyhow::{Result, anyhow};
use crate::log_info;

/// Configuration for Argon2id - Enhanced security settings for modern hardware
pub struct Argon2Config;

impl Argon2Config {
    // ENHANCED SETTINGS - Better security for modern hardware
    // These provide ~100ms to 300ms derivation time on typical CPUs
    const M_COST: u32 = 19456;     // 19 MB memory (strong security)
    const T_COST: u32 = 3;         // 3 iterations (better than 2)
    const P_COST: u32 = 2;         // 2 lanes (parallelism)
    
    const OUTPUT_LEN: usize = 32;
    const SALT_LEN: usize = 32;
    
    /// Generate a cryptographically secure random salt
    #[allow(dead_code)]
    pub fn generate_salt() -> [u8; Self::SALT_LEN] {
        let mut salt = [0u8; Self::SALT_LEN];
        rng().fill_bytes(&mut salt);
        salt
    }
    
    /// Convert raw salt bytes to a base64-encoded SaltString
    fn salt_to_string(salt: &[u8]) -> Result<SaltString> {
        SaltString::encode_b64(salt)
            .map_err(|e| anyhow!("Failed to encode salt: {}", e))
    }
    
    /// Derive a 256-bit encryption key from a password and raw salt bytes
    pub fn derive_key(password: &str, salt: &[u8]) -> Result<Zeroizing<[u8; Self::OUTPUT_LEN]>> {
        if salt.len() != Self::SALT_LEN {
            return Err(anyhow!("Invalid salt length: expected {} bytes, got {}", Self::SALT_LEN, salt.len()));
        }
        
        let mut output_key = Zeroizing::new([0u8; Self::OUTPUT_LEN]);
        
        let params = Params::new(
            Self::M_COST,
            Self::T_COST,
            Self::P_COST,
            Some(Self::OUTPUT_LEN)
        ).map_err(|e| anyhow!("Failed to create Argon2 parameters: {}", e))?;
        
        let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
        let salt_string = Self::salt_to_string(salt)?;
        let hash = argon2.hash_password(password.as_bytes(), &salt_string)
            .map_err(|e| anyhow!("Password hashing failed: {}", e))?;
        
        let hash_bytes = hash.hash.unwrap();
        let bytes = hash_bytes.as_bytes();
        if bytes.len() != Self::OUTPUT_LEN {
            return Err(anyhow!("Derived key length mismatch: expected {}, got {}", Self::OUTPUT_LEN, bytes.len()));
        }
        
        output_key.copy_from_slice(bytes);
        
        Ok(output_key)
    }
    
    /// Benchmark to inform the user and adjust parameters if needed
    pub fn benchmark() -> Result<std::time::Duration> {
        use std::time::Instant;
        let password = "benchmark_password_123!@#";
        let salt = Self::generate_salt();
        
        let start = Instant::now();
        let _ = Self::derive_key(password, &salt)?;
        let duration = start.elapsed();
        
        log_info!("✅ Key derivation benchmark: {:?}", duration);
        
        if duration.as_millis() > 500 {
            log_info!("   Note: Your computer is a bit slow, but encryption will still work fine.");
        } else if duration.as_millis() < 50 {
            log_info!("   Note: Consider increasing memory cost for better security on this fast machine.");
        }
        
        Ok(duration)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    
    #[test]
    fn test_derive_key() {
        let password = "test_password_123!@#";
        let salt = Argon2Config::generate_salt();
        
        let key1 = Argon2Config::derive_key(password, &salt).unwrap();
        let key2 = Argon2Config::derive_key(password, &salt).unwrap();
        
        assert_eq!(&*key1, &*key2);
    }
    
    #[test]
    fn test_different_salt_different_key() {
        let password = "test_password_123!@#";
        let salt1 = Argon2Config::generate_salt();
        let salt2 = Argon2Config::generate_salt();
        
        let key1 = Argon2Config::derive_key(password, &salt1).unwrap();
        let key2 = Argon2Config::derive_key(password, &salt2).unwrap();
        
        assert_ne!(&*key1, &*key2);
    }
}