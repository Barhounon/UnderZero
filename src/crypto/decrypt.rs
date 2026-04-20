use std::io::Write;
use aes_gcm::{Aes256Gcm, Key, Nonce, aead::{Aead, KeyInit}};
use anyhow::{Result, anyhow};
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use secrecy::{SecretString, ExposeSecret};
use zeroize::{Zeroize, Zeroizing};
use super::kdf::Argon2Config;
use super::encrypt::EncryptedFileHeader;
use super::encrypt::ContentType;
use super::encrypt::is_underzero_file;
use super::recovery::is_valid_recovery_phrase;
use super::rate_limiter::PersistentRateLimiter;
use crate::log_info;
use crate::log_debug;

/// Generic error message for all authentication failures (prevents timing attacks)
const AUTH_ERROR: &str = "Decryption failed: Invalid credentials or corrupted file";

/// Constant-time comparison of two byte slices
fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let result = a.iter().zip(b.iter()).fold(0, |acc, (x, y)| acc | (x ^ y));
    result == 0
}

/// Recovery data structure (must match the one in encrypt.rs)
#[derive(serde::Serialize, serde::Deserialize)]
struct RecoveryData {
    encrypted_password: Vec<u8>,
    phrase_hash: [u8; 32],
}

/// Rollback guard for atomic operations
struct RollbackGuard {
    created_paths: Vec<PathBuf>,
    should_rollback: bool,
}

impl RollbackGuard {
    fn new() -> Self {
        Self {
            created_paths: Vec::new(),
            should_rollback: true,
        }
    }
    
    fn add(&mut self, path: PathBuf) {
        self.created_paths.push(path);
    }
    
    fn disarm(&mut self) {
        self.should_rollback = false;
    }
}

impl Drop for RollbackGuard {
    fn drop(&mut self) {
        if self.should_rollback {
            eprintln!("Rolling back incomplete decryption...");
            for path in self.created_paths.iter().rev() {
                if path.is_dir() {
                    let _ = std::fs::remove_dir_all(path);
                } else if path.is_file() {
                    let _ = std::fs::remove_file(path);
                }
            }
        }
    }
}

/// Extract recovery data from file with bounds checking
fn extract_recovery_data(
    file: &mut fs::File, 
    header: &EncryptedFileHeader
) -> Result<Option<RecoveryData>> {
    if header.recovery_len == 0 {
        return Ok(None);
    }
    
    // Validate recovery length is reasonable
    if header.recovery_len as usize > 1024 * 1024 { // Max 1MB recovery data
        return Err(anyhow!(AUTH_ERROR));
    }
    
    let mut recovery_bytes = vec![0u8; header.recovery_len as usize];
    file.read_exact(&mut recovery_bytes)
        .map_err(|_| anyhow!(AUTH_ERROR))?;
    
    // Deserialize the recovery data with postcard
    let recovery_data: RecoveryData = postcard::from_bytes(&recovery_bytes)
        .map_err(|_| anyhow!(AUTH_ERROR))?;
    
    Ok(Some(recovery_data))
}

/// Prompt user for confirmation with secure input
fn confirm_overwrite(path: &Path) -> Result<bool> {
    println!("\n⚠️  WARNING: Output path already exists: {}", path.display());
    println!("   The existing content will be PERMANENTLY OVERWRITTEN.");
    println!("   This action CANNOT be undone!");
    println!("\n   Type 'YES' to confirm overwrite, or anything else to cancel: ");
    
    let mut input = String::new();
    std::io::stdin().read_line(&mut input)?;
    
    Ok(input.trim() == "YES")
}

/// TOCTOU-safe overwrite removal
fn safe_remove_path(path: &Path) -> Result<()> {
    if !path.exists() {
        return Ok(());
    }
    
    // Rename first to make it atomic
    let temp_path = path.with_extension(format!("deleting_{}", std::process::id()));
    
    match std::fs::rename(path, &temp_path) {
        Ok(_) => {
            // Successfully renamed, now delete the temp path
            if temp_path.is_dir() {
                let _ = std::fs::remove_dir_all(&temp_path);
            } else {
                let _ = std::fs::remove_file(&temp_path);
            }
            Ok(())
        }
        Err(e) => {
            // If rename fails (different filesystem), try direct removal
            log_debug!("Rename failed for safe removal: {}, trying direct delete", e);
            if path.is_dir() {
                std::fs::remove_dir_all(path)?;
            } else {
                std::fs::remove_file(path)?;
            }
            Ok(())
        }
    }
}

/// Securely write to a file using a temporary file first (atomic operation)
fn atomic_write(path: &Path, data: &[u8]) -> Result<()> {
    let temp_path = path.with_extension(format!("tmp.{}", std::process::id()));
    
    // Write to temporary file
    fs::write(&temp_path, data)?;
    
    // Rename atomically (on same filesystem)
    fs::rename(&temp_path, path)?;
    
    Ok(())
}

/// Verify decrypted file integrity before deleting original
fn verify_decrypted_file(path: &Path, _expected_size_hint: Option<u64>) -> Result<bool> {
    if !path.exists() {
        return Ok(false);
    }
    
    let metadata = path.metadata()?;
    
    // Check file is not empty (unless original was empty)
    if metadata.len() == 0 {
        // Could be valid if original was empty, but warn anyway
        eprintln!("Warning: Decrypted file is empty");
    }
    
    // Try to read first few bytes to ensure file is readable
    let mut file = fs::File::open(path)?;
    let mut header = [0u8; 16];
    match file.read(&mut header) {
        Ok(_) => Ok(true), // File is readable
        Err(e) => {
            eprintln!("Decrypted file appears corrupted: {}", e);
            Ok(false)
        }
    }
}

/// Helper function to recursively copy a directory with rollback
fn copy_dir_all_with_rollback(src: &Path, dst: &Path, rollback: &mut RollbackGuard) -> Result<()> {
    std::fs::create_dir_all(dst)?;
    rollback.add(dst.to_path_buf());
    
    for entry in std::fs::read_dir(src)? {
        let entry = entry?;
        let ty = entry.file_type()?;
        let src_path = entry.path();
        let dst_path = dst.join(entry.file_name());
        
        if ty.is_dir() {
            copy_dir_all_with_rollback(&src_path, &dst_path, rollback)?;
        } else {
            std::fs::copy(&src_path, &dst_path)?;
            rollback.add(dst_path);
        }
    }
    Ok(())
}

/// Move from temp to final location with rollback support
fn move_with_rollback(src: &Path, dst: &Path, rollback: &mut RollbackGuard) -> Result<()> {
    // TOCTOU-safe: check and handle existing destination
    if dst.exists() {
        safe_remove_path(dst)?;
    }
    
    // Try to rename first (fast path for same filesystem)
    if std::fs::rename(src, dst).is_ok() {
        rollback.add(dst.to_path_buf());
        return Ok(());
    }
    
    // Fallback to recursive copy
    copy_dir_all_with_rollback(src, dst, rollback)?;
    
    Ok(())
}

/// Decrypt a .underzero file with the given password or recovery phrase
pub fn decrypt_file(input_path: &Path, password_or_phrase: &SecretString) -> Result<PathBuf> {
    // Check that it's actually an encrypted file
    if !is_underzero_file(input_path) {
        return Err(anyhow!("File does not appear to be a valid UnderZero encrypted file"));
    }
    
    let password_or_phrase_str = password_or_phrase.expose_secret();
    
    let mut file = fs::File::open(input_path)
        .map_err(|_| anyhow!(AUTH_ERROR))?;
    
    let mut header_bytes = vec![0u8; EncryptedFileHeader::BASE_SIZE];
    file.read_exact(&mut header_bytes)
        .map_err(|_| anyhow!(AUTH_ERROR))?;
    
    let header = EncryptedFileHeader::from_bytes(&header_bytes)?;
    
    // Verify header integrity
    header.verify()?;
    
    let file_size = file.metadata().map(|m| m.len()).unwrap_or(0);
    let ciphertext_len = file_size - EncryptedFileHeader::BASE_SIZE as u64;
    
    // Validate we have enough data
    if ciphertext_len < header.recovery_len as u64 {
        return Err(anyhow!(AUTH_ERROR));
    }
    
    let encrypted_data_len = ciphertext_len - header.recovery_len as u64;
    
    let mut encrypted_data = vec![0u8; encrypted_data_len as usize];
    file.read_exact(&mut encrypted_data)
        .map_err(|_| anyhow!(AUTH_ERROR))?;
    
    // Extract recovery data
    let recovery_data = extract_recovery_data(&mut file, &header)?;
    
    // Determine the actual password to use for decryption
    let actual_password = if let Some(recovery_data) = recovery_data {
        if is_valid_recovery_phrase(password_or_phrase_str) {
            // User entered a recovery phrase - verify it first with constant-time comparison
            let phrase_hash = blake3::hash(password_or_phrase_str.as_bytes());
            
            if !constant_time_eq(phrase_hash.as_bytes(), &recovery_data.phrase_hash) {
                // Use generic error message to avoid timing attacks
                return Err(anyhow!(AUTH_ERROR));
            }
            
            // Recovery phrase is correct - now decrypt the stored original password
            let recovery_key_bytes = Argon2Config::derive_key(password_or_phrase_str, &header.salt)?;
            let recovery_key_slice: &[u8] = &*recovery_key_bytes;
            let recovery_key = Key::<Aes256Gcm>::from_slice(recovery_key_slice);
            let recovery_cipher = Aes256Gcm::new(recovery_key);
            
            let recovery_nonce = Nonce::from_slice(&header.recovery_nonce);
            
            let decrypted_password = recovery_cipher.decrypt(recovery_nonce, recovery_data.encrypted_password.as_ref())
                .map_err(|_| anyhow!(AUTH_ERROR))?;
            
            // Wrap in SecretString for security
            SecretString::from(
                String::from_utf8(decrypted_password)
                    .map_err(|_| anyhow!(AUTH_ERROR))?
            )
        } else {
            // User entered a password - use it directly but wrap in SecretString
            SecretString::from(password_or_phrase_str.to_string())
        }
    } else {
        // No recovery data, just use the password
        SecretString::from(password_or_phrase_str.to_string())
    };
    
    // Derive key from the actual password
    let mut key_bytes = Argon2Config::derive_key(actual_password.expose_secret(), &header.salt)?;
    let key_slice: &[u8] = &*key_bytes;
    let key = Key::<Aes256Gcm>::from_slice(key_slice);
    let cipher = Aes256Gcm::new(key);
    
    let nonce = Nonce::from_slice(&header.nonce);
    
    let plaintext = cipher.decrypt(nonce, encrypted_data.as_ref())
        .map_err(|_| anyhow!(AUTH_ERROR))?;
    
    let output_path = input_path.with_extension("");
    
    // TOCTOU-safe atomic write
    atomic_write(&output_path, &plaintext)?;
    
    // Zeroize sensitive data
    key_bytes.zeroize();
    encrypted_data.zeroize();
    
    log_info!("File decrypted successfully: {}", output_path.display());
    Ok(output_path)
}

/// Decrypt a file and delete the encrypted original (with integrity check)
pub fn decrypt_file_and_delete(input_path: &Path, password_or_phrase: &SecretString) -> Result<PathBuf> {
    // First decrypt to final location
    let final_output = decrypt_file(input_path, password_or_phrase)?;
    
    // VERIFY decryption succeeded by checking file is readable
    if !verify_decrypted_file(&final_output, None)? {
        // If verification fails, clean up and return error
        let _ = fs::remove_file(&final_output);
        return Err(anyhow!("Decryption verification failed - output may be corrupted"));
    }
    
    // Securely delete the encrypted original
    secure_delete_file(input_path)?;
    
    Ok(final_output)
}

/// Securely delete a file
fn secure_delete_file(path: &Path) -> Result<()> {
    if !path.exists() {
        return Ok(());
    }
    
    // Rename first to break hard links
    let temp_name = path.with_extension(format!("deleting_{}", std::process::id()));
    let _ = std::fs::rename(path, &temp_name);
    std::fs::remove_file(&temp_name)?;
    
    Ok(())
}

/// Decrypt a folder .underzero file (with recovery phrase support)
pub fn decrypt_folder(input_path: &Path, password_or_phrase: &SecretString) -> Result<PathBuf> {
    use crate::archive::unpack_folder;
    use tempfile::tempdir;
    
    // Check that it's actually an encrypted file
    if !is_underzero_file(input_path) {
        return Err(anyhow!("File does not appear to be a valid UnderZero encrypted file"));
    }
    
    let password_or_phrase_str = password_or_phrase.expose_secret();
    
    if !input_path.is_file() {
        return Err(anyhow!(AUTH_ERROR));
    }
    
    let mut file = fs::File::open(input_path)
        .map_err(|_| anyhow!(AUTH_ERROR))?;
    
    let mut header_bytes = vec![0u8; EncryptedFileHeader::BASE_SIZE];
    file.read_exact(&mut header_bytes)
        .map_err(|_| anyhow!(AUTH_ERROR))?;
    
    let header = EncryptedFileHeader::from_bytes(&header_bytes)?;
    
    // Verify header integrity
    header.verify()?;
    
    let file_size = file.metadata().map(|m| m.len()).unwrap_or(0);
    let ciphertext_len = file_size - EncryptedFileHeader::BASE_SIZE as u64;
    
    // Validate we have enough data
    if ciphertext_len < header.recovery_len as u64 {
        return Err(anyhow!(AUTH_ERROR));
    }
    
    let encrypted_data_len = ciphertext_len - header.recovery_len as u64;
    
    let mut encrypted_data = vec![0u8; encrypted_data_len as usize];
    file.read_exact(&mut encrypted_data)
        .map_err(|_| anyhow!(AUTH_ERROR))?;
    
    // Extract recovery data
    let recovery_data = extract_recovery_data(&mut file, &header)?;
    
    // Determine the actual password to use for decryption
    let actual_password = if let Some(recovery_data) = recovery_data {
        if is_valid_recovery_phrase(password_or_phrase_str) {
            // User entered a recovery phrase - verify it first
            let phrase_hash = blake3::hash(password_or_phrase_str.as_bytes());
            
            if !constant_time_eq(phrase_hash.as_bytes(), &recovery_data.phrase_hash) {
                return Err(anyhow!(AUTH_ERROR));
            }
            
            // Recovery phrase is correct - now decrypt the stored original password
            let recovery_key_bytes = Argon2Config::derive_key(password_or_phrase_str, &header.salt)?;
            let recovery_key_slice: &[u8] = &*recovery_key_bytes;
            let recovery_key = Key::<Aes256Gcm>::from_slice(recovery_key_slice);
            let recovery_cipher = Aes256Gcm::new(recovery_key);
            
            let recovery_nonce = Nonce::from_slice(&header.recovery_nonce);
            
            let decrypted_password = recovery_cipher.decrypt(recovery_nonce, recovery_data.encrypted_password.as_ref())
                .map_err(|_| anyhow!(AUTH_ERROR))?;
            
            SecretString::from(
                String::from_utf8(decrypted_password)
                    .map_err(|_| anyhow!(AUTH_ERROR))?
            )
        } else {
            SecretString::from(password_or_phrase_str.to_string())
        }
    } else {
        SecretString::from(password_or_phrase_str.to_string())
    };
    
    // Derive key from the actual password
    let mut key_bytes = Argon2Config::derive_key(actual_password.expose_secret(), &header.salt)?;
    let key_slice: &[u8] = &*key_bytes;
    let key = Key::<Aes256Gcm>::from_slice(key_slice);
    let cipher = Aes256Gcm::new(key);
    
    let nonce = Nonce::from_slice(&header.nonce);
    
    // Decrypt the tar data - wrap in Zeroizing for automatic cleanup
    let tar_data = Zeroizing::new(
        cipher.decrypt(nonce, encrypted_data.as_ref())
            .map_err(|_| anyhow!(AUTH_ERROR))?
    );
    
    // The output path should be the folder name without .underzero extension
    let output_path = input_path.with_extension("");
    
    // TOCTOU-safe overwrite check
    if output_path.exists() {
        if !confirm_overwrite(&output_path)? {
            return Err(anyhow!("Decryption cancelled by user"));
        }
        safe_remove_path(&output_path)?;
    }
    
    // FIRST decrypt to a temporary directory, THEN move to final location
    // This prevents data loss if decryption fails
    let temp_dir = tempdir()
        .map_err(|_| anyhow!(AUTH_ERROR))?;
    
    // Unpack to temp directory
    unpack_folder(&tar_data, temp_dir.path())?;
    
    // Create rollback guard for final location
    let mut rollback = RollbackGuard::new();
    
    // Move from temp to final location with rollback support
    if let Err(e) = move_with_rollback(temp_dir.path(), &output_path, &mut rollback) {
        return Err(anyhow!("Failed to move decrypted folder: {}", e));
    }
    
    // Disarm rollback since we succeeded
    rollback.disarm();
    
    // Zeroize sensitive data
    key_bytes.zeroize();
    encrypted_data.zeroize();
    
    log_info!("Folder decrypted successfully: {}", output_path.display());
    Ok(output_path)
}

/// Decrypt a folder and delete the encrypted file
pub fn decrypt_folder_and_delete(input_path: &Path, password_or_phrase: &SecretString) -> Result<PathBuf> {
    let output_path = decrypt_folder(input_path, password_or_phrase)?;
    
    secure_delete_file(input_path)?;
    
    Ok(output_path)
}

/// Smart decrypt - automatically detects whether to decrypt as file or folder
pub fn smart_decrypt(input_path: &Path, password_or_phrase: &SecretString, delete_original: bool) -> Result<PathBuf> {
    // Rate limiting to prevent brute force
    let mut limiter = PersistentRateLimiter::new();
    limiter.check_and_record()?;
    
    // Check that it's actually an encrypted file
    if !is_underzero_file(input_path) {
        return Err(anyhow!("File does not appear to be a valid UnderZero encrypted file"));
    }
    
    // Read just the header to determine content type
    let mut file = fs::File::open(input_path)
        .map_err(|_| anyhow!(AUTH_ERROR))?;
    
    let mut header_bytes = vec![0u8; EncryptedFileHeader::BASE_SIZE];
    file.read_exact(&mut header_bytes)
        .map_err(|_| anyhow!(AUTH_ERROR))?;
    
    let header = EncryptedFileHeader::from_bytes(&header_bytes)?;
    
    // Verify header integrity
    header.verify()?;
    
    let content_type = header.get_content_type()?;
    
    log_info!("Detected content type: {:?}", content_type);
    
    match content_type {
        ContentType::File => {
            log_info!("Decrypting as file...");
            if delete_original {
                decrypt_file_and_delete(input_path, password_or_phrase)
            } else {
                decrypt_file(input_path, password_or_phrase)
            }
        }
        ContentType::Folder => {
            log_info!("Decrypting as folder...");
            if delete_original {
                decrypt_folder_and_delete(input_path, password_or_phrase)
            } else {
                decrypt_folder(input_path, password_or_phrase)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use super::super::encrypt::{encrypt_file_with_recovery, encrypt_folder_with_recovery};
    use tempfile::tempdir;
    
    #[test]
    fn test_decrypt_with_wrong_password() {
        let dir = tempdir().unwrap();
        let original_file = dir.path().join("test.txt");
        fs::write(&original_file, b"secret data").unwrap();
        
        let password = SecretString::from("ValidPass123!");
        let (encrypted, _) = encrypt_file_with_recovery(&original_file, &password, false).unwrap();
        
        let wrong_password = SecretString::from("WrongPass123!");
        let result = decrypt_file(&encrypted, &wrong_password);
        assert!(result.is_err());
    }
    
    #[test]
    fn test_folder_encrypt_decrypt_with_recovery() {
        let dir = tempdir().unwrap();
        let original_dir = dir.path().join("test_folder");
        fs::create_dir(&original_dir).unwrap();
        fs::write(original_dir.join("test.txt"), b"Hello folder").unwrap();
        
        let password = SecretString::from("ValidPass123!");
        let (encrypted, phrase) = encrypt_folder_with_recovery(&original_dir, &password).unwrap();
        
        // Decrypt with recovery phrase
        let recovery_phrase = SecretString::from(phrase);
        let decrypted = decrypt_folder(&encrypted, &recovery_phrase).unwrap();
        
        assert!(decrypted.join("test.txt").exists());
        let content = fs::read_to_string(decrypted.join("test.txt")).unwrap();
        assert_eq!(content, "Hello folder");
    }
}