use std::io::Write;
use aes_gcm::{Aes256Gcm, Key, Nonce, aead::{Aead, KeyInit}};
use rand::{RngCore, rng};
use anyhow::{Result, anyhow};
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use secrecy::{SecretString, ExposeSecret};
use zeroize::{Zeroize, Zeroizing};
use super::kdf::Argon2Config;
use super::recovery::generate_recovery_phrase;
use crate::log_info;
use crate::log_warn;

/// Size of the nonce in bytes (96 bits for GCM)
const NONCE_LEN: usize = 12;
const MAGIC_BYTES: [u8; 2] = [b'U', b'Z'];
const VERSION: u16 = 1;
const MIN_PASSWORD_LEN: usize = 12;

/// Constant-time comparison for header MAC verification
fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let result = a.iter().zip(b.iter()).fold(0, |acc, (x, y)| acc | (x ^ y));
    result == 0
}

/// Content type enum
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum ContentType {
    File = 0,
    Folder = 1,
}

impl TryFrom<u8> for ContentType {
    type Error = anyhow::Error;
    
    fn try_from(value: u8) -> Result<Self> {
        match value {
            0 => Ok(ContentType::File),
            1 => Ok(ContentType::Folder),
            _ => Err(anyhow!("Invalid content type: {}", value)),
        }
    }
}

/// Check if a file is already an UnderZero encrypted file
pub fn is_underzero_file(path: &Path) -> bool {
    if path.extension().and_then(|e| e.to_str()) != Some("underzero") {
        return false;
    }
    
    if let Ok(mut file) = std::fs::File::open(path) {
        let mut magic = [0u8; 2];
        if file.read_exact(&mut magic).is_ok() {
            return magic == MAGIC_BYTES;
        }
    }
    
    false
}

/// File header that gets stored before the encrypted data
pub struct EncryptedFileHeader {
    pub magic: [u8; 2],
    pub version: u16,
    pub salt: [u8; 32],
    pub nonce: [u8; NONCE_LEN],
    pub recovery_nonce: [u8; NONCE_LEN],
    pub recovery_len: u32,
    pub content_type: u8,
    pub header_mac: [u8; 16],
}

impl EncryptedFileHeader {
    pub const BASE_SIZE: usize = 2 + 2 + 32 + NONCE_LEN + NONCE_LEN + 4 + 1 + 16;
    
    pub fn new(content_type: ContentType) -> Self {
        let mut salt = [0u8; 32];
        let mut nonce = [0u8; NONCE_LEN];
        let mut recovery_nonce = [0u8; NONCE_LEN];
        
        rng().fill_bytes(&mut salt);
        rng().fill_bytes(&mut nonce);
        rng().fill_bytes(&mut recovery_nonce);
        
        let mut header = Self {
            magic: MAGIC_BYTES,
            version: VERSION,
            salt,
            nonce,
            recovery_nonce,
            recovery_len: 0,
            content_type: content_type as u8,
            header_mac: [0u8; 16],
        };
        
        header.header_mac = header.calculate_mac();
        header
    }
    
    fn calculate_mac(&self) -> [u8; 16] {
        use blake3::Hasher;
        let mut hasher = Hasher::new();
        hasher.update(&self.magic);
        hasher.update(&self.version.to_le_bytes());
        hasher.update(&self.salt);
        hasher.update(&self.nonce);
        hasher.update(&self.recovery_nonce);
        hasher.update(&self.recovery_len.to_le_bytes());
        hasher.update(&[self.content_type]);
        
        let hash = hasher.finalize();
        let mut mac = [0u8; 16];
        mac.copy_from_slice(&hash.as_bytes()[..16]);
        mac
    }
    
    pub fn verify(&self) -> Result<()> {
        let expected_mac = self.calculate_mac();
        if constant_time_eq(&self.header_mac, &expected_mac) {
            Ok(())
        } else {
            Err(anyhow!("Header integrity check failed - file may be corrupted"))
        }
    }
    
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(Self::BASE_SIZE);
        bytes.extend_from_slice(&self.magic);
        bytes.extend_from_slice(&self.version.to_le_bytes());
        bytes.extend_from_slice(&self.salt);
        bytes.extend_from_slice(&self.nonce);
        bytes.extend_from_slice(&self.recovery_nonce);
        bytes.extend_from_slice(&self.recovery_len.to_le_bytes());
        bytes.push(self.content_type);
        bytes.extend_from_slice(&self.header_mac);
        bytes
    }
    
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < Self::BASE_SIZE {
            return Err(anyhow!("Header too short"));
        }
        
        let magic = [bytes[0], bytes[1]];
        if magic != MAGIC_BYTES {
            return Err(anyhow!("Invalid magic bytes"));
        }
        
        let version = u16::from_le_bytes([bytes[2], bytes[3]]);
        if version != VERSION {
            return Err(anyhow!("Unsupported version: {}", version));
        }
        
        let mut salt = [0u8; 32];
        salt.copy_from_slice(&bytes[4..36]);
        
        let mut nonce = [0u8; NONCE_LEN];
        nonce.copy_from_slice(&bytes[36..36 + NONCE_LEN]);
        
        let mut recovery_nonce = [0u8; NONCE_LEN];
        recovery_nonce.copy_from_slice(&bytes[48..48 + NONCE_LEN]);
        
        let recovery_len = u32::from_le_bytes([bytes[60], bytes[61], bytes[62], bytes[63]]);
        let content_type = bytes[64];
        
        let mut header_mac = [0u8; 16];
        header_mac.copy_from_slice(&bytes[65..81]);
        
        Ok(Self {
            magic,
            version,
            salt,
            nonce,
            recovery_nonce,
            recovery_len,
            content_type,
            header_mac,
        })
    }
    
    pub fn get_content_type(&self) -> Result<ContentType> {
        ContentType::try_from(self.content_type)
    }
}

/// Validate password strength (special character now recommended, not required)
pub fn validate_password(password: &str) -> Result<()> {
    if password.len() < MIN_PASSWORD_LEN {
        return Err(anyhow!("Password must be at least {} characters long", MIN_PASSWORD_LEN));
    }
    if !password.chars().any(|c| c.is_uppercase()) {
        return Err(anyhow!("Password must contain at least one uppercase letter"));
    }
    if !password.chars().any(|c| c.is_lowercase()) {
        return Err(anyhow!("Password must contain at least one lowercase letter"));
    }
    if !password.chars().any(|c| c.is_ascii_digit()) {
        return Err(anyhow!("Password must contain at least one number"));
    }
    let special_chars = "!@#$%^&*()_+-=[]{}|;:,.<>?/~";
    if !password.chars().any(|c| special_chars.contains(c)) {
        // Not an error, just a warning
        log_warn!("Password does not contain any special character - consider adding one for stronger security");
    }
    Ok(())
}

#[derive(serde::Serialize, serde::Deserialize)]
struct RecoveryData {
    encrypted_password: Vec<u8>,
    phrase_hash: [u8; 32],
}

/// Atomically write data to a file - guaranteed atomic operation
pub fn atomic_write_file(data: &[u8], final_path: &Path) -> Result<()> {
    let parent = final_path.parent().unwrap_or(Path::new(""));
    let temp_path = parent.join(format!(
        ".{}.tmp.{}", 
        final_path.file_name().unwrap_or_default().to_string_lossy(),
        std::process::id()
    ));
    
    // Clean up any stale temp file
    if temp_path.exists() {
        let _ = fs::remove_file(&temp_path);
    }
    
    // Write to temporary file with sync
    let mut temp_file = fs::File::create(&temp_path)
        .map_err(|e| anyhow!("Failed to create temp file '{}': {}", temp_path.display(), e))?;
    
    temp_file.write_all(data)
        .map_err(|e| anyhow!("Failed to write to temp file: {}", e))?;
    
    // Force data to disk (critical for durability)
    temp_file.sync_all()
        .map_err(|e| anyhow!("Failed to sync temp file to disk: {}", e))?;
    
    // On Windows, we need to ensure the file is closed before rename
    drop(temp_file);
    
    // Atomic rename - this is the only atomic operation on Windows
    match fs::rename(&temp_path, final_path) {
        Ok(_) => {
            // Sync the directory to ensure rename is durable
            if let Some(parent) = final_path.parent() {
                let _ = fs::File::open(parent).and_then(|f| f.sync_all());
            }
            log_info!("File written successfully: {}", final_path.display());
            Ok(())
        }
        Err(e) => {
            // Clean up temp file on failure
            let _ = fs::remove_file(&temp_path);
            Err(anyhow!(
                "Failed to write file '{}': {}\n\
                 Possible causes:\n\
                 1. Antivirus is blocking the operation\n\
                 2. The file is open in another program\n\
                 3. Permission denied\n\
                 4. The disk is full",
                final_path.display(),
                e
            ))
        }
    }
}

fn secure_delete_file(path: &Path) -> Result<()> {
    if !path.exists() {
        return Ok(());
    }
    let temp_name = path.with_extension("deleting");
    let _ = std::fs::rename(path, &temp_name);
    std::fs::remove_file(&temp_name)?;
    Ok(())
}

fn secure_delete_folder(path: &Path) -> Result<()> {
    if !path.exists() {
        return Ok(());
    }
    for entry in walkdir::WalkDir::new(path).into_iter().filter_map(|e| e.ok()) {
        if entry.path().is_file() {
            let _ = secure_delete_file(entry.path());
        }
    }
    std::fs::remove_dir_all(path)?;
    Ok(())
}

/// Encrypt a file with recovery phrase support
pub fn encrypt_file_with_recovery(
    input_path: &Path, 
    password: &SecretString,
    generate_recovery: bool,
) -> Result<(PathBuf, Option<String>)> {
    if is_underzero_file(input_path) {
        return Err(anyhow!("Cannot encrypt a file that is already encrypted"));
    }
    
    if !input_path.exists() {
        return Err(anyhow!("Input file does not exist: {}", input_path.display()));
    }
    
    validate_password(password.expose_secret())?;
    
    log_info!("Reading input file: {}", input_path.display());
    let plaintext = Zeroizing::new(fs::read(input_path)?);
    log_info!("Read {} bytes", plaintext.len());
    
    let mut header = EncryptedFileHeader::new(ContentType::File);
    
    let recovery_phrase = if generate_recovery {
        Some(generate_recovery_phrase()?)
    } else {
        None
    };
    
    log_info!("Deriving encryption key...");
    let mut key_bytes = Argon2Config::derive_key(password.expose_secret(), &header.salt)?;
    let key = Key::<Aes256Gcm>::from_slice(key_bytes.as_ref());
    let cipher = Aes256Gcm::new(key);
    let nonce = Nonce::from_slice(&header.nonce);
    
    log_info!("Encrypting data...");
    let mut ciphertext = cipher.encrypt(nonce, plaintext.as_ref())
        .map_err(|e| anyhow!("Encryption failed: {}", e))?;
    log_info!("Encryption complete, ciphertext size: {} bytes", ciphertext.len());
    
    if let Some(phrase) = &recovery_phrase {
        log_info!("Generating recovery data...");
        let recovery_key_bytes = Argon2Config::derive_key(phrase, &header.salt)?;
        let recovery_key = Key::<Aes256Gcm>::from_slice(recovery_key_bytes.as_ref());
        let recovery_cipher = Aes256Gcm::new(recovery_key);
        let recovery_nonce = Nonce::from_slice(&header.recovery_nonce);
        
        let encrypted_password = recovery_cipher.encrypt(recovery_nonce, password.expose_secret().as_bytes())
            .map_err(|e| anyhow!("Failed to encrypt recovery data: {}", e))?;
        
        let phrase_hash = blake3::hash(phrase.as_bytes());
        let recovery_data = RecoveryData {
            encrypted_password,
            phrase_hash: *phrase_hash.as_bytes(),
        };
        
        let serialized_recovery = postcard::to_stdvec(&recovery_data)?;
        header.recovery_len = serialized_recovery.len() as u32;
        ciphertext.extend_from_slice(&serialized_recovery);
        log_info!("Recovery data added, size: {} bytes", serialized_recovery.len());
    }
    
    header.header_mac = header.calculate_mac();
    let output_path = input_path.with_extension("underzero");
    
    let mut file_data = Vec::new();
    file_data.extend_from_slice(&header.to_bytes());
    file_data.extend_from_slice(&ciphertext);
    log_info!("Total output file size: {} bytes", file_data.len());
    
    log_info!("Writing encrypted file: {}", output_path.display());
    atomic_write_file(&file_data, &output_path)?;
    
    key_bytes.zeroize();
    ciphertext.zeroize();
    
    log_info!("Encryption completed successfully!");
    Ok((output_path, recovery_phrase))
}

pub fn encrypt_file_and_delete(input_path: &Path, password: &SecretString) -> Result<PathBuf> {
    let (output_path, _) = encrypt_file_with_recovery(input_path, password, false)?;
    secure_delete_file(input_path)?;
    Ok(output_path)
}

pub fn encrypt_file_and_delete_with_recovery(input_path: &Path, password: &SecretString) -> Result<(PathBuf, String)> {
    let (output_path, recovery_phrase) = encrypt_file_with_recovery(input_path, password, true)?;
    let recovery = recovery_phrase.ok_or_else(|| anyhow!("Recovery phrase not generated"))?;
    secure_delete_file(input_path)?;
    Ok((output_path, recovery))
}

/// Encrypt a folder
pub fn encrypt_folder(input_path: &Path, password: &SecretString) -> Result<PathBuf> {
    use crate::archive::pack_folder;
    
    validate_password(password.expose_secret())?;
    
    if !input_path.is_dir() {
        return Err(anyhow!("Path is not a directory"));
    }
    
    log_info!("Packing folder: {}", input_path.display());
    let tar_data = Zeroizing::new(pack_folder(input_path)?);
    log_info!("Packed {} bytes", tar_data.len());
    
    let mut header = EncryptedFileHeader::new(ContentType::Folder);
    
    let mut key_bytes = Argon2Config::derive_key(password.expose_secret(), &header.salt)?;
    let key = Key::<Aes256Gcm>::from_slice(key_bytes.as_ref());
    let cipher = Aes256Gcm::new(key);
    let nonce = Nonce::from_slice(&header.nonce);
    
    log_info!("Encrypting folder data...");
    let ciphertext = cipher.encrypt(nonce, tar_data.as_ref())
        .map_err(|e| anyhow!("Encryption failed: {}", e))?;
    
    header.header_mac = header.calculate_mac();
    let output_path = input_path.with_extension("underzero");
    
    let mut file_data = Vec::new();
    file_data.extend_from_slice(&header.to_bytes());
    file_data.extend_from_slice(&ciphertext);
    
    atomic_write_file(&file_data, &output_path)?;
    key_bytes.zeroize();
    
    log_info!("Folder encryption completed successfully!");
    Ok(output_path)
}

/// Encrypt a folder with recovery phrase support
pub fn encrypt_folder_with_recovery(
    input_path: &Path, 
    password: &SecretString,
) -> Result<(PathBuf, String)> {
    use crate::archive::pack_folder;
    
    validate_password(password.expose_secret())?;
    
    if !input_path.is_dir() {
        return Err(anyhow!("Path is not a directory"));
    }
    
    log_info!("Packing folder: {}", input_path.display());
    let tar_data = Zeroizing::new(pack_folder(input_path)?);
    log_info!("Packed {} bytes", tar_data.len());
    
    let mut header = EncryptedFileHeader::new(ContentType::Folder);
    
    // Generate recovery phrase
    let recovery_phrase = generate_recovery_phrase()?;
    
    // Derive main encryption key
    let mut key_bytes = Argon2Config::derive_key(password.expose_secret(), &header.salt)?;
    let key = Key::<Aes256Gcm>::from_slice(key_bytes.as_ref());
    let cipher = Aes256Gcm::new(key);
    let nonce = Nonce::from_slice(&header.nonce);
    
    log_info!("Encrypting folder data...");
    let mut ciphertext = cipher.encrypt(nonce, tar_data.as_ref())
        .map_err(|e| anyhow!("Encryption failed: {}", e))?;
    
    // Add recovery data
    log_info!("Adding recovery phrase protection...");
    let recovery_key_bytes = Argon2Config::derive_key(&recovery_phrase, &header.salt)?;
    let recovery_key = Key::<Aes256Gcm>::from_slice(recovery_key_bytes.as_ref());
    let recovery_cipher = Aes256Gcm::new(recovery_key);
    let recovery_nonce = Nonce::from_slice(&header.recovery_nonce);
    
    let encrypted_password = recovery_cipher.encrypt(recovery_nonce, password.expose_secret().as_bytes())
        .map_err(|e| anyhow!("Failed to encrypt recovery data: {}", e))?;
    
    let phrase_hash = blake3::hash(recovery_phrase.as_bytes());
    let recovery_data = RecoveryData {
        encrypted_password,
        phrase_hash: *phrase_hash.as_bytes(),
    };
    
    let serialized_recovery = postcard::to_stdvec(&recovery_data)?;
    header.recovery_len = serialized_recovery.len() as u32;
    ciphertext.extend_from_slice(&serialized_recovery);
    log_info!("Recovery data added, size: {} bytes", serialized_recovery.len());
    
    // Finalize header
    header.header_mac = header.calculate_mac();
    let output_path = input_path.with_extension("underzero");
    
    let mut file_data = Vec::new();
    file_data.extend_from_slice(&header.to_bytes());
    file_data.extend_from_slice(&ciphertext);
    
    log_info!("Writing encrypted folder: {}", output_path.display());
    atomic_write_file(&file_data, &output_path)?;
    
    key_bytes.zeroize();
    ciphertext.zeroize();
    
    log_info!("Folder encryption completed successfully!");
    Ok((output_path, recovery_phrase))
}

pub fn encrypt_folder_and_delete(input_path: &Path, password: &SecretString) -> Result<PathBuf> {
    let output_path = encrypt_folder(input_path, password)?;
    secure_delete_folder(input_path)?;
    Ok(output_path)
}

pub fn encrypt_folder_and_delete_with_recovery(input_path: &Path, password: &SecretString) -> Result<(PathBuf, String)> {
    let (output_path, recovery_phrase) = encrypt_folder_with_recovery(input_path, password)?;
    secure_delete_folder(input_path)?;
    Ok((output_path, recovery_phrase))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;
    
    #[test]
    fn test_is_underzero_file() {
        let dir = tempdir().unwrap();
        let normal_file = dir.path().join("test.txt");
        fs::write(&normal_file, b"test").unwrap();
        assert!(!is_underzero_file(&normal_file));
    }
    
    #[test]
    fn test_password_validation() {
        assert!(validate_password("ValidPass123!").is_ok());
        assert!(validate_password("ValidPass123").is_ok()); // Now passes, only warns
        assert!(validate_password("weak").is_err());
    }
    
    #[test]
    fn test_encrypt_decrypt_roundtrip() {
        let dir = tempdir().unwrap();
        let original_file = dir.path().join("test.txt");
        fs::write(&original_file, b"Hello, world!").unwrap();
        
        let password = SecretString::from("ValidPass123!");
        let (encrypted, _) = encrypt_file_with_recovery(&original_file, &password, false).unwrap();
        
        use super::super::decrypt::decrypt_file;
        let decrypted = decrypt_file(&encrypted, &password).unwrap();
        
        let decrypted_data = fs::read(&decrypted).unwrap();
        assert_eq!(decrypted_data, b"Hello, world!");
    }
}