// tests/integration_test.rs
use std::path::PathBuf;
use std::fs;
use tempfile::tempdir;
use secrecy::SecretString;
use underzero::crypto::{
    encrypt_file_and_delete_with_recovery,
    encrypt_folder_and_delete_with_recovery,
    smart_decrypt,
};

// Note: You'll need to add `pub use crypto::*;` in your lib.rs or create one

#[test]
fn test_full_file_encrypt_decrypt_cycle() {
    let dir = tempdir().unwrap();
    let original_file = dir.path().join("secret.txt");
    fs::write(&original_file, b"This is super secret content!").unwrap();
    
    let password = SecretString::from("StrongP@ssw0rd123!");
    
    // Encrypt
    let (encrypted, recovery_phrase) = encrypt_file_and_delete_with_recovery(
        &original_file, 
        &password
    ).unwrap();
    
    assert!(encrypted.exists());
    assert!(encrypted.extension().unwrap() == "underzero");
    assert!(!original_file.exists()); // Original should be deleted
    
    // Decrypt with password
    let decrypted = smart_decrypt(&encrypted, &password, true).unwrap();
    assert!(decrypted.exists());
    
    let content = fs::read_to_string(&decrypted).unwrap();
    assert_eq!(content, "This is super secret content!");
    
    // Encrypted file should be gone after decrypt with delete=true
    assert!(!encrypted.exists());
}

#[test]
fn test_recovery_phrase_decryption() {
    let dir = tempdir().unwrap();
    let original_file = dir.path().join("recovery_test.txt");
    fs::write(&original_file, b"Recover me!").unwrap();
    
    let password = SecretString::from("AnotherP@ssw0rd456!");
    
    // Encrypt with recovery phrase
    let (encrypted, recovery_phrase) = encrypt_file_and_delete_with_recovery(
        &original_file, 
        &password
    ).unwrap();
    
    // Decrypt using recovery phrase (not the original password)
    let recovery_secret = SecretString::from(recovery_phrase);
    let decrypted = smart_decrypt(&encrypted, &recovery_secret, true).unwrap();
    
    let content = fs::read_to_string(&decrypted).unwrap();
    assert_eq!(content, "Recover me!");
}

#[test]
fn test_folder_encrypt_decrypt_cycle() {
    let dir = tempdir().unwrap();
    let original_folder = dir.path().join("test_folder");
    fs::create_dir(&original_folder).unwrap();
    fs::write(original_folder.join("file1.txt"), b"Content 1").unwrap();
    fs::write(original_folder.join("file2.txt"), b"Content 2").unwrap();
    
    let subfolder = original_folder.join("sub");
    fs::create_dir(&subfolder).unwrap();
    fs::write(subfolder.join("deep.txt"), b"Deep content").unwrap();
    
    let password = SecretString::from("FolderP@ssw0rd789!");
    
    // Encrypt folder with recovery
    let (encrypted, recovery_phrase) = encrypt_folder_and_delete_with_recovery(
        &original_folder, 
        &password
    ).unwrap();
    
    assert!(encrypted.exists());
    assert!(!original_folder.exists());
    
    // Decrypt with recovery phrase
    let recovery_secret = SecretString::from(recovery_phrase);
    let decrypted = smart_decrypt(&encrypted, &recovery_secret, true).unwrap();
    
    assert!(decrypted.is_dir());
    assert!(decrypted.join("file1.txt").exists());
    assert!(decrypted.join("file2.txt").exists());
    assert!(decrypted.join("sub/deep.txt").exists());
    
    let content = fs::read_to_string(decrypted.join("file1.txt")).unwrap();
    assert_eq!(content, "Content 1");
}

#[test]
fn test_wrong_password_fails() {
    let dir = tempdir().unwrap();
    let original_file = dir.path().join("wrong_test.txt");
    fs::write(&original_file, b"Secret").unwrap();
    
    let correct_password = SecretString::from("CorrectP@ss123!");
    let wrong_password = SecretString::from("WrongP@ss123!");
    
    let (encrypted, _) = encrypt_file_and_delete_with_recovery(
        &original_file, 
        &correct_password
    ).unwrap();
    
    let result = smart_decrypt(&encrypted, &wrong_password, true);
    assert!(result.is_err());
}

#[test]
fn test_corrupted_file_detection() {
    let dir = tempdir().unwrap();
    let original_file = dir.path().join("corrupt_test.txt");
    fs::write(&original_file, b"Secret").unwrap();
    
    let password = SecretString::from("CorruptP@ss123!");
    
    let (encrypted, _) = encrypt_file_and_delete_with_recovery(
        &original_file, 
        &password
    ).unwrap();
    
    // Corrupt the file by writing garbage at the end
    let mut file = fs::OpenOptions::new()
        .write(true)
        .append(true)
        .open(&encrypted)
        .unwrap();
    use std::io::Write;
    file.write_all(b"GARBAGE").unwrap();
    drop(file);
    
    let result = smart_decrypt(&encrypted, &password, true);
    assert!(result.is_err());
    let err_msg = result.unwrap_err().to_string();
    assert!(err_msg.contains("corrupted") || err_msg.contains("integrity"));
}