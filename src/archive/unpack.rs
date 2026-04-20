use std::fs;
use std::path::{Path, Component};
use anyhow::{Result, anyhow};

// Size limits to prevent zip bombs / DoS attacks
//
// Why these limits:
// - 1GB per file: Prevents individual files from exhausting memory
// - 10GB total: Reasonable maximum for consumer use cases
//
// These can be adjusted by modifying the constants below
const MAX_FILE_SIZE: u64 = 1024 * 1024 * 1024; // 1GB per file
const MAX_TOTAL_SIZE: u64 = 10 * 1024 * 1024 * 1024; // 10GB total

/// Check for dangerous path components (prevents zip slip attacks)
fn has_dangerous_components(path: &Path) -> bool {
    for component in path.components() {
        match component {
            Component::ParentDir => return true, // ".." detected
            Component::RootDir => return true,   // Absolute path detected
            _ => continue,
        }
    }
    false
}

/// Unpack a tar archive back to a folder
pub fn unpack_folder(tar_data: &[u8], output_path: &Path) -> Result<()> {
    // First, verify this is actually tar data
    if tar_data.len() < 257 {
        return Err(anyhow!("Tar data is too short to be valid"));
    }
    
    // Check for tar magic bytes at offset 257
    if tar_data.len() > 257 && &tar_data[257..262] == b"ustar" {
        println!("✓ Valid tar archive detected");
    } else {
        return Err(anyhow!("Invalid tar archive - missing ustar header"));
    }
    
    // Create output directory if it doesn't exist
    if !output_path.exists() {
        fs::create_dir_all(output_path)
            .map_err(|e| anyhow!("Failed to create output directory '{}': {}", output_path.display(), e))?;
    } else {
        // If output path exists and is a file, remove it
        if output_path.is_file() {
            eprintln!("Warning: Output path is a file, removing it to create directory: {}", output_path.display());
            fs::remove_file(output_path)
                .map_err(|e| anyhow!("Failed to remove existing file: {}", e))?;
            fs::create_dir_all(output_path)
                .map_err(|e| anyhow!("Failed to create output directory: {}", e))?;
        }
    }
    
    // Create a temporary file for the tar data
    let temp_file = tempfile::NamedTempFile::new()
        .map_err(|e| anyhow!("Failed to create temp file: {}", e))?;
    let temp_path = temp_file.path().to_path_buf();
    
    // Write tar data to temp file
    fs::write(&temp_path, tar_data)
        .map_err(|e| anyhow!("Failed to write temp tar file: {}", e))?;
    
    // Open the temp file for reading
    let tar_file = fs::File::open(&temp_path)
        .map_err(|e| anyhow!("Failed to open temp tar file: {}", e))?;
    
    // Create a new tar archive reader
    let mut tar_archive = tar::Archive::new(tar_file);
    
    // Extract each entry with path validation and size limits
    let mut entry_count = 0;
    let mut total_extracted = 0u64;
    
    for entry in tar_archive.entries()? {
        let mut entry = entry?;
        let entry_path = entry.path()?;
        
        // Check individual file size
        let entry_size = entry.header().size()?;
        if entry_size > MAX_FILE_SIZE {
            return Err(anyhow!("Entry too large: {} bytes (max {} bytes)", entry_size, MAX_FILE_SIZE));
        }
        
        total_extracted += entry_size;
        if total_extracted > MAX_TOTAL_SIZE {
            return Err(anyhow!("Total extracted size exceeds limit of {} bytes", MAX_TOTAL_SIZE));
        }
        
        // CRITICAL: Check for path traversal attacks
        if has_dangerous_components(&entry_path) {
            eprintln!("WARNING: Skipping suspicious path with '..' or absolute path: {}", entry_path.display());
            continue;
        }
        
        let full_path = output_path.join(&entry_path);
        
        // Verify the path is still within output_path (defense in depth)
        if !full_path.starts_with(output_path) {
            eprintln!("WARNING: Skipping path that escapes output directory: {}", entry_path.display());
            continue;
        }
        
        entry_count += 1;
        println!("Extracting: {} -> {}", entry_path.display(), full_path.display());
        
        // Check if it's a directory
        if entry.header().entry_type().is_dir() {
            fs::create_dir_all(&full_path)
                .map_err(|e| anyhow!("Failed to create directory '{}': {}", full_path.display(), e))?;
        } else {
            // Ensure parent directory exists
            if let Some(parent) = full_path.parent() {
                fs::create_dir_all(parent)
                    .map_err(|e| anyhow!("Failed to create parent directory '{}': {}", parent.display(), e))?;
            }
            
            // Extract the file
            let mut file = fs::File::create(&full_path)
                .map_err(|e| anyhow!("Failed to create file '{}': {}", full_path.display(), e))?;
            
            std::io::copy(&mut entry, &mut file)
                .map_err(|e| anyhow!("Failed to write to file '{}': {}", full_path.display(), e))?;
        }
    }
    
    // Clean up temp file
    fs::remove_file(temp_path)
        .map_err(|e| anyhow!("Failed to remove temp file: {}", e))?;
    
    if entry_count == 0 {
        return Err(anyhow!("No entries found in tar archive"));
    }
    
    println!("✅ Successfully extracted {} entries to: {}", entry_count, output_path.display());
    
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use super::super::pack::pack_folder;
    use tempfile::tempdir;
    
    #[test]
    fn test_pack_unpack_roundtrip() {
        let dir = tempdir().unwrap();
        let original_dir = dir.path().join("original");
        fs::create_dir(&original_dir).unwrap();
        
        // Create test files
        fs::write(original_dir.join("test1.txt"), b"Content 1").unwrap();
        fs::write(original_dir.join("test2.txt"), b"Content 2").unwrap();
        
        let sub_dir = original_dir.join("subfolder");
        fs::create_dir(&sub_dir).unwrap();
        fs::write(sub_dir.join("test3.txt"), b"Content 3").unwrap();
        
        // Pack
        let tar_data = pack_folder(&original_dir).unwrap();
        
        // Unpack to a new location
        let unpacked_dir = dir.path().join("unpacked");
        unpack_folder(&tar_data, &unpacked_dir).unwrap();
        
        // Verify files exist
        assert!(unpacked_dir.join("test1.txt").exists());
        assert!(unpacked_dir.join("test2.txt").exists());
        assert!(unpacked_dir.join("subfolder/test3.txt").exists());
        
        // Verify content
        let content = fs::read_to_string(unpacked_dir.join("test1.txt")).unwrap();
        assert_eq!(content, "Content 1");
    }
    
    #[test]
    fn test_unpack_validates_tar_magic() {
        let invalid_data = b"not a tar file";
        let dir = tempdir().unwrap();
        let output = dir.path().join("output");
        
        let result = unpack_folder(invalid_data, &output);
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("ustar"));
    }
    
    #[test]
    fn test_path_traversal_prevention() {
        let malicious_path = Path::new("../../../etc/passwd");
        assert!(has_dangerous_components(malicious_path));
        
        let safe_path = Path::new("safe/file.txt");
        assert!(!has_dangerous_components(safe_path));
    }
}