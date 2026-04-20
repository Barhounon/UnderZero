use std::fs;
use std::path::Path;
use anyhow::{Result, anyhow};
use walkdir::WalkDir;
use tempfile::NamedTempFile;

/// Pack a folder into a tar archive (in memory) with secure temp handling
pub fn pack_folder(folder_path: &Path) -> Result<Vec<u8>> {
    if !folder_path.is_dir() {
        return Err(anyhow!("Path is not a directory: {}", folder_path.display()));
    }
    
    // Check if directory is empty
    let mut has_contents = false;
    for _entry in WalkDir::new(folder_path)
        .max_depth(1)
        .into_iter()
        .filter_map(|e| e.ok())
        .skip(1) // Skip the directory itself
    {
        has_contents = true;
        break;
    }
    
    if !has_contents {
        return Err(anyhow!("Directory is empty - nothing to pack: {}", folder_path.display()));
    }
    
    // Create a temporary file for the tar archive
    let temp_file = NamedTempFile::new()
        .map_err(|e| anyhow!("Failed to create temp file: {}", e))?;
    let temp_path = temp_file.path().to_path_buf();
    
    let tar_file = fs::File::create(&temp_path)
        .map_err(|e| anyhow!("Failed to create tar file: {}", e))?;
    let mut tar_builder = tar::Builder::new(tar_file);
    
    let mut file_count = 0;
    let mut symlink_count = 0;
    let mut has_printed_symlink_warning = false;
    
    // Walk through all files in the folder
    for entry in WalkDir::new(folder_path)
        .follow_links(false) // Don't follow symlinks to avoid loops
        .into_iter()
        .filter_map(|e| e.ok())
    {
        let path = entry.path();
        
        // Skip the directory itself
        if path == folder_path {
            continue;
        }
        
        // Get relative path inside the archive
        let relative_path = match path.strip_prefix(folder_path) {
            Ok(p) => p,
            Err(e) => {
                eprintln!("Warning: Failed to get relative path for {}: {}", path.display(), e);
                continue;
            }
        };
        
        // Check if it's a symlink
        let metadata = match path.symlink_metadata() {
            Ok(m) => m,
            Err(e) => {
                eprintln!("Warning: Failed to read metadata for {}: {}", path.display(), e);
                continue;
            }
        };
        
        if metadata.is_file() && !metadata.is_symlink() {
            // Regular file - add to tar
            tar_builder.append_path_with_name(path, relative_path)
                .map_err(|e| anyhow!("Failed to add file '{}' to archive: {}", relative_path.display(), e))?;
            file_count += 1;
        } else if metadata.is_dir() {
            // Directory entry
            tar_builder.append_dir(relative_path, path)
                .map_err(|e| anyhow!("Failed to add directory '{}' to archive: {}", relative_path.display(), e))?;
        } else if metadata.is_symlink() {
            // Print warning only once and only if we actually encounter symlinks
            #[cfg(windows)]
            if !has_printed_symlink_warning {
                eprintln!("Note: Windows symlinks require Developer Mode or Administrator privileges to be included.");
                has_printed_symlink_warning = true;
            }
            
            // Handle symlinks - follow them or skip with warning
            if let Ok(target) = fs::read_link(path) {
                eprintln!("Warning: Skipping symlink '{}' -> '{}'", relative_path.display(), target.display());
                symlink_count += 1;
            } else {
                eprintln!("Warning: Skipping broken symlink '{}'", relative_path.display());
                symlink_count += 1;
            }
        } else {
            // Other file types (sockets, pipes, device files) - skip
            eprintln!("Warning: Skipping special file '{}' (not a regular file or directory)", relative_path.display());
        }
    }
    
    if file_count == 0 {
        return Err(anyhow!("No valid files found to pack in directory: {} ({} symlinks skipped)", 
            folder_path.display(), symlink_count));
    }
    
    if symlink_count > 0 {
        eprintln!("Note: Skipped {} symlink(s) during packing", symlink_count);
    }
    
    // Finalize the tar archive
    tar_builder.finish()
        .map_err(|e| anyhow!("Failed to finalize tar archive: {}", e))?;
    
    // Read the tar file into memory
    let tar_data = fs::read(&temp_path)
        .map_err(|e| anyhow!("Failed to read tar file: {}", e))?;
    
    // Clean up the temp file
    fs::remove_file(&temp_path)?;
    
    Ok(tar_data)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;
    
    #[test]
    fn test_pack_folder() {
        let dir = tempdir().unwrap();
        let test_dir = dir.path().join("test_folder");
        fs::create_dir(&test_dir).unwrap();
        
        let file1 = test_dir.join("file1.txt");
        fs::write(&file1, b"Hello").unwrap();
        
        let tar_data = pack_folder(&test_dir).unwrap();
        assert!(tar_data.len() > 0);
    }
    
    #[test]
    fn test_pack_empty_folder_fails() {
        let dir = tempdir().unwrap();
        let empty_dir = dir.path().join("empty");
        fs::create_dir(&empty_dir).unwrap();
        
        let result = pack_folder(&empty_dir);
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("empty"));
    }
}