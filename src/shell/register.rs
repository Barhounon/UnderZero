//! Windows shell extension registration (right-click menu).
//! This module is Windows-only and requires Administrator privileges.
use winreg::RegKey;
use winreg::enums::*;
use anyhow::{Result, anyhow};
use std::env;
use std::process::Command;
use std::collections::VecDeque;

/// Check if running as Administrator on Windows using safe methods
#[cfg(windows)]
fn is_admin() -> bool {
    // Use PowerShell to check elevation (no extra dependencies)
    let output = Command::new("powershell.exe")
        .args([
            "-Command",
            "([Security.Principal.WindowsPrincipal] [Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)"
        ])
        .output();
    
    match output {
        Ok(out) => String::from_utf8_lossy(&out.stdout).trim() == "True",
        Err(_) => false,
    }
}

/// Rollback helper for registry operations
struct RegistryRollback {
    keys_created: VecDeque<String>,
    values_set: VecDeque<(String, String)>,
}

impl RegistryRollback {
    fn new() -> Self {
        Self {
            keys_created: VecDeque::new(),
            values_set: VecDeque::new(),
        }
    }
    
    fn record_key_created(&mut self, key_path: String) {
        self.keys_created.push_front(key_path);
    }
    
    fn record_value_set(&mut self, key_path: String, value_name: String) {
        self.values_set.push_front((key_path, value_name));
    }
    
    fn rollback(&self) {
        println!("Rolling back registry changes...");
        
        // Delete values first
        for (key_path, value_name) in &self.values_set {
            if let Ok(key) = RegKey::predef(HKEY_CLASSES_ROOT).open_subkey(key_path) {
                let _ = key.delete_value(value_name);
            }
        }
        
        // Delete keys
        for key_path in &self.keys_created {
            let _ = RegKey::predef(HKEY_CLASSES_ROOT).delete_subkey_all(key_path);
        }
    }
}

impl Drop for RegistryRollback {
    fn drop(&mut self) {
        // Rollback is explicit, not automatic
    }
}

/// Register UnderZero in the Windows right-click menu with rollback support
pub fn register_shell_extension() -> Result<()> {
    println!("🔧 Registering UnderZero right-click menu...");
    let mut rollback = RegistryRollback::new();
    
    // Check for administrator privileges
    #[cfg(windows)]
    if !is_admin() {
        return Err(anyhow!(
            "\n╔══════════════════════════════════════════════════════════════╗\n\
              ║  ❌ ADMINISTRATOR PRIVILEGES REQUIRED ❌                        ║\n\
              ╠══════════════════════════════════════════════════════════════╣\n\
              ║  To register right-click menu, you need to run this command  ║\n\
              ║  as Administrator.                                            ║\n\
              ║                                                              ║\n\
              ║  Please:                                                      ║\n\
              ║  1. Close this window                                         ║\n\
              ║  2. Right-click on your terminal or .exe                      ║\n\
              ║  3. Select 'Run as administrator'                             ║\n\
              ║  4. Try again                                                 ║\n\
              ╚══════════════════════════════════════════════════════════════╝\n"
        ));
    }
    
    // Get the path to the current executable
    let exe_path = env::current_exe()
        .map_err(|e| anyhow!("Failed to get executable path: {}", e))?;
    
    let exe_path_str = exe_path.to_string_lossy().to_string();
    
    println!("Installing for: {}", exe_path_str);
    
    // Register for all files (*)
    if let Err(e) = register_for_file_type("*", &exe_path_str, "Encrypt with UnderZero", "encrypt", &mut rollback) {
        rollback.rollback();
        return Err(e);
    }
    
    // Register for folders (Directory)
    if let Err(e) = register_for_folder(&exe_path_str, &mut rollback) {
        rollback.rollback();
        return Err(e);
    }
    
    // Register for .underzero files (decrypt)
    if let Err(e) = register_for_underzero_files(&exe_path_str, &mut rollback) {
        rollback.rollback();
        return Err(e);
    }
    
    println!("\n✅ Registration complete!");
    println!("   You can now right-click any file or folder to encrypt/decrypt.\n");
    
    Ok(())
}

/// Register for a specific file type
fn register_for_file_type(
    extension: &str, 
    exe_path: &str, 
    menu_text: &str, 
    command: &str,
    rollback: &mut RegistryRollback,
) -> Result<()> {
    let hkcr = RegKey::predef(HKEY_CLASSES_ROOT);
    
    // Track paths for rollback
    let _file_key_path = extension.to_string();
    let shell_key_path = format!("{}\\shell", extension);
    let underzero_key_path = format!("{}\\shell\\UnderZero", extension);
    let command_key_path = format!("{}\\shell\\UnderZero\\command", extension);
    
    rollback.record_key_created(command_key_path.clone());
    rollback.record_key_created(underzero_key_path.clone());
    rollback.record_key_created(shell_key_path.clone());
    
    // Open or create the key for this file type
    let (file_key, _) = hkcr.create_subkey(extension)
        .map_err(|e| anyhow!("Failed to create key for {}: {}", extension, e))?;
    
    // Create the shell key
    let (shell_key, _) = file_key.create_subkey("shell")
        .map_err(|e| anyhow!("Failed to create shell key: {}", e))?;
    
    // Create the UnderZero key under shell
    let (underzero_key, _) = shell_key.create_subkey("UnderZero")
        .map_err(|e| anyhow!("Failed to create UnderZero key: {}", e))?;
    
    // Set the menu text
    underzero_key.set_value("", &menu_text)
        .map_err(|e| anyhow!("Failed to set menu text: {}", e))?;
    rollback.record_value_set(underzero_key_path.clone(), "".to_string());
    
    // Set icon (use the exe itself as icon source)
    let icon_value = format!("{},0", exe_path);
    let _ = underzero_key.set_value("Icon", &icon_value);
    rollback.record_value_set(underzero_key_path, "Icon".to_string());
    
    // Create the command key
    let (command_key, _) = underzero_key.create_subkey("command")
        .map_err(|e| anyhow!("Failed to create command key: {}", e))?;
    
    // Set the command to run
    let command_line = format!("\"{}\" {} \"%1\"", exe_path, command);
    command_key.set_value("", &command_line)
        .map_err(|e| anyhow!("Failed to set command: {}", e))?;
    rollback.record_value_set(command_key_path, "".to_string());
    
    println!("  ✓ Registered for {} files", extension);
    Ok(())
}

/// Register for folders
fn register_for_folder(exe_path: &str, rollback: &mut RegistryRollback) -> Result<()> {
    let hkcr = RegKey::predef(HKEY_CLASSES_ROOT);
    
    // Track paths for rollback
    let _dir_key_path = "Directory".to_string();
    let shell_key_path = "Directory\\shell".to_string();
    let underzero_key_path = "Directory\\shell\\UnderZero".to_string();
    let command_key_path = "Directory\\shell\\UnderZero\\command".to_string();
    
    rollback.record_key_created(command_key_path.clone());
    rollback.record_key_created(underzero_key_path.clone());
    rollback.record_key_created(shell_key_path.clone());
    
    // Open or create the Directory key
    let (dir_key, _) = hkcr.create_subkey("Directory")
        .map_err(|e| anyhow!("Failed to create Directory key: {}", e))?;
    
    // Create the shell key
    let (shell_key, _) = dir_key.create_subkey("shell")
        .map_err(|e| anyhow!("Failed to create shell key for Directory: {}", e))?;
    
    // Create the UnderZero key
    let (underzero_key, _) = shell_key.create_subkey("UnderZero")
        .map_err(|e| anyhow!("Failed to create UnderZero key for Directory: {}", e))?;
    
    // Set the menu text
    underzero_key.set_value("", &"Encrypt Folder with UnderZero")
        .map_err(|e| anyhow!("Failed to set menu text for Directory: {}", e))?;
    rollback.record_value_set(underzero_key_path.clone(), "".to_string());
    
    // Set icon
    let icon_value = format!("{},0", exe_path);
    let _ = underzero_key.set_value("Icon", &icon_value);
    rollback.record_value_set(underzero_key_path, "Icon".to_string());
    
    // Create the command key
    let (command_key, _) = underzero_key.create_subkey("command")
        .map_err(|e| anyhow!("Failed to create command key for Directory: {}", e))?;
    
    // Set the command
    let command_line = format!("\"{}\" encrypt \"%1\"", exe_path);
    command_key.set_value("", &command_line)
        .map_err(|e| anyhow!("Failed to set command for Directory: {}", e))?;
    rollback.record_value_set(command_key_path, "".to_string());
    
    println!("  ✓ Registered for folders");
    Ok(())
}

/// Register for .underzero files (decrypt)
fn register_for_underzero_files(exe_path: &str, rollback: &mut RegistryRollback) -> Result<()> {
    let hkcr = RegKey::predef(HKEY_CLASSES_ROOT);
    
    // Track paths for rollback
    let ext_key_path = ".underzero".to_string();
    let filetype_key_path = "UnderZero.EncryptedFile".to_string();
    let shell_key_path = "UnderZero.EncryptedFile\\shell".to_string();
    let underzero_key_path = "UnderZero.EncryptedFile\\shell\\UnderZero".to_string();
    let command_key_path = "UnderZero.EncryptedFile\\shell\\UnderZero\\command".to_string();
    
    rollback.record_key_created(command_key_path.clone());
    rollback.record_key_created(underzero_key_path.clone());
    rollback.record_key_created(shell_key_path.clone());
    rollback.record_key_created(filetype_key_path.clone());
    rollback.record_key_created(ext_key_path.clone());
    
    // First, create the .underzero file association
    let (underzero_ext_key, _) = hkcr.create_subkey(".underzero")
        .map_err(|e| anyhow!("Failed to create .underzero key: {}", e))?;
    
    // Set the file type name
    underzero_ext_key.set_value("", &"UnderZero.EncryptedFile")
        .map_err(|e| anyhow!("Failed to set file type name: {}", e))?;
    rollback.record_value_set(ext_key_path, "".to_string());
    
    // Create the file type key
    let (filetype_key, _) = hkcr.create_subkey("UnderZero.EncryptedFile")
        .map_err(|e| anyhow!("Failed to create file type key: {}", e))?;
    
    // Set description
    filetype_key.set_value("", &"UnderZero Encrypted File")
        .map_err(|e| anyhow!("Failed to set description: {}", e))?;
    rollback.record_value_set(filetype_key_path.clone(), "".to_string());
    
    // Create shell key
    let (shell_key, _) = filetype_key.create_subkey("shell")
        .map_err(|e| anyhow!("Failed to create shell key for file type: {}", e))?;
    
    // Create UnderZero key
    let (underzero_key, _) = shell_key.create_subkey("UnderZero")
        .map_err(|e| anyhow!("Failed to create UnderZero key for file type: {}", e))?;
    
    // Set menu text
    underzero_key.set_value("", &"Decrypt with UnderZero")
        .map_err(|e| anyhow!("Failed to set decrypt menu text: {}", e))?;
    rollback.record_value_set(underzero_key_path.clone(), "".to_string());
    
    // Set icon
    let icon_value = format!("{},0", exe_path);
    let _ = underzero_key.set_value("Icon", &icon_value);
    rollback.record_value_set(underzero_key_path, "Icon".to_string());
    
    // Create command key
    let (command_key, _) = underzero_key.create_subkey("command")
        .map_err(|e| anyhow!("Failed to create command key for decrypt: {}", e))?;
    
    // Set command
    let command_line = format!("\"{}\" decrypt \"%1\"", exe_path);
    command_key.set_value("", &command_line)
        .map_err(|e| anyhow!("Failed to set decrypt command: {}", e))?;
    rollback.record_value_set(command_key_path, "".to_string());
    
    println!("  ✓ Registered for .underzero files");
    Ok(())
}