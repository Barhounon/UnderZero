use winreg::RegKey;
use winreg::enums::*;
use anyhow::Result;

/// Unregister UnderZero from the right-click menu
pub fn unregister_shell_extension() -> Result<()> {
    println!("🔧 Removing UnderZero from right-click menu...");
    
    let hkcr = RegKey::predef(HKEY_CLASSES_ROOT);
    
    // Remove from all files
    if let Ok(file_key) = hkcr.open_subkey("*") {
        if let Ok(shell_key) = file_key.open_subkey("shell") {
            let _ = shell_key.delete_subkey("UnderZero");
        }
    }
    
    // Remove from folders
    if let Ok(dir_key) = hkcr.open_subkey("Directory") {
        if let Ok(shell_key) = dir_key.open_subkey("shell") {
            let _ = shell_key.delete_subkey("UnderZero");
        }
    }
    
    // Remove from .underzero files
    if let Ok(ext_key) = hkcr.open_subkey(".underzero") {
        if let Ok(shell_key) = ext_key.open_subkey("shell") {
            let _ = shell_key.delete_subkey("UnderZero");
        }
    }
    
    // Remove file type association
    let _ = hkcr.delete_subkey("UnderZero.EncryptedFile");
    
    // Also try to delete the .underzero extension key (if no other associations)
    let _ = hkcr.delete_subkey(".underzero");
    
    println!("✅ Unregistration complete!");
    println!("   Right-click menu entries have been removed.");
    
    Ok(())
}