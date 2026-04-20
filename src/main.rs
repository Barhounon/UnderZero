use std::io::Write;
mod crypto;
mod archive;
mod gui;
mod shell;
mod cleanup;
mod logging;

use std::path::PathBuf;
use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(name = "underzero")]
#[command(about = "UnderZero - Military-grade encryption for everyone")]
#[command(version = "1.0.0")]
#[command(author = "UnderZero Team")]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Encrypt a file or folder (opens GUI)
    Encrypt { 
        /// Path to the file or folder to encrypt
        path: PathBuf 
    },
    
    /// Decrypt a .underzero file (opens GUI)
    Decrypt { 
        /// Path to the .underzero file to decrypt
        path: PathBuf 
    },
    
    /// Register right-click menu (requires Administrator)
    Register,
    
    /// Unregister right-click menu (requires Administrator)
    Unregister,
    
    /// Run security benchmark to test system performance
    Benchmark,
}

fn main() {
    // Platform check for Windows-only features
    #[cfg(not(windows))]
    {
        let cli = Cli::parse();
        if let Commands::Register | Commands::Unregister = cli.command {
            eprintln!("❌ UnderZero: The 'register' and 'unregister' commands are only supported on Windows.");
            eprintln!("   The core encryption/decryption and GUI still work on other platforms.");
            std::process::exit(1);
        }
    }

    // Initialize logging system
    logging::init_logging();
    
    // Initialize env_logger as fallback
    let _ = env_logger::try_init();
    
    // Setup panic hook for cleanup and better error messages
    cleanup::setup_panic_hook();
    
    // Parse command line arguments
    let cli = Cli::parse();
    
    // Handle the command
    match cli.command {
        Commands::Encrypt { path } => {
            if !path.exists() {
                eprintln!("❌ Error: File or folder not found: {}", path.display());
                std::process::exit(1);
            }
            
            // Show warning for large files
            if let Ok(metadata) = std::fs::metadata(&path) {
                let size_mb = metadata.len() as f64 / (1024.0 * 1024.0);
                if size_mb >= 500.0 && !path.is_dir() {
                    eprintln!("⚠️  Warning: Large file ({:.1} MB). Encryption will load entire file into memory.", size_mb);
                    eprintln!("    Files > 2 GB may cause out-of-memory errors.");
                }
            }
            
            let is_folder = path.is_dir();
            let path_str = path.to_string_lossy().to_string();
            
            log_info!("Starting encryption GUI for: {}", path_str);
            gui::EncryptWindow::show(path_str, is_folder);
        }
        
        Commands::Decrypt { path } => {
            if !path.exists() {
                eprintln!("❌ Error: File not found: {}", path.display());
                std::process::exit(1);
            }
            
            if !path.is_file() {
                eprintln!("❌ Error: Path is not a file: {}", path.display());
                std::process::exit(1);
            }
            
            if path.extension().and_then(|e| e.to_str()) != Some("underzero") {
                eprintln!("❌ Error: File does not have .underzero extension: {}", path.display());
                eprintln!("   Only files with .underzero extension can be decrypted.");
                std::process::exit(1);
            }
            
            let path_str = path.to_string_lossy().to_string();
            log_info!("Starting decryption GUI for: {}", path_str);
            gui::DecryptWindow::show(path_str);
        }
        
        Commands::Register => {
            println!("\n⚠️  Administrator privileges required to register right-click menu.");
            println!("   Please run this command as Administrator.\n");
            
            match shell::register_shell_extension() {
                Ok(_) => {
                    println!("\n✅ Right-click menu registered successfully!");
                    println!("   You can now right-click any file or folder to encrypt/decrypt.");
                    println!("\n   Note: You may need to restart Explorer or log off/on for changes to take effect.\n");
                    log_info!("Shell extension registered successfully");
                }
                Err(e) => {
                    eprintln!("\n❌ Failed to register: {}", e);
                    eprintln!("   Make sure you are running as Administrator.");
                    eprintln!("   Right-click on your terminal or .exe and select 'Run as administrator'.\n");
                    log_error!("Failed to register shell extension: {}", e);
                    std::process::exit(1);
                }
            }
        }
        
        Commands::Unregister => {
            println!("\n⚠️  Administrator privileges required to remove right-click menu.");
            println!("   Please run this command as Administrator.\n");
            
            match shell::unregister_shell_extension() {
                Ok(_) => {
                    println!("\n✅ Right-click menu removed successfully!");
                    println!("   You may need to restart Explorer for changes to take effect.\n");
                    log_info!("Shell extension unregistered successfully");
                }
                Err(e) => {
                    eprintln!("\n❌ Failed to unregister: {}", e);
                    eprintln!("   Make sure you are running as Administrator.\n");
                    log_error!("Failed to unregister shell extension: {}", e);
                    std::process::exit(1);
                }
            }
        }
        
        Commands::Benchmark => {
            println!("\n🔐 UnderZero Security Benchmark");
            println!("================================");
            println!("Running key derivation benchmark to test your system...\n");
            
            match crypto::kdf::Argon2Config::benchmark() {
                Ok(duration) => {
                    println!("\n✅ Benchmark complete!");
                    println!("   Key derivation time: {:?}", duration);
                    println!();
                    
                    if duration.as_millis() < 50 {
                        println!("   💪 Your system is very fast!");
                        println!("   For maximum security, consider increasing memory cost to 32768 (32MB)");
                    } else if duration.as_millis() < 200 {
                        println!("   👍 Your system has good performance.");
                        println!("   Current settings provide strong security for this system.");
                    } else if duration.as_millis() < 500 {
                        println!("   ✓ Your system is adequate for secure encryption.");
                        println!("   Encryption/decryption will take a few seconds per file.");
                    } else {
                        println!("   ⚠️  Your system is slower than average.");
                        println!("   Current settings are optimized for compatibility.");
                        println!("   Encryption may take 5-10 seconds per file.");
                    }
                    println!();
                }
                Err(e) => {
                    eprintln!("\n❌ Benchmark failed: {}", e);
                    std::process::exit(1);
                }
            }
        }
    }
}