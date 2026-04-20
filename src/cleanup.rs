use std::panic;
use std::process;

/// Setup a panic hook to ensure clean exit and display user-friendly error messages
pub fn setup_panic_hook() {
    let original_hook = panic::take_hook();
    
    panic::set_hook(Box::new(move |panic_info| {
        // Print a user-friendly error message
        eprintln!("\n");
        eprintln!("╔══════════════════════════════════════════════════════════════════╗");
        eprintln!("║  ❌ UNDERZERO ENCOUNTERED AN UNEXPECTED ERROR                    ║");
        eprintln!("╚══════════════════════════════════════════════════════════════════╝");
        eprintln!("\n");
        
        if let Some(msg) = panic_info.payload().downcast_ref::<&str>() {
            eprintln!("Error: {}", msg);
        } else if let Some(msg) = panic_info.payload().downcast_ref::<String>() {
            eprintln!("Error: {}", msg);
        } else {
            eprintln!("Error: Unknown error occurred");
        }
        
        if let Some(location) = panic_info.location() {
            eprintln!("\nLocation: {}:{}", location.file(), location.line());
        }
        
        eprintln!("\n");
        eprintln!("Please report this error at: https://github.com/yourusername/underzero/issues");
        eprintln!("Include the above error message in your report.");
        eprintln!("\n");
        
        // Call the original hook for debugging
        original_hook(panic_info);
        
        // Exit with error code
        process::exit(1);
    }));
}