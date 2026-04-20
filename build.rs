fn main() {
    // This build script embeds the icon into the .exe file
    
    #[cfg(windows)]
    {
        // Icon embedding is disabled - uncomment if you have an icon file
        // if std::path::Path::new("assets/icon.ico").exists() {
        //     let res = winres::WindowsResource::new();
        //     res.set_icon("assets/icon.ico");
        //     println!("cargo:warning=Icon embedded successfully");
        // } else {
        //     println!("cargo:warning=Icon file not found at assets/icon.ico");
        // }
        
        // Compile the resource file (currently disabled since icon embedding is off)
        // When re-enabling, uncomment the line below
        // if let Err(e) = res.compile() {
        //     eprintln!("Warning: Failed to compile Windows resources: {}", e);
        // }
        
        println!("cargo:warning=Icon embedding disabled - no icon will be embedded");
    }
    
    println!("cargo:rerun-if-changed=assets/icon.ico");
    println!("cargo:rerun-if-changed=build.rs");
}