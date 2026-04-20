// src/logging.rs
use std::sync::Mutex;
use once_cell::sync::Lazy;
use std::fs::OpenOptions;
use std::io::Write;

// Simple file logger - with proper Write import
pub static LOG_FILE: Lazy<Mutex<Option<std::fs::File>>> = Lazy::new(|| Mutex::new(None));

pub fn init_logging() {
    if let Some(mut path) = dirs::data_local_dir() {
        path.push("UnderZero");
        path.push("logs");
        
        let _ = std::fs::create_dir_all(&path);
        path.push(format!("underzero_{}.log", 
            chrono::Local::now().format("%Y%m%d_%H%M%S")));
        
        if let Ok(file) = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path) 
        {
            let mut guard = LOG_FILE.lock().unwrap();
            *guard = Some(file);
            let _ = writeln!(guard.as_mut().unwrap(), "[INFO] Logging initialized");
            let _ = guard.as_mut().unwrap().flush();
        }
    }
}

#[macro_export]
macro_rules! log_error {
    ($($arg:tt)*) => {
        let msg = format!($($arg)*);
        eprintln!("❌ {}", msg);
        log::error!("{}", msg);
        if let Ok(mut guard) = $crate::logging::LOG_FILE.lock() {
            if let Some(ref mut file) = *guard {
                let _ = writeln!(file, "[ERROR] {}", msg);
                let _ = file.flush();
            }
        }
    };
}

#[macro_export]
macro_rules! log_info {
    ($($arg:tt)*) => {
        let msg = format!($($arg)*);
        println!("{}", msg);
        log::info!("{}", msg);
        if let Ok(mut guard) = $crate::logging::LOG_FILE.lock() {
            if let Some(ref mut file) = *guard {
                let _ = writeln!(file, "[INFO] {}", msg);
                let _ = file.flush();
            }
        }
    };
}

#[macro_export]
macro_rules! log_debug {
    ($($arg:tt)*) => {
        let msg = format!($($arg)*);
        log::debug!("{}", msg);
        if let Ok(mut guard) = $crate::logging::LOG_FILE.lock() {
            if let Some(ref mut file) = *guard {
                let _ = writeln!(file, "[DEBUG] {}", msg);
                let _ = file.flush();
            }
        }
    };
}

#[macro_export]
macro_rules! log_warn {
    ($($arg:tt)*) => {
        let msg = format!($($arg)*);
        eprintln!("⚠️ {}", msg);
        log::warn!("{}", msg);
        if let Ok(mut guard) = $crate::logging::LOG_FILE.lock() {
            if let Some(ref mut file) = *guard {
                let _ = writeln!(file, "[WARN] {}", msg);
                let _ = file.flush();
            }
        }
    };
}