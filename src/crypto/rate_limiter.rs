use anyhow::{Result, anyhow};
use std::time::{SystemTime, UNIX_EPOCH};
use std::fs;
use std::path::PathBuf;
use serde::{Serialize, Deserialize};

const RATE_LIMIT_FILE: &str = "underzero_rate_limit.json";
const MAX_ATTEMPTS: usize = 5;
const WINDOW_SECONDS: u64 = 60;
const GLOBAL_COOLDOWN_SECONDS: u64 = 5; // Even if file is deleted, must wait 5 seconds

#[derive(Serialize, Deserialize)]
struct RateLimitData {
    attempts: Vec<u64>, // Unix timestamps in seconds
}

impl RateLimitData {
    fn new() -> Self {
        Self { attempts: Vec::new() }
    }
    
    fn clean_old_attempts(&mut self, now_secs: u64) {
        let cutoff = now_secs.saturating_sub(WINDOW_SECONDS);
        self.attempts.retain(|&ts| ts > cutoff);
    }
}

/// Persistent rate limiter to prevent brute force attacks across app restarts
pub struct PersistentRateLimiter {
    file_path: PathBuf,
}

impl PersistentRateLimiter {
    pub fn new() -> Self {
        let mut path = dirs::data_local_dir().unwrap_or_else(|| PathBuf::from("."));
        path.push("UnderZero");
        let _ = fs::create_dir_all(&path);
        path.push(RATE_LIMIT_FILE);
        
        Self { file_path: path }
    }
    
    fn load_data(&self) -> RateLimitData {
        match fs::read_to_string(&self.file_path) {
            Ok(content) => serde_json::from_str(&content).unwrap_or_else(|_| RateLimitData::new()),
            Err(_) => RateLimitData::new(),
        }
    }
    
    fn save_data(&self, data: &RateLimitData) {
        if let Ok(content) = serde_json::to_string(data) {
            let _ = fs::write(&self.file_path, content);
        }
    }
    
    fn get_last_attempt_time(&self) -> Option<u64> {
        let timestamp_path = self.file_path.with_extension("timestamp");
        fs::read_to_string(timestamp_path)
            .ok()
            .and_then(|s| s.parse().ok())
    }
    
    fn store_last_attempt_time(&self, time: u64) {
        let timestamp_path = self.file_path.with_extension("timestamp");
        let _ = fs::write(timestamp_path, time.to_string());
    }
    
    pub fn check_and_record(&mut self) -> Result<()> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|e| anyhow!("Time error: {}", e))?
            .as_secs();
        
        // Always check for global cooldown based on system state
        if let Some(last_attempt_file) = self.get_last_attempt_time() {
            let time_since_last = now.saturating_sub(last_attempt_file);
            if time_since_last < GLOBAL_COOLDOWN_SECONDS {
                return Err(anyhow!(
                    "Please wait {} seconds before trying again.",
                    GLOBAL_COOLDOWN_SECONDS - time_since_last
                ));
            }
        }
        
        let mut data = self.load_data();
        data.clean_old_attempts(now);
        
        if data.attempts.len() >= MAX_ATTEMPTS {
            if let Some(&oldest) = data.attempts.first() {
                let wait_seconds = WINDOW_SECONDS.saturating_sub(now - oldest);
                return Err(anyhow!(
                    "Too many failed attempts. Please wait {} seconds before trying again.",
                    wait_seconds
                ));
            }
        }
        
        data.attempts.push(now);
        self.save_data(&data);
        self.store_last_attempt_time(now);
        Ok(())
    }
    
    #[allow(dead_code)]
    pub fn reset(&mut self) {
        let _ = fs::remove_file(&self.file_path);
        let _ = fs::remove_file(self.file_path.with_extension("timestamp"));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    
    #[test]
    fn test_persistent_rate_limiter() {
        let mut limiter = PersistentRateLimiter::new();
        limiter.reset(); // Start fresh
        
        // First 5 attempts should succeed
        for _ in 0..5 {
            assert!(limiter.check_and_record().is_ok());
        }
        
        // 6th attempt should fail
        assert!(limiter.check_and_record().is_err());
        
        // Reset for cleanup
        limiter.reset();
    }
}