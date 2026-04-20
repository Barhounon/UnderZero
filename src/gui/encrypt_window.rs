use eframe::egui;
use std::sync::mpsc;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::thread;
use secrecy::SecretString;
use zeroize::Zeroize;
use crate::crypto::{encrypt_file_and_delete, encrypt_file_and_delete_with_recovery, encrypt_folder_and_delete, encrypt_folder_and_delete_with_recovery};

pub struct EncryptWindow {
    password: String,
    confirm_password: String,
    show_password: bool,
    generate_recovery: bool,
    is_encrypting: bool,
    is_complete: bool,
    has_error: bool,
    progress: f32,
    status_message: String,
    error_message: Option<String>,
    recovery_phrase: Option<SecretString>,
    show_recovery_modal: bool,
    recovery_phrase_to_show: Option<SecretString>,
    target_path: String,          // New: store path for size warning
    is_folder: bool,
}

impl Drop for EncryptWindow {
    fn drop(&mut self) {
        self.password.zeroize();
        self.confirm_password.zeroize();
    }
}

impl EncryptWindow {
    pub fn new(target_path: String, is_folder: bool) -> Self {
        Self {
            password: String::new(),
            confirm_password: String::new(),
            show_password: false,
            generate_recovery: false,
            is_encrypting: false,
            is_complete: false,
            has_error: false,
            progress: 0.0,
            status_message: "Ready".to_string(),
            error_message: None,
            recovery_phrase: None,
            show_recovery_modal: false,
            recovery_phrase_to_show: None,
            target_path,
            is_folder,
        }
    }

    fn is_password_valid(&self) -> bool {
        let password = &self.password;
        if password.len() < 12 { return false; }
        if !password.chars().any(|c| c.is_uppercase()) { return false; }
        if !password.chars().any(|c| c.is_lowercase()) { return false; }
        if !password.chars().any(|c| c.is_ascii_digit()) { return false; }
        // Special character no longer required for validity
        true
    }

    fn password_has_special(&self) -> bool {
        let special_chars = "!@#$%^&*()_+-=[]{}|;:,.<>?/~";
        self.password.chars().any(|c| special_chars.contains(c))
    }

    fn show_password_requirements(&self, ui: &mut egui::Ui) {
        ui.add_space(5.0);
        ui.colored_label(egui::Color32::GRAY, "📋 Password requirements:");
        let password = &self.password;
        
        let len_ok = password.len() >= 12;
        ui.colored_label(if len_ok { egui::Color32::GREEN } else { egui::Color32::RED }, 
            format!("  {} At least 12 characters (current: {})", if len_ok { "✓" } else { "✗" }, password.len()));
        
        let upper_ok = password.chars().any(|c| c.is_uppercase());
        ui.colored_label(if upper_ok { egui::Color32::GREEN } else { egui::Color32::RED },
            format!("  {} Uppercase letter (A-Z)", if upper_ok { "✓" } else { "✗" }));
        
        let lower_ok = password.chars().any(|c| c.is_lowercase());
        ui.colored_label(if lower_ok { egui::Color32::GREEN } else { egui::Color32::RED },
            format!("  {} Lowercase letter (a-z)", if lower_ok { "✓" } else { "✗" }));
        
        let digit_ok = password.chars().any(|c| c.is_ascii_digit());
        ui.colored_label(if digit_ok { egui::Color32::GREEN } else { egui::Color32::RED },
            format!("  {} Number (0-9)", if digit_ok { "✓" } else { "✗" }));
        
        let special_ok = self.password_has_special();
        ui.colored_label(if special_ok { egui::Color32::GREEN } else { egui::Color32::YELLOW },
            format!("  {} Special character (recommended)", if special_ok { "✓" } else { "⚠️" }));
        
        if !password.is_empty() && self.is_password_valid() {
            ui.add_space(5.0);
            ui.colored_label(egui::Color32::GREEN, "✅ Password meets minimum requirements!");
            if !special_ok {
                ui.colored_label(egui::Color32::YELLOW, "⚠️ For better security, add a special character (e.g., !@#$%^&*)");
            }
        }
    }

    fn show_large_file_warning(&self, ui: &mut egui::Ui) {
        if self.is_folder { return; } // Only check files, folders can be large but are packed
        if let Ok(metadata) = std::fs::metadata(&self.target_path) {
            let size_mb = metadata.len() as f64 / (1024.0 * 1024.0);
            if size_mb >= 500.0 {
                ui.colored_label(egui::Color32::YELLOW, 
                    format!("⚠️ WARNING: Large file detected ({:.1} MB).", size_mb));
                ui.colored_label(egui::Color32::YELLOW, 
                    "   Encryption will load the entire file into memory.");
                ui.colored_label(egui::Color32::YELLOW, 
                    "   Files > 2 GB may cause out-of-memory errors.");
                ui.add_space(10.0);
            }
        }
    }

    pub fn show(target_path: String, is_folder: bool) {
        let mut window = EncryptWindow::new(target_path, is_folder);
        
        let complete_flag = Arc::new(AtomicBool::new(false));
        let error_flag = Arc::new(AtomicBool::new(false));
        let progress_value = Arc::new(AtomicU32::new(0));
        
        let complete_flag_clone = complete_flag.clone();
        let error_flag_clone = error_flag.clone();
        let progress_clone = progress_value.clone();
        
        let (recovery_tx, recovery_rx) = mpsc::channel();
        
        let options = eframe::NativeOptions {
            viewport: egui::ViewportBuilder::default()
                .with_inner_size([500.0, 780.0])  // Slightly taller for warning
                .with_resizable(false)
                .with_title("UnderZero - Encrypt"),
            ..Default::default()
        };
        
        eframe::run_simple_native("UnderZero - Encrypt", options, move |ctx, _frame| {
            // Update progress from atomic
            let prog = progress_clone.load(Ordering::Relaxed) as f32 / 100.0;
            if prog > window.progress {
                window.progress = prog;
                ctx.request_repaint();
            }
            
            if complete_flag_clone.load(Ordering::SeqCst) && !window.is_complete {
                window.is_encrypting = false;
                window.is_complete = true;
                window.progress = 1.0;
                window.status_message = "Encryption complete!".to_string();
                ctx.request_repaint();
            }
            
            if error_flag_clone.load(Ordering::SeqCst) && !window.has_error {
                window.is_encrypting = false;
                window.has_error = true;
                ctx.request_repaint();
            }
            
            if let Ok(phrase) = recovery_rx.try_recv() {
                window.recovery_phrase = Some(SecretString::from(phrase));
                ctx.request_repaint();
            }
            
            if window.show_recovery_modal {
                if let Some(phrase) = &window.recovery_phrase_to_show {
                    super::recovery_window::show_recovery_phrase_modal(ctx, phrase, &mut window.show_recovery_modal);
                }
            }
            
            egui::CentralPanel::default().show(ctx, |ui| {
                ui.heading(format!("Encrypt: {}", window.target_path));
                ui.add_space(10.0);
                
                if window.is_complete {
                    ui.add_space(30.0);
                    ui.vertical_centered(|ui| {
                        ui.colored_label(egui::Color32::GREEN, "✅ ENCRYPTION COMPLETE! ✅");
                        ui.add_space(20.0);
                        ui.label("Your file has been encrypted successfully.");
                        ui.add_space(10.0);
                        ui.label(format!("Output: {}.underzero", window.target_path));
                        
                        if window.recovery_phrase.is_some() {
                            ui.add_space(20.0);
                            ui.colored_label(egui::Color32::YELLOW, "⚠️ RECOVERY PHRASE WAS GENERATED! ⚠️");
                            ui.label("This is the ONLY way to recover your files if you forget your password.");
                            ui.add_space(10.0);
                            
                            if ui.button("🔐 View and Save Recovery Phrase").clicked() {
                                if let Some(phrase) = window.recovery_phrase.clone() {
                                    window.recovery_phrase_to_show = Some(phrase);
                                    window.show_recovery_modal = true;
                                }
                            }
                        }
                        
                        ui.add_space(30.0);
                        if ui.button("✓ Close").clicked() {
                            std::process::exit(0);
                        }
                    });
                    return;
                }
                
                if window.has_error {
                    ui.add_space(30.0);
                    ui.vertical_centered(|ui| {
                        ui.colored_label(egui::Color32::RED, "❌ ENCRYPTION FAILED ❌");
                        ui.add_space(10.0);
                        if let Some(err) = &window.error_message {
                            ui.label(err);
                        } else {
                            ui.label("An unknown error occurred during encryption.");
                        }
                        ui.add_space(30.0);
                        if ui.button("Close").clicked() {
                            std::process::exit(1);
                        }
                    });
                    return;
                }
                
                if window.is_encrypting {
                    ui.add_space(20.0);
                    ui.vertical_centered(|ui| {
                        ui.label(&window.status_message);
                        ui.add_space(10.0);
                        ui.add(egui::ProgressBar::new(window.progress).text(format!("{:.0}%", window.progress * 100.0)));
                        ui.add_space(20.0);
                        ui.spinner();
                        ui.add_space(10.0);
                        ui.colored_label(egui::Color32::GRAY, "Please wait... this may take a moment.");
                        ui.colored_label(egui::Color32::GRAY, "Do not close this window.");
                    });
                    return;
                }
                
                ui.add_space(10.0);
                
                if let Some(err) = &window.error_message {
                    ui.colored_label(egui::Color32::RED, err);
                    ui.add_space(10.0);
                }
                
                // Show large file warning
                window.show_large_file_warning(ui);
                
                ui.label("🔒 Create a strong password:");
                ui.horizontal(|ui| {
                    if window.show_password {
                        ui.text_edit_singleline(&mut window.password);
                    } else {
                        ui.add(egui::TextEdit::singleline(&mut window.password).password(true));
                    }
                    if ui.button(if window.show_password { "🙈 Hide" } else { "👁 Show" }).clicked() {
                        window.show_password = !window.show_password;
                    }
                });
                
                window.show_password_requirements(ui);
                
                ui.add_space(10.0);
                ui.label("Confirm Password:");
                ui.horizontal(|ui| {
                    if window.show_password {
                        ui.text_edit_singleline(&mut window.confirm_password);
                    } else {
                        ui.add(egui::TextEdit::singleline(&mut window.confirm_password).password(true));
                    }
                });
                
                if !window.confirm_password.is_empty() && window.password != window.confirm_password {
                    ui.colored_label(egui::Color32::RED, "❌ Passwords do not match!");
                } else if !window.confirm_password.is_empty() && window.password == window.confirm_password {
                    ui.colored_label(egui::Color32::GREEN, "✓ Passwords match");
                }
                
                ui.add_space(15.0);
                ui.separator();
                ui.add_space(10.0);
                
                ui.checkbox(&mut window.generate_recovery, "🔑 Generate 24-word recovery key");
                if window.generate_recovery {
                    ui.add_space(5.0);
                    ui.colored_label(egui::Color32::YELLOW, "⚠️ IMPORTANT: Write these words on paper and store safely!");
                }
                
                ui.add_space(20.0);
                ui.separator();
                ui.add_space(10.0);
                
                let passwords_match = !window.password.is_empty() && window.password == window.confirm_password;
                let password_valid = window.is_password_valid();
                let encrypt_enabled = passwords_match && password_valid && !window.is_encrypting;
                
                ui.horizontal(|ui| {
                    let button = ui.add_enabled(encrypt_enabled, egui::Button::new("🔒 ENCRYPT").min_size(egui::vec2(150.0, 40.0)));
                    if button.clicked() && encrypt_enabled {
                        window.is_encrypting = true;
                        window.is_complete = false;
                        window.has_error = false;
                        window.error_message = None;
                        window.progress = 0.0;
                        window.status_message = "Deriving encryption key...".to_string();
                        
                        let password = SecretString::from(window.password.clone());
                        let generate_recovery = window.generate_recovery;
                        let target = window.target_path.clone();
                        let is_folder = window.is_folder;
                        let recovery_tx = recovery_tx.clone();
                        let complete_flag = complete_flag.clone();
                        let error_flag = error_flag.clone();
                        let progress_atomic = progress_value.clone();
                        
                        thread::spawn(move || {
                            progress_atomic.store(10, Ordering::Relaxed);
                            std::thread::sleep(std::time::Duration::from_millis(200));
                            
                            progress_atomic.store(30, Ordering::Relaxed);
                            std::thread::sleep(std::time::Duration::from_millis(300));
                            
                            progress_atomic.store(50, Ordering::Relaxed);
                            
                            let result: Result<(), anyhow::Error> = if is_folder {
                                if generate_recovery {
                                    match encrypt_folder_and_delete_with_recovery(&std::path::Path::new(&target), &password) {
                                        Ok((_path, phrase)) => {
                                            progress_atomic.store(100, Ordering::Relaxed);
                                            let _ = recovery_tx.send(phrase);
                                            Ok(())
                                        }
                                        Err(e) => Err(e),
                                    }
                                } else {
                                    match encrypt_folder_and_delete(&std::path::Path::new(&target), &password) {
                                        Ok(_) => {
                                            progress_atomic.store(100, Ordering::Relaxed);
                                            Ok(())
                                        },
                                        Err(e) => Err(e),
                                    }
                                }
                            } else {
                                if generate_recovery {
                                    match encrypt_file_and_delete_with_recovery(&std::path::Path::new(&target), &password) {
                                        Ok((_path, phrase)) => {
                                            progress_atomic.store(100, Ordering::Relaxed);
                                            let _ = recovery_tx.send(phrase);
                                            Ok(())
                                        }
                                        Err(e) => Err(e),
                                    }
                                } else {
                                    match encrypt_file_and_delete(&std::path::Path::new(&target), &password) {
                                        Ok(_) => {
                                            progress_atomic.store(100, Ordering::Relaxed);
                                            Ok(())
                                        },
                                        Err(e) => Err(e),
                                    }
                                }
                            };
                            
                            match result {
                                Ok(_) => {
                                    complete_flag.store(true, Ordering::SeqCst);
                                }
                                Err(e) => {
                                    eprintln!("Encryption error: {}", e);
                                    error_flag.store(true, Ordering::SeqCst);
                                }
                            }
                        });
                    }
                    
                    ui.add_space(20.0);
                    
                    if ui.button("Cancel").clicked() {
                        std::process::exit(0);
                    }
                });
                
                ui.add_space(20.0);
                
                egui::Frame::group(ui.style()).show(ui, |ui| {
                    ui.colored_label(egui::Color32::YELLOW, "⚠️ IMPORTANT WARNINGS:");
                    ui.add_space(5.0);
                    ui.colored_label(egui::Color32::GRAY, "• The original file will be securely deleted after encryption");
                    ui.colored_label(egui::Color32::GRAY, "• Without the password, your files CANNOT be recovered");
                    ui.colored_label(egui::Color32::GRAY, "• Store passwords and recovery phrases in a safe place");
                });
                
                ui.collapsing("📖 Security Tips", |ui| {
                    ui.label("• Use a unique password not used elsewhere");
                    ui.label("• Consider using a password manager");
                    ui.label("• Store recovery phrase on paper, not digitally");
                    ui.label("• Test recovery phrase before relying on it");
                });
            });
        }).ok();
    }
}