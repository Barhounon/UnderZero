use eframe::egui;
use std::sync::mpsc;
use std::thread;
use secrecy::SecretString;
use zeroize::Zeroize;
use crate::crypto::smart_decrypt;

// Define message types for better communication
enum DecryptMessage {
    Success(String),  // Output path
    Error(String),    // Error message
    Progress(u8),     // Progress percentage (0-100)
    Status(String),   // Status text update
}

pub struct DecryptWindow {
    password: String,
    recovery_phrase: String,
    use_recovery: bool,
    show_password: bool,
    is_decrypting: bool,
    is_complete: bool,
    has_error: bool,
    status_message: String,
    error_message: Option<String>,
    output_path: Option<String>,
    progress: u8,
}

impl Drop for DecryptWindow {
    fn drop(&mut self) {
        self.password.zeroize();
        self.recovery_phrase.zeroize();
    }
}

impl DecryptWindow {
    pub fn new() -> Self {
        Self {
            password: String::new(),
            recovery_phrase: String::new(),
            use_recovery: false,
            show_password: false,
            is_decrypting: false,
            is_complete: false,
            has_error: false,
            status_message: "Ready".to_string(),
            error_message: None,
            output_path: None,
            progress: 0,
        }
    }
    
    pub fn show(target_path: String) {
        let mut window = DecryptWindow::new();
        let (tx, rx) = mpsc::channel();
        
        let options = eframe::NativeOptions {
            viewport: egui::ViewportBuilder::default()
                .with_inner_size([450.0, 550.0])
                .with_resizable(false)
                .with_title("UnderZero - Decrypt"),
            ..Default::default()
        };
        
        eframe::run_simple_native("UnderZero - Decrypt", options, move |ctx, _frame| {
            // Process all pending messages
            while let Ok(msg) = rx.try_recv() {
                match msg {
                    DecryptMessage::Success(output) => {
                        window.is_decrypting = false;
                        window.is_complete = true;
                        window.output_path = Some(output);
                        window.status_message = "Decryption complete!".to_string();
                        window.progress = 100;
                        ctx.request_repaint();
                    }
                    DecryptMessage::Error(err) => {
                        window.is_decrypting = false;
                        window.has_error = true;
                        window.error_message = Some(err);
                        window.status_message = "Decryption failed".to_string();
                        ctx.request_repaint();
                    }
                    DecryptMessage::Progress(progress) => {
                        window.progress = progress;
                        ctx.request_repaint();
                    }
                    DecryptMessage::Status(status) => {
                        window.status_message = status;
                        ctx.request_repaint();
                    }
                }
            }
            
            egui::CentralPanel::default().show(ctx, |ui| {
                ui.heading(format!("Decrypt: {}", target_path));
                ui.add_space(10.0);
                
                if window.is_complete {
                    ui.add_space(30.0);
                    ui.vertical_centered(|ui| {
                        ui.colored_label(egui::Color32::GREEN, "✅ DECRYPTION COMPLETE! ✅");
                        ui.add_space(20.0);
                        ui.label("Your file has been decrypted successfully.");
                        ui.add_space(10.0);
                        
                        if let Some(output) = &window.output_path {
                            ui.label(format!("Output: {}", output));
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
                        ui.colored_label(egui::Color32::RED, "❌ DECRYPTION FAILED ❌");
                        ui.add_space(10.0);
                        
                        if let Some(err) = &window.error_message {
                            // Show user-friendly error messages
                            let friendly_msg = if err.contains("rate limit") {
                                "Too many failed attempts. Please wait a moment before trying again."
                            } else if err.contains("password") || err.contains("phrase") {
                                "Wrong password or recovery phrase. Please check and try again."
                            } else if err.contains("corrupted") {
                                "The encrypted file appears to be corrupted or modified."
                            } else {
                                err.as_str()
                            };
                            ui.label(friendly_msg);
                        }
                        
                        ui.add_space(20.0);
                        ui.label("Tips:");
                        ui.label("• Recovery phrases must be 24 words, all lowercase");
                        ui.label("• Separate words with single spaces");
                        ui.label("• Check for typos or missing words");
                        
                        ui.add_space(30.0);
                        
                        if ui.button("Try Again").clicked() {
                            window.has_error = false;
                            window.error_message = None;
                            window.recovery_phrase.clear();
                            window.password.clear();
                            window.progress = 0;
                            ctx.request_repaint();
                        }
                        
                        if ui.button("Exit").clicked() {
                            std::process::exit(1);
                        }
                    });
                    return;
                }
                
                if window.is_decrypting {
                    ui.add_space(20.0);
                    ui.vertical_centered(|ui| {
                        ui.label(&window.status_message);
                        ui.add_space(10.0);
                        ui.add(egui::ProgressBar::new(window.progress as f32 / 100.0)
                            .text(format!("{}%", window.progress)));
                        ui.add_space(20.0);
                        ui.spinner();
                        ui.add_space(10.0);
                        ui.colored_label(egui::Color32::GRAY, "Please wait... this may take a moment.");
                        ui.colored_label(egui::Color32::GRAY, "Do not close this window.");
                    });
                    return;
                }
                
                // Main input UI
                ui.add_space(10.0);
                
                ui.horizontal(|ui| {
                    ui.radio_value(&mut window.use_recovery, false, "Use Password");
                    ui.add_space(20.0);
                    ui.radio_value(&mut window.use_recovery, true, "Use Recovery Phrase (24 words)");
                });
                
                ui.add_space(15.0);
                
                if window.use_recovery {
                    ui.label("24-Word Recovery Phrase:");
                    ui.text_edit_multiline(&mut window.recovery_phrase);
                    ui.label("(Separate each word with a single space)");
                    
                    let word_count = window.recovery_phrase.split_whitespace().count();
                    if word_count > 0 {
                        if word_count == 24 {
                            ui.colored_label(egui::Color32::GREEN, format!("✓ {} words - ready to decrypt", word_count));
                        } else {
                            ui.colored_label(egui::Color32::YELLOW, format!("⚠️ {} of 24 words - keep typing", word_count));
                        }
                    }
                } else {
                    ui.label("Password:");
                    ui.horizontal(|ui| {
                        if window.show_password {
                            ui.text_edit_singleline(&mut window.password);
                        } else {
                            ui.add(egui::TextEdit::singleline(&mut window.password).password(true));
                        }
                        if ui.button(if window.show_password { "🙈" } else { "👁" }).clicked() {
                            window.show_password = !window.show_password;
                        }
                    });
                }
                
                ui.add_space(20.0);
                
                let has_valid_input = if window.use_recovery {
                    window.recovery_phrase.split_whitespace().count() == 24
                } else {
                    !window.password.is_empty()
                };
                
                ui.horizontal(|ui| {
                    let button = ui.add_enabled(has_valid_input && !window.is_decrypting, 
                        egui::Button::new("🔓 Decrypt").min_size(egui::vec2(100.0, 35.0)));
                    
                    if button.clicked() && has_valid_input {
                        let input = if window.use_recovery {
                            let normalized = window.recovery_phrase
                                .trim()
                                .to_lowercase()
                                .split_whitespace()
                                .collect::<Vec<&str>>()
                                .join(" ");
                            normalized
                        } else {
                            window.password.clone()
                        };
                        
                        window.is_decrypting = true;
                        window.progress = 0;
                        window.status_message = "Initializing...".to_string();
                        
                        let password = SecretString::from(input);
                        let target = target_path.clone();
                        let tx = tx.clone();
                        
                        thread::spawn(move || {
                            // Send progress updates
                            let _ = tx.send(DecryptMessage::Progress(10));
                            let _ = tx.send(DecryptMessage::Status("Verifying file integrity...".to_string()));
                            
                            std::thread::sleep(std::time::Duration::from_millis(100));
                            let _ = tx.send(DecryptMessage::Progress(30));
                            let _ = tx.send(DecryptMessage::Status("Deriving decryption key...".to_string()));
                            
                            std::thread::sleep(std::time::Duration::from_millis(200));
                            let _ = tx.send(DecryptMessage::Progress(60));
                            let _ = tx.send(DecryptMessage::Status("Decrypting data...".to_string()));
                            
                            let result = smart_decrypt(
                                &std::path::Path::new(&target), 
                                &password,
                                true  // delete original
                            );
                            
                            match result {
                                Ok(output) => {
                                    let _ = tx.send(DecryptMessage::Progress(100));
                                    let _ = tx.send(DecryptMessage::Status("Finalizing...".to_string()));
                                    let _ = tx.send(DecryptMessage::Success(
                                        output.to_string_lossy().to_string()
                                    ));
                                }
                                Err(e) => {
                                    let err_msg = e.to_string();
                                    eprintln!("Decryption error: {}", err_msg);
                                    let _ = tx.send(DecryptMessage::Error(err_msg));
                                }
                            }
                        });
                    }
                    
                    ui.add_space(10.0);
                    
                    if ui.button("Cancel").clicked() {
                        std::process::exit(0);
                    }
                });
                
                ui.add_space(15.0);
                ui.separator();
                ui.add_space(5.0);
                ui.colored_label(egui::Color32::GRAY, 
                    "⚠️ Warning: Original encrypted file will be deleted after successful decryption!");
            });
        }).ok();
    }
}