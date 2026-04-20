use eframe::egui;
use secrecy::{SecretString, ExposeSecret};

#[allow(dead_code)]
pub fn show_recovery_phrase(phrase: SecretString) {
    let mut show = true;
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([650.0, 600.0])
            .with_resizable(false)
            .with_title("UnderZero - Recovery Phrase - SAVE THESE WORDS"),
        ..Default::default()
    };
    
    eframe::run_simple_native("UnderZero - Recovery Phrase", options, move |ctx, _frame| {
        show_recovery_phrase_modal(ctx, &phrase, &mut show);
        if !show {
            std::process::exit(0);
        }
    }).ok();
}

/// Show recovery phrase in a modal dialog (can be embedded in existing window)
pub fn show_recovery_phrase_modal(ctx: &egui::Context, phrase: &SecretString, show: &mut bool) {
    if !*show {
        return;
    }
    
    let phrase_str = phrase.expose_secret();
    let words: Vec<String> = phrase_str.split_whitespace().map(|s| s.to_string()).collect();
    let mut confirmed = false;
    
    egui::Window::new("⚠️ RECOVERY PHRASE - SAVE THESE WORDS ⚠️")
        .collapsible(false)
        .resizable(false)
        .fixed_size([650.0, 600.0])
        .show(ctx, |ui| {
            ui.vertical_centered(|ui| {
                ui.add_space(20.0);
                ui.colored_label(egui::Color32::YELLOW, "⚠️⚠️⚠️ CRITICAL: SAVE THESE WORDS ⚠️⚠️⚠️");
                ui.add_space(10.0);
                ui.label("These 24 words are the ONLY way to recover your files if you forget your password.");
                ui.label("You will NEVER see these words again after closing this window.");
                ui.add_space(20.0);
                
                // Frame around the recovery words
                egui::Frame::group(ui.style()).show(ui, |ui| {
                    ui.add_space(20.0);
                    
                    // Display words in 4 columns
                    egui::Grid::new("recovery_grid")
                        .num_columns(4)
                        .spacing([30.0, 15.0])
                        .show(ui, |ui| {
                            for (i, word) in words.iter().enumerate() {
                                ui.label(format!("{:2}. {}", i + 1, word));
                                if (i + 1) % 4 == 0 {
                                    ui.end_row();
                                }
                            }
                        });
                    
                    ui.add_space(20.0);
                });
                
                ui.add_space(20.0);
                ui.colored_label(egui::Color32::RED, "⚠️ IF YOU LOSE THESE WORDS AND FORGET YOUR PASSWORD, YOUR FILES CANNOT BE RECOVERED!");
                ui.add_space(15.0);
                
                // Warnings
                ui.colored_label(egui::Color32::LIGHT_RED, "❌ DO NOT take a screenshot");
                ui.colored_label(egui::Color32::LIGHT_RED, "❌ DO NOT save to a text file");
                ui.colored_label(egui::Color32::LIGHT_RED, "❌ DO NOT store on your computer");
                ui.colored_label(egui::Color32::LIGHT_RED, "❌ DO NOT email or message these words");
                ui.add_space(10.0);
                ui.colored_label(egui::Color32::GREEN, "✅ ONLY write on paper and store in a safe place");
                ui.colored_label(egui::Color32::GREEN, "✅ Store multiple copies in different locations");
                
                ui.add_space(30.0);
                
                // Checkbox to confirm
                ui.horizontal(|ui| {
                    ui.checkbox(&mut confirmed, "✓ I have written down ALL 24 words on paper");
                });
                
                ui.add_space(20.0);
                
                // Only enable the close button if confirmed
                let button = ui.add_enabled(confirmed, egui::Button::new("✓ CLOSE - I HAVE SAVED MY WORDS"));
                if button.clicked() && confirmed {
                    *show = false;
                }
                
                if !confirmed {
                    ui.colored_label(egui::Color32::GRAY, "You must check the box above before closing.");
                }
                
                ui.add_space(10.0);
                ui.colored_label(egui::Color32::RED, "⚠️ Closing without saving means your recovery phrase is LOST FOREVER!");
            });
        });
}