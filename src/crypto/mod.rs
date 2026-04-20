pub mod kdf;
pub mod encrypt;
pub mod decrypt;
pub mod recovery;
pub mod rate_limiter;

pub use encrypt::{
    encrypt_file_and_delete, 
    encrypt_file_and_delete_with_recovery,
    encrypt_folder_and_delete,
    encrypt_folder_and_delete_with_recovery,
};
pub use decrypt::{
    smart_decrypt,
};