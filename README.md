```markdown
# UnderZero – Military‑grade Encryption for Everyone

**UnderZero** is a free, open‑source, ad‑free encryption tool for Windows.  
It lets you encrypt files and folders with strong AES‑256‑GCM encryption, Argon2id key derivation, and optional 24‑word recovery phrases. No cloud, no tracking – just secure local encryption.

<p align="center">
  <img src="assets/screenshot.png" alt="UnderZero GUI" width="500"/>
</p>

## ✨ Features

- 🔒 **AES‑256‑GCM** authenticated encryption
- 🔑 **Argon2id** key derivation (19 MB memory, 3 iterations)
- 📁 **Encrypt files or entire folders** (packed into a single `.underzero` archive)
- 🔐 **24‑word BIP39 recovery phrase** – recover your data even if you forget your password
- 🖱️ **Windows right‑click context menu** integration (encrypt/decrypt with one click)
- 💻 **Graphical (egui) and command‑line interfaces**
- 🛡️ **Secure memory handling** – passwords and keys are zeroed after use
- 🚫 **No unsafe code** – forbidden in the entire codebase
- ⏱️ **Persistent rate limiting** to prevent brute‑force attacks

## ⚠️ Important Notes

- **Windows only** – the right‑click shell integration and some APIs are Windows‑specific. The core encryption works on other OSes if you build manually, but the GUI and context menu are designed for Windows.
- **Large files** (>500 MB) are loaded entirely into RAM. Files >2 GB may cause out‑of‑memory errors. We plan to add streaming support in a future version.
- **Administrator rights** are required to register/unregister the context menu.

## 📥 Download & Install

Visit the official website: **[https://underzero.barhoun.com](https://underzero.barhoun.com)** *(replace with your actual domain)*

Or build from source:

```bash
git clone https://github.com/yourusername/underzero.git
cd underzero
cargo build --release
```

The executable will be at `target/release/underzero.exe`.

## 🚀 Usage

### Graphical Interface (recommended)

Simply double‑click `underzero.exe` – you’ll see a window to select encrypt or decrypt.

### Command Line

```cmd
# Encrypt a file or folder
underzero.exe encrypt "C:\path\to\file_or_folder"

# Decrypt a .underzero file
underzero.exe decrypt "C:\path\to\file.underzero"

# Register right‑click menu (run as Administrator)
underzero.exe register

# Unregister right‑click menu (run as Administrator)
underzero.exe unregister

# Run a security benchmark
underzero.exe benchmark
```

### Right‑click integration (after registration)

- Right‑click any **file** → “Encrypt with UnderZero”
- Right‑click any **folder** → “Encrypt Folder with UnderZero”
- Right‑click any **.underzero file** → “Decrypt with UnderZero”

## 🔐 Password Requirements

- Minimum 12 characters
- At least one uppercase letter (A‑Z)
- At least one lowercase letter (a‑z)
- At least one number (0‑9)
- Special characters (e.g., `!@#$%`) are **recommended** but not required – you’ll see a warning if you omit them.

## 💾 Recovery Phrase

If you enable the “Generate recovery phrase” option during encryption, you will receive a 24‑word BIP39 phrase. **Write it down on paper and store it safely.** This phrase is the only way to recover your files if you forget your password.

## 🧪 Testing

Run integration tests:

```bash
cargo test
```

## 🤝 Contributing

Contributions are welcome! Feel free to open issues, submit pull requests, or suggest improvements. The entire codebase is open source under the MIT license.

## 🙏 Acknowledgements

- Built with [Rust](https://www.rust-lang.org/) and [egui](https://www.egui.rs/)
- AI‑assisted development – many thanks to the AI tools that helped bring this project to life.
- Encryption powered by `aes-gcm`, `argon2`, `bip39`, `blake3`, and other fantastic Rust crates.

## 📄 License

MIT License – see [LICENSE](LICENSE) for details.

## 👤 Author

**Barhoun** – *solo developer, open‑source enthusiast*

- Website: [https://barhoun.com](https://barhoun.com) *(update with your real site)*
- GitHub: [@yourusername](https://github.com/yourusername)

---

*UnderZero – because your data deserves zero compromise.*
```