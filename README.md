# MetaTrack Pro 
A Zero-Trust Digital Forensics & File Analyzer built with Flutter

MetaTrack Pro is a native, offline cybersecurity tool designed to bypass OS-level file extension trust. Instead of relying on easily spoofed file names, it utilizes a custom **Binary Carver** to rip into the raw hexadecimal code of a file, extracting its "Magic Bytes" to reveal its true architectural identity.

## Key Features

**Zero-Trust Spoof Detection:** Instantly flags malicious files (like Windows Executables or Android APKs) that have been renamed to look like harmless `.pdf` or `.jpg` files.
* 🧬 **Hex Signature Parsing:** Identifies underlying architectures (OOXML, PE32, ELF, ID3) by scanning the top 16 bytes of the raw hex stream.
* 📸 **Deep EXIF Extraction:** Pulls hidden camera metadata, GPS tags, and timestamps from RAW and standard compressed image formats.
* 🔒 **Zero-Server Architecture:** Analyzes raw memory bytes entirely natively in RAM. No data is ever uploaded to a server, ensuring absolute operational privacy.
* 🧮 **Cryptographic Integrity:** Automatically generates SHA-256 hashes for rapid threat-database cross-referencing.
* 📄 **One-Tap Reporting:** Generates a structured, timestamped markdown-style forensic report directly to the system clipboard.

## How It Works (Under the Hood)

Standard operating systems rely on file extensions (e.g., `.docx`) to determine how a file should be handled. Bad actors exploit this by disguising executable scripts or payloads with safe extensions. 

MetaTrack Pro utilizes a **Zero-Trust Routing Engine**:
1. It ingests the file into a pure RAM byte-buffer (bypassing Android/iOS storage restrictions).
2. It slices the top 16 bytes and converts them to Hexadecimal.
3. It cross-references these "Magic Bytes" against an internal database (e.g., `4D5A` = Windows EXE, `25504446` = PDF).
4. If the declared extension does not match the true hex identity, a Critical Spoof Warning is triggered.

## Tech Stack & Dependencies

* **Framework:** [Flutter](https://flutter.dev/) (Dart)
* **File Ingestion:** `file_picker` (Configured for pure byte-stream data loading)
* **Cryptography:** `crypto` (SHA-256 hashing)
* **Image Parsing:** `exif` (Standard and RAW camera metadata)

## Installation & Build Instructions

To run this project locally, ensure you have the Flutter SDK installed.

1. **Clone the repository:**
   ```bash
   git clone [https://github.com/YOUR_USERNAME/MetaTrack-Pro.git](https://github.com/YOUR_USERNAME/MetaTrack-Pro.git)
   cd MetaTrack-Pro
