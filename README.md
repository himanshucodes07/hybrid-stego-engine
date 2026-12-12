# Hybrid C++17 + Python Steganography Engine

A high-performance LSB steganography engine combining a **zero-copy C++17 bitwise & PRNG core** (`pybind11`) with a **Python AES-256-GCM cryptography and binary framing layer**.

## Architecture

- **C++17 Core (`cpp/stego_engine.cpp`)**:
  - Zero-copy mutation of NumPy `uint8_t` pixel buffers via `pybind11::buffer_info`.
  - Two-stage Partial Fisher-Yates shuffle (`std::mt19937_64`) for $O(K)$ collision-free bit scattering.
- **Cryptography & Protocol (`stego/packet.py`)**:
  - **Key Derivation**: PBKDF2-HMAC-SHA256 (200,000 iterations) with a 16-byte random salt.
  - **Authenticated Encryption**: AES-256-GCM with a 12-byte random nonce and Associated Data (AAD) binding.
  - **37-Byte Binary Header**: `!4sB16s12sI` (`Magic | Flags | Salt | Nonce | Payload Length`) + `zlib` compression.
- **Pipeline & CLI (`stego/engine.py`, `cli.py`)**:
  - Supports hiding both UTF-8 text messages and arbitrary binary files (PDF, ZIP, TXT) inside lossless PNG outputs.

## Build & Setup

```bash
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install pybind11 numpy pillow cryptography
python setup.py build_ext --inplace

usage 
# Check image capacity
python cli.py capacity -i cover.jpg

# Hide a secret message
python cli.py encode -i cover.jpg -o secret.png -p "YourPassword" -m "Confidential message"

# Hide a file
python cli.py encode -i cover.jpg -o secret.png -p "YourPassword" -f document.pdf

# Extract message or file
python cli.py decode -i secret.png -p "YourPassword"