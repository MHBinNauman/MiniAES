# Mini AES Python Implementation

A clean educational implementation of **Mini-AES** (16-bit block / 16-bit key), including:

- 2-round Mini-AES encryption/decryption
- 4-round AES-like toy cipher used for square attack demonstrations
- GUI tools for interactive learning
- Square attack demo for cryptanalysis practice

> This repository is for learning cryptography concepts. It is **not** secure for real-world data protection.

## Why this repository exists

This project helps students and researchers understand:

- Substitution-permutation network structure
- Nibble-level finite field operations
- Key schedule design in a simplified AES model
- Chosen-plaintext square attack workflow

## Project structure

```text
Mini AES Python Implementation/
├── Mini_AES.py                    # 2-round Mini-AES script (CLI demo)
├── encryption_decryption_gui.py   # 2-round Mini-AES GUI
├── mini_aes_square_attack.py      # 4-round toy cipher + square attack demo
├── square_attack_gui.py           # GUI for square attack demo
├── tests/                         # Automated tests
├── requirements.txt               # Runtime/dev dependency notes
├── pyproject.toml                 # Project and tool configuration
└── README.md
```

## Requirements

- Python 3.10+
- Tkinter (usually bundled with standard Python on Windows)

## Quick start

### 1) Clone and enter the project

```powershell
git clone <your-repo-url>
Set-Location "Mini AES Python Implementation"
```

### 2) (Optional) Create and activate a virtual environment

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
```

### 3) Run the command-line Mini-AES demo

```powershell
python .\Mini_AES.py
```

### 4) Run the encryption/decryption GUI

```powershell
python .\encryption_decryption_gui.py
```

### 5) Run the square attack demo (CLI)

```powershell
python .\mini_aes_square_attack.py
```

### 6) Run the square attack GUI

```powershell
python .\square_attack_gui.py
```

## Known reference vector (2-round Mini-AES)

For:

- plaintext: `1110000011110111`
- key: `1100000011100100`

Expected ciphertext in this implementation:

- `1000100000010110`

Decryption should recover the original plaintext exactly.

## How the cipher is modeled

### 2-round Mini-AES (`Mini_AES.py`, `encryption_decryption_gui.py`)

- Round 0: AddRoundKey (`K0`)
- Round 1: SubNibbles -> ShiftRows -> MixColumns -> AddRoundKey (`K1`)
- Round 2: SubNibbles -> ShiftRows -> AddRoundKey (`K2`)

Decryption follows the inverse transformation order.

### 4-round toy AES-like variant (`mini_aes_square_attack.py`, `square_attack_gui.py`)

- Rounds 1-3: SubNibbles -> ShiftRows -> MixColumns -> AddRoundKey
- Round 4: SubNibbles -> ShiftRows -> AddRoundKey

This structure is used to demonstrate a square attack and key nibble recovery logic.

## Testing

Run the full test suite:

```powershell
python -m unittest discover -s tests -v
```

The tests validate:

- Encryption against a known reference vector
- Encrypt/decrypt round-trip correctness
- Square attack candidate recovery includes true key nibbles

## Notes for contributors

- Keep operations nibble-accurate (4-bit boundaries).
- In Mini-AES, `^` is bitwise XOR in GF(2) arithmetic (not exponentiation).
- Keep educational readability high: short functions, explicit steps, and clear naming.

See `CONTRIBUTING.md` for coding and PR guidelines.

## Limitations

- Educational toy cipher only
- No side-channel protections
- Not constant-time
- Not suitable for production cryptography

## Roadmap ideas

- Add a single shared core module to avoid duplicated cipher code
- Add decryption traces and step-by-step visualization
- Add notebook-based teaching walkthrough
- Add configurable irreducible polynomial experiments

## Citation / references

If you use this repository in coursework, reports, or tutorials, please reference:

- The original Mini-AES educational paper and classroom material you are implementing
- This GitHub repository commit/version for reproducibility

