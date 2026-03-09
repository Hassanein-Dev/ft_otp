# ft_otp - Time-based One-Time Password Generator

A Python implementation of TOTP (Time-based One-Time Password) system based on RFC 6238 and RFC 4226 (HOTP).

## Overview

This project implements a secure one-time password generator that:
- Stores a master key in an encrypted file
- Generates 6-digit temporary passwords that change every 30 seconds
- Uses the HOTP algorithm (RFC 4226) for password generation
- Uses TOTP (RFC 6238) for time-based counter calculation

## Requirements

- Python 3.6 or higher
- cryptography library

## Installation

1. Install the required dependency:
```bash
pip install cryptography
```

2. Make the script executable:
```bash
chmod +x ft_otp.py
```

## Usage

### Generate and Save a Key (-g option)

Store a hexadecimal key (at least 64 characters) in an encrypted file:

```bash
./ft_otp.py -g key.hex
```

**Example:**
```bash
# Create a valid hexadecimal key (64+ characters)
echo "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef" > key.hex

# Save it securely
./ft_otp.py -g key.hex
# Output: Key was successfully saved in ft_otp.key.
```

This will create an encrypted file `ft_otp.key` containing the encrypted hexadecimal key.

**Security Note:** The encryption uses a hardcoded password and salt within the code. This provides protection against casual file access while keeping the implementation simple and compliant with the project subject.

### Generate One-Time Password (-k option)

Generate a TOTP from the saved encrypted key:

```bash
./ft_otp.py -k ft_otp.key
```

**Example:**
```bash
./ft_otp.py -k ft_otp.key
# Output: 836492

# Wait 30+ seconds and try again (password will change)
sleep 35
./ft_otp.py -k ft_otp.key
# Output: 123518 (different password)
```

## How It Works

### Key Storage (Hardcoded Password-Derived Encryption)
1. The hexadecimal key is validated (must be 64+ hex characters)
2. A hardcoded password and salt are used for encryption (defined in the code)
3. PBKDF2 with SHA256 derives an encryption key from the password and salt (100,000 iterations)
4. The hex key is encrypted using Fernet (AES-128-CBC with HMAC-SHA256)
5. Encrypted data is saved to `ft_otp.key`
6. File is protected with restrictive permissions (600)

**Security Notes:**
- The encryption key is derived from a hardcoded password, not stored in a separate file
- PBKDF2 with 100,000 iterations makes brute-force attacks computationally expensive
- Only one file (`ft_otp.key`) is created - no separate encryption key file
- The encrypted key file cannot be read without access to the source code containing the password

### Password Generation
1. The encrypted key is loaded and decrypted
2. Current Unix timestamp is divided by 30 (time step) to get a counter
3. HMAC-SHA1 is computed using the key and counter
4. Dynamic truncation extracts a 4-byte segment
5. The result is converted to a 6-digit code

### HOTP Algorithm (RFC 4226)
```
HOTP(K,C) = Truncate(HMAC-SHA-1(K,C))
```
Where:
- K = secret key
- C = counter value (for TOTP, this is time/30)
- Truncate = dynamic truncation to get 6 digits

## Error Handling

The program validates input and provides clear error messages:

```bash
# Key too short
echo "abc123" > short.hex
./ft_otp.py -g short.hex
# Output: ./ft_otp: error: key must be 64 hexadecimal characters.

# Invalid hexadecimal
echo "not-hex-characters-here-zzz" > invalid.hex
./ft_otp.py -g invalid.hex
# Output: ./ft_otp: error: key must be hexadecimal characters.

# Missing file
./ft_otp.py -k nonexistent.key
# Output: ./ft_otp: error: Encryption key file nonexistent.key.enc not found
```

## Testing with Oathtool

You can verify the generated passwords match standard TOTP implementations:

```bash
# Install oathtool
sudo apt-get install oathtool  # Debian/Ubuntu
# or
brew install oath-toolkit       # macOS

# Compare outputs
./ft_otp.py -k ft_otp.key
oathtool --totp $(cat key.hex)
# Both should output the same 6-digit code (within the same 30-second window)
```

## Security Features

- ✅ Keys are encrypted at rest using Fernet (symmetric encryption)
- ✅ File permissions set to 600 (owner read/write only)
- ✅ Input validation for hexadecimal format
- ✅ Minimum key length enforcement (64 characters)
- ✅ Secure HMAC-SHA1 implementation

## File Structure

```
ft_opt/
├── ft_otp.py           # Main executable script
├── README.md           # This file
├── ft_otp.txt          # Project specification
├── key.hex             # Example: your hexadecimal key file (created by you)
├── ft_otp.key          # Generated: encrypted key data
└── ft_otp.key.enc      # Generated: encryption key
```

## Example Workflow

```bash
# 1. Generate a hexadecimal key (must be 64+ characters)
python3 -c "import secrets; print(secrets.token_hex(32))" > key.hex

# 2. Check the key length
cat key.hex | wc -c
# Output: 64

# 3. Save the key
./ft_otp.py -g key.hex
# Output: Key was successfully saved in ft_otp.key.

# 4. Generate passwords
./ft_otp.py -k ft_otp.key
# Output: 456789

./ft_otp.py -k ft_otp.key
# Output: 456789 (same password within 30 seconds)

# 5. Wait for next time window
sleep 35
./ft_otp.py -k ft_otp.key
# Output: 123456 (different password)
```

## Technical Details

### Time Step
The implementation uses a 30-second time step (standard for TOTP):
- Counter = floor(current_unix_time / 30)
- Passwords change every 30 seconds
- All systems using the same key and time sync will generate the same password

### Cryptography
- **Encryption**: Fernet (symmetric encryption using AES in CBC mode)
- **HMAC**: SHA-1 (as specified in RFC 4226)
- **Key Derivation**: Direct use of hexadecimal key converted to bytes

### Password Format
- Always 6 digits
- Zero-padded if necessary (e.g., "000123")
- Valid range: 000000 to 999999

## Limitations & Notes

- The encryption key is stored in a separate file (`.enc`). Both files must be kept secure.
- For production use, consider using a password-based key derivation function (PBKDF2, Argon2).
- The implementation uses the standard 30-second time window.
- System time must be reasonably accurate for TOTP to work correctly.


