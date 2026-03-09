#!/usr/bin/env python3
"""
ft_otp - Time-based One-Time Password (TOTP) Generator
Implementation based on RFC 6238 (TOTP) and RFC 4226 (HOTP)
"""

import sys
import hmac
import hashlib
import struct
import time
import os
import base64
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
import argparse


def generate_hotp(key, counter, digits=6):
    """
    Generate HOTP (HMAC-based One-Time Password) based on RFC 4226
    
    Args:
        key: Secret key in bytes
        counter: Counter value (for TOTP, this is time-based)
        digits: Number of digits in the output (default 6)
    
    Returns:
        String of digits representing the one-time password
    """
    # Step 1: Generate HMAC-SHA1 hash
    counter_bytes = struct.pack('>Q', counter)
    hmac_hash = hmac.new(key, counter_bytes, hashlib.sha1).digest()
    
    # Step 2: Dynamic truncation
    offset = hmac_hash[-1] & 0x0f
    truncated_hash = hmac_hash[offset:offset + 4]
    
    # Step 3: Compute HOTP value
    code = struct.unpack('>I', truncated_hash)[0]
    code = (code & 0x7fffffff) % (10 ** digits)
    
    # Step 4: Format to required number of digits
    return str(code).zfill(digits)


def generate_totp(key, time_step=30, digits=6):
    """
    Generate TOTP (Time-based One-Time Password) based on RFC 6238
    
    Args:
        key: Secret key in bytes
        time_step: Time step in seconds (default 30)
        digits: Number of digits in the output (default 6)
    
    Returns:
        String of digits representing the one-time password
    """
    # Calculate counter based on current time
    current_time = int(time.time())
    counter = current_time // time_step
    
    return generate_hotp(key, counter, digits)


# Hardcoded password and salt for encryption
# In production, this should be environment-specific or user-provided
ENCRYPTION_PASSWORD = "ft_otp_secure_password_2024"
ENCRYPTION_SALT = b'\x8b\xf5\x9c\x7a\x3e\x1d\x6f\x2c\x4b\x8a\x5e\x9d\x1f\x7c\x3a\x6b'


def derive_key_from_password(password, salt):
    """
    Derive an encryption key from a password using PBKDF2
    
    Args:
        password: User's password as string
        salt: Salt for key derivation (16 bytes)
    
    Returns:
        32-byte key suitable for Fernet encryption
    """
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=100000,
    )
    key = kdf.derive(password.encode())
    # Fernet requires base64-encoded 32-byte key
    return base64.urlsafe_b64encode(key)


def save_key(hex_key, output_file='ft_otp.key'):
    """
    Encrypt and save the hexadecimal key to a file using hardcoded password
    
    Args:
        hex_key: Hexadecimal key as string
        output_file: Output filename (default 'ft_otp.key')
    """
    # Use hardcoded password and salt
    password = ENCRYPTION_PASSWORD
    salt = ENCRYPTION_SALT
    
    # Derive encryption key from password
    encryption_key = derive_key_from_password(password, salt)
    
    # Encrypt the hex key
    fernet = Fernet(encryption_key)
    encrypted_data = fernet.encrypt(hex_key.encode())
    
    # Save encrypted key to file
    with open(output_file, 'wb') as f:
        f.write(encrypted_data)
    
    # Set restrictive permissions
    os.chmod(output_file, 0o600)


def load_key(key_file='ft_otp.key'):
    """
    Load and decrypt the key from file using hardcoded password
    
    Args:
        key_file: Key file to load
    
    Returns:
        Decrypted hexadecimal key as string
    """
    # Check if file exists
    if not os.path.exists(key_file):
        raise FileNotFoundError(f"Key file {key_file} not found")
    
    # Load encrypted data
    with open(key_file, 'rb') as f:
        encrypted_data = f.read()
    
    # Use hardcoded password and salt
    password = ENCRYPTION_PASSWORD
    salt = ENCRYPTION_SALT
    
    # Derive encryption key from password
    encryption_key = derive_key_from_password(password, salt)
    
    # Decrypt the data
    try:
        fernet = Fernet(encryption_key)
        decrypted_data = fernet.decrypt(encrypted_data)
        return decrypted_data.decode()
    except Exception:
        raise ValueError("Corrupted key file")


def validate_hex_key(key_content):
    """
    Validate that the key is hexadecimal and at least 64 characters
    
    Args:
        key_content: String to validate
    
    Returns:
        Cleaned hexadecimal string
    
    Raises:
        ValueError: If validation fails
    """
    # Remove whitespace and newlines
    key_content = key_content.strip()
    
    # Check if it's valid hexadecimal
    hex_chars = set('0123456789abcdefABCDEF')
    for c in key_content:
        if c not in hex_chars:
            raise ValueError("key must be hexadecimal characters")
    
    # Check minimum length
    if len(key_content) < 64:
        raise ValueError("key must be 64 hexadecimal characters")
    
    return key_content


def generate_mode(key_file):
    """
    Generate mode: Save a hexadecimal key to encrypted file
    
    Args:
        key_file: Path to file containing hexadecimal key
    """
    try:
        # Read key from file
        with open(key_file, 'r') as f:
            key_content = f.read()
        
        # Validate key
        hex_key = validate_hex_key(key_content)
        
        # Save encrypted key
        save_key(hex_key)
        
        print("Key was successfully saved in ft_otp.key.")
        
    except FileNotFoundError:
        print(f"./ft_otp: error: file '{key_file}' not found.", file=sys.stderr)
        sys.exit(1)
    except ValueError as e:
        print(f"./ft_otp: error: {e}.", file=sys.stderr)
        sys.exit(1)
    except Exception as e:
        print(f"./ft_otp: error: {e}", file=sys.stderr)
        sys.exit(1)


def key_mode(key_file):
    """
    Key mode: Generate and print TOTP from saved key
    
    Args:
        key_file: Path to encrypted key file
    """
    try:
        # Load the encrypted key
        hex_key = load_key(key_file)
        
        # Convert hex to bytes
        key_bytes = bytes.fromhex(hex_key)
        
        # Generate TOTP
        otp = generate_totp(key_bytes)
        
        print(otp)
        
    except FileNotFoundError as e:
        print(f"./ft_otp: error: {e}", file=sys.stderr)
        sys.exit(1)
    except Exception as e:
        print(f"./ft_otp: error: {e}", file=sys.stderr)
        sys.exit(1)


def main():
    """
    Main function to parse arguments and execute appropriate mode
    """
    parser = argparse.ArgumentParser(
        description='ft_otp - Time-based One-Time Password Generator',
        prog='./ft_otp'
    )
    
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument('-g', metavar='<key_file>', 
                       help='Generate and save encrypted key from hexadecimal file')
    group.add_argument('-k', metavar='<otp_key>', 
                       help='Generate TOTP from encrypted key file')
    
    args = parser.parse_args()
    
    if args.g:
        generate_mode(args.g)
    elif args.k:
        key_mode(args.k)


if __name__ == '__main__':
    main()
