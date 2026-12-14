#!/usr/bin/env python3
"""
AES File Encryptor
------------------
Encrypts and decrypts files with AES-256-GCM. The key is derived from a
password using scrypt, with a fresh random salt and nonce for every file.

GCM is authenticated encryption, so if the file is changed in any way, or
the wrong password is used, decryption fails instead of returning garbage.

File layout:
    MAGIC (4 bytes "AESF") | VERSION (1) | SALT (16) | NONCE (12) | CIPHERTEXT + TAG (16)

Usage:
    python3 aes_tool.py encrypt secret.txt
    python3 aes_tool.py decrypt secret.txt.enc
    python3 aes_tool.py hash secret.txt
    python3 aes_tool.py tamper secret.txt.enc
"""

import argparse
import getpass
import hashlib
import os
import sys
import time

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

MAGIC = b"AESF"
VERSION = 1
SALT_LEN = 16
NONCE_LEN = 12
HEADER_LEN = len(MAGIC) + 1 + SALT_LEN + NONCE_LEN

# scrypt cost settings (n=2^17 is the value suggested in the cryptography docs)
SCRYPT_N = 2 ** 17
SCRYPT_R = 8
SCRYPT_P = 1


def derive_key(password: str, salt: bytes) -> bytes:
    """Turn a password into a 256-bit AES key using scrypt."""
    kdf = Scrypt(salt=salt, length=32, n=SCRYPT_N, r=SCRYPT_R, p=SCRYPT_P)
    return kdf.derive(password.encode("utf-8"))


def encrypt_bytes(data: bytes, password: str) -> bytes:
    salt = os.urandom(SALT_LEN)
    nonce = os.urandom(NONCE_LEN)
    key = derive_key(password, salt)
    header = MAGIC + bytes([VERSION]) + salt + nonce
    # the header is passed as associated data, so it is authenticated too
    ciphertext = AESGCM(key).encrypt(nonce, data, header)
    return header + ciphertext


def decrypt_bytes(blob: bytes, password: str) -> bytes:
    if len(blob) < HEADER_LEN + 16 or not blob.startswith(MAGIC):
        raise ValueError("Not a file created by this tool.")
    if blob[4] != VERSION:
        raise ValueError(f"Unsupported file version {blob[4]}.")
    salt = blob[5:5 + SALT_LEN]
    nonce = blob[5 + SALT_LEN:HEADER_LEN]
    header = blob[:HEADER_LEN]
    key = derive_key(password, salt)
    return AESGCM(key).decrypt(nonce, blob[HEADER_LEN:], header)


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def ask_password(confirm: bool) -> str:
    pw = getpass.getpass("Password: ")
    if confirm:
        if len(pw) < 8:
            sys.exit("[!] Use a password of at least 8 characters.")
        if getpass.getpass("Confirm password: ") != pw:
            sys.exit("[!] Passwords do not match.")
    return pw


def cmd_encrypt(args):
    out = args.output or args.file + ".enc"
    with open(args.file, "rb") as f:
        data = f.read()
    pw = args.password or ask_password(confirm=True)
    start = time.perf_counter()
    blob = encrypt_bytes(data, pw)
    took = time.perf_counter() - start
    with open(out, "wb") as f:
        f.write(blob)
    print(f"[+] Encrypted   : {args.file} ({len(data)} bytes)")
    print(f"[+] Output      : {out} ({len(blob)} bytes)")
    print(f"[+] Algorithm   : AES-256-GCM, key from scrypt (n=2^17, r=8, p=1)")
    print(f"[+] Salt        : {blob[5:5 + SALT_LEN].hex()}")
    print(f"[+] Nonce       : {blob[5 + SALT_LEN:HEADER_LEN].hex()}")
    print(f"[+] SHA-256 in  : {sha256_file(args.file)}")
    print(f"[+] Time taken  : {took:.2f}s")


def cmd_decrypt(args):
    if args.output:
        out = args.output
    else:
        folder, name = os.path.split(args.file)
        if name.endswith(".enc"):
            name = name[:-4]
        out = os.path.join(folder, "decrypted_" + name)
    with open(args.file, "rb") as f:
        blob = f.read()
    pw = args.password or ask_password(confirm=False)
    try:
        data = decrypt_bytes(blob, pw)
    except InvalidTag:
        sys.exit("[!] Decryption FAILED: wrong password or the file has been tampered with.")
    except ValueError as e:
        sys.exit(f"[!] {e}")
    with open(out, "wb") as f:
        f.write(data)
    print(f"[+] Decrypted   : {args.file}")
    print(f"[+] Output      : {out} ({len(data)} bytes)")
    print(f"[+] SHA-256 out : {sha256_file(out)}")


def cmd_hash(args):
    for p in args.files:
        print(f"{sha256_file(p)}  {p}")


def cmd_tamper(args):
    """Testing helper: flip one bit in a copy of an encrypted file."""
    with open(args.file, "rb") as f:
        blob = bytearray(f.read())
    pos = args.offset if args.offset is not None else HEADER_LEN + 1
    if pos >= len(blob):
        sys.exit("[!] Offset is past the end of the file.")
    blob[pos] ^= 0x01
    out = args.output or "tampered_" + os.path.basename(args.file)
    with open(out, "wb") as f:
        f.write(blob)
    print(f"[+] Flipped one bit at byte {pos} -> {out}")


def main():
    parser = argparse.ArgumentParser(description="Encrypt and decrypt files with AES-256-GCM.")
    sub = parser.add_subparsers(dest="command", required=True)

    e = sub.add_parser("encrypt", help="encrypt a file")
    e.add_argument("file")
    e.add_argument("-o", "--output")
    e.add_argument("-p", "--password", help="for testing only; normally you are prompted")
    e.set_defaults(func=cmd_encrypt)

    d = sub.add_parser("decrypt", help="decrypt a file")
    d.add_argument("file")
    d.add_argument("-o", "--output")
    d.add_argument("-p", "--password", help="for testing only; normally you are prompted")
    d.set_defaults(func=cmd_decrypt)

    h = sub.add_parser("hash", help="print SHA-256 of files")
    h.add_argument("files", nargs="+")
    h.set_defaults(func=cmd_hash)

    t = sub.add_parser("tamper", help="testing: flip one bit in a copy of an encrypted file")
    t.add_argument("file")
    t.add_argument("--offset", type=int)
    t.add_argument("-o", "--output")
    t.set_defaults(func=cmd_tamper)

    args = parser.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
