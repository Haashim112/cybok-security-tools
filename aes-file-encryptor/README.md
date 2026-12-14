# AES File Encryptor

Encrypts files with **AES-256-GCM**. The key comes from a password using **scrypt**, with a new random
16-byte salt and 12-byte nonce for every file. GCM is authenticated encryption, so a wrong password
or any change to the encrypted file makes decryption fail instead of giving back corrupted data.

## Run it

```bash
echo "Payroll run: 23 staff, total £41,200" > secret.txt

python3 aes_tool.py encrypt secret.txt          # asks for a password twice
xxd secret.txt.enc | head                        # shows the file is unreadable
python3 aes_tool.py decrypt secret.txt.enc      # writes decrypted_secret.txt
python3 aes_tool.py hash secret.txt decrypted_secret.txt   # hashes should match

python3 aes_tool.py decrypt secret.txt.enc      # try a wrong password -> FAILED
python3 aes_tool.py tamper secret.txt.enc       # flips one bit in a copy
python3 aes_tool.py decrypt tampered_secret.txt.enc   # right password -> still FAILED
```

## Tests

```bash
python3 -m unittest -v test_aes_tool.py
```

9 tests: round trip, plaintext not visible, different output each time, wrong password,
changed ciphertext, changed header, cut-off file, wrong file type, empty file.

## File format

`AESF` (4) | version (1) | salt (16) | nonce (12) | ciphertext + GCM tag (16)

The header is passed to GCM as associated data, so the salt and nonce are protected from changes too.

## Limits

- The whole file is read into memory, so it suits small to medium files.
- Security depends on the password: a weak password can still be guessed offline, though scrypt
  makes each guess slow.
