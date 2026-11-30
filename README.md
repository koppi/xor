# xor

An authenticated one-time pad for files: the plaintext is XORed with a random key stream, and an HMAC-SHA256 tag detects tampering or a wrong key before any plaintext is written.

## Install

Requires a C99 compiler; no external crypto libraries.

From source:

```bash
git clone https://github.com/koppi/xor
sudo make -C xor release install
```

Or build the single file directly:

```bash
curl -L 'https://github.com/koppi/xor/raw/master/xor.c' | gcc -O3 -x c -o /usr/local/bin/xor -
```

On Windows, use an MSYS2 **UCRT64** shell with `mingw-w64-ucrt-x86_64-gcc` and `make`, then run `make WINDOWS=1 release`.

Random bytes come from `getrandom()` on Linux, `BCryptGenRandom`/`CryptGenRandom` on Windows, with `/dev/urandom` as a fallback. All are cryptographically secure sources.

## Usage

```text
xor -e [-f] KEYFILE -i INPUT -o OUTPUT   # encrypt
xor -d KEYFILE -i INPUT -o OUTPUT        # decrypt
```

```bash
xor -e abc.key -i abc.txt -o abc.enc
xor -d abc.key -i abc.enc -o abc.txt
```

`--encrypt`, `--decrypt`, `--input`, `--output`, `--force` and `--help` are accepted as long options. Input, keyfile and output must be three different files.

## File formats

- **Key file**: 32-byte random HMAC key, followed by one random pad byte per plaintext byte.
- **Encrypted file**: ciphertext, followed by a 32-byte HMAC-SHA256 tag over the ciphertext.

Both are created with mode `0600` (owner-only). Decryption verifies the tag first and writes plaintext only if it matches.

## Security notes

- Use each key **exactly once**: reusing one lets an attacker compute `C1 XOR C2 = P1 XOR P2`. Encryption refuses to overwrite an existing key file unless `-f`/`--force` is given, which is intended only for deliberate replacement.
- Keep key files separate from ciphertext, share them only over a secure channel, and erase them securely when no longer needed.
- A truly random, single-use pad is information-theoretically unbreakable; the HMAC tag adds integrity, which plain XOR does not provide.
- Sensitive buffers are zeroed before being freed, and partial outputs are removed if an operation fails.

## Author

Jakob Flierl ([koppi](https://github.com/koppi))
