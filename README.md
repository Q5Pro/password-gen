# password-gen

A secure password generator with strength checking, passphrases, and entropy calculation.

## Usage

```bash
python passgen.py
python passgen.py --length 24 --count 5
python passgen.py --no-symbols --length 20
python passgen.py check "MyP@ssw0rd"
python passgen.py passphrase --words 5
```

## Features

- Cryptographically secure random generation
- Configurable length, character sets
- Exclude similar/ambiguous characters
- Entropy-based strength rating (Very Weak → Very Strong)
- Passphrase generator with word list
- Password analysis and checker

## Made in [discord.gg/codeshare](https://discord.gg/codeshare) · [astra-dev.com.tr](https://astra-dev.com.tr)

## License

MIT
