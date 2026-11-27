#!/usr/bin/env python3
"""
Password Generator - Generate secure passwords with strength checking.
Made in discord.gg/codeshare · astra-dev.com.tr
"""

import secrets
import string
import sys
import math


LOWERCASE = string.ascii_lowercase
UPPERCASE = string.ascii_uppercase
DIGITS = string.digits
SYMBOLS = "!@#$%^&*()_+-=[]{}|;:,.<>?"
SIMILAR = "il1Lo0O"
AMBIGUOUS = "{}[]()/\\'\"`~,;:.<>"


def generate_password(
    length: int = 16,
    use_upper: bool = True,
    use_digits: bool = True,
    use_symbols: bool = True,
    exclude_similar: bool = False,
    exclude_ambiguous: bool = False,
    custom_exclude: str = "",
) -> str:
    charset = LOWERCASE
    required = []

    if use_upper:
        charset += UPPERCASE
        required.append(secrets.choice(UPPERCASE))
    if use_digits:
        charset += DIGITS
        required.append(secrets.choice(DIGITS))
    if use_symbols:
        syms = SYMBOLS
        if exclude_ambiguous:
            syms = "".join(c for c in syms if c not in AMBIGUOUS)
        charset += syms
        required.append(secrets.choice(syms))

    if exclude_similar:
        charset = "".join(c for c in charset if c not in SIMILAR)

    if custom_exclude:
        charset = "".join(c for c in charset if c not in custom_exclude)

    if not charset:
        print("Error: no characters available with current options.")
        sys.exit(1)

    remaining = length - len(required)
    if remaining < 0:
        remaining = 0
        required = required[:length]

    password = required + [secrets.choice(charset) for _ in range(remaining)]
    secrets.SystemRandom().shuffle(password)
    return "".join(password)


def entropy_bits(password: str) -> float:
    charset_size = 0
    if any(c in LOWERCASE for c in password):
        charset_size += 26
    if any(c in UPPERCASE for c in password):
        charset_size += 26
    if any(c in DIGITS for c in password):
        charset_size += 10
    if any(c in SYMBOLS for c in password):
        charset_size += len(SYMBOLS)
    if charset_size == 0:
        return 0.0
    return len(password) * math.log2(charset_size)


def strength_label(bits: float) -> tuple[str, str]:
    if bits < 28:
        return "Very Weak", "\x1b[31m"
    elif bits < 36:
        return "Weak", "\x1b[33m"
    elif bits < 60:
        return "Fair", "\x1b[33m"
    elif bits < 128:
        return "Strong", "\x1b[32m"
    else:
        return "Very Strong", "\x1b[32m"


def check_password(pwd: str):
    bits = entropy_bits(pwd)
    label, color = strength_label(bits)
    reset = "\x1b[0m"

    has_lower = any(c in LOWERCASE for c in pwd)
    has_upper = any(c in UPPERCASE for c in pwd)
    has_digit = any(c in DIGITS for c in pwd)
    has_sym = any(c in SYMBOLS for c in pwd)

    print(f"\nPassword Analysis")
    print("─" * 40)
    print(f"  Length   : {len(pwd)}")
    print(f"  Entropy  : {bits:.1f} bits")
    print(f"  Strength : {color}{label}{reset}")
    print(f"  Lowercase: {'✓' if has_lower else '✗'}")
    print(f"  Uppercase: {'✓' if has_upper else '✗'}")
    print(f"  Digits   : {'✓' if has_digit else '✗'}")
    print(f"  Symbols  : {'✓' if has_sym else '✗'}")
    print()


def generate_passphrase(words: int = 4) -> str:
    # Simple wordlist for passphrase generation
    wordlist = [
        "apple","beach","cloud","dance","eagle","flame","grant","happy",
        "ivory","joker","knife","lemon","maple","noble","ocean","piano",
        "queen","radar","storm","tiger","ultra","vivid","water","xenon",
        "yacht","zebra","amber","brave","charm","delta","elite","frost",
        "grace","haven","input","jewel","karma","lunar","magic","nerve",
        "orbit","plumb","query","river","solar","trace","unity","valor",
        "world","extra","youth","zones","above","below","cross","dream",
        "eight","field","giant","heart","inner","joint","knack","light",
        "minor","north","onset","power","quick","right","smart","track",
    ]
    sep = secrets.choice(["-", ".", "_", ""])
    chosen = [secrets.choice(wordlist) for _ in range(words)]
    num = secrets.randbelow(9999)
    return sep.join(chosen) + str(num)


def usage():
    print("""Password Generator
Usage:
  passgen.py [options]
  passgen.py check <password>
  passgen.py passphrase [--words N]

Options:
  --length N       Password length (default: 16)
  --count N        Number of passwords to generate (default: 1)
  --no-upper       Exclude uppercase letters
  --no-digits      Exclude digits
  --no-symbols     Exclude symbols
  --no-similar     Exclude similar chars (il1Lo0O)
  --no-ambiguous   Exclude ambiguous symbols
  --exclude CHARS  Exclude specific characters

Examples:
  passgen.py
  passgen.py --length 24 --count 5
  passgen.py --no-symbols --length 20
  passgen.py check "MyP@ssw0rd"
  passgen.py passphrase --words 5
""")


def main():
    args = sys.argv[1:]

    if not args or args[0] in ("-h", "--help"):
        usage()
        return

    def get_opt(flag, default=None):
        if flag in args:
            idx = args.index(flag)
            if idx + 1 < len(args):
                return args[idx + 1]
        return default

    if args[0] == "check":
        if len(args) < 2:
            print("Error: password required")
            sys.exit(1)
        check_password(args[1])
        return

    if args[0] == "passphrase":
        words = int(get_opt("--words", 4))
        phrase = generate_passphrase(words)
        bits = entropy_bits(phrase)
        label, color = strength_label(bits)
        reset = "\x1b[0m"
        print(f"\nPassphrase: {phrase}")
        print(f"Strength  : {color}{label}{reset} ({bits:.0f} bits)")
        print()
        return

    length = int(get_opt("--length", 16))
    count = int(get_opt("--count", 1))
    use_upper = "--no-upper" not in args
    use_digits = "--no-digits" not in args
    use_symbols = "--no-symbols" not in args
    no_similar = "--no-similar" in args
    no_ambiguous = "--no-ambiguous" in args
    custom_exclude = get_opt("--exclude", "")

    print()
    for i in range(count):
        pwd = generate_password(
            length=length,
            use_upper=use_upper,
            use_digits=use_digits,
            use_symbols=use_symbols,
            exclude_similar=no_similar,
            exclude_ambiguous=no_ambiguous,
            custom_exclude=custom_exclude or "",
        )
        bits = entropy_bits(pwd)
        label, color = strength_label(bits)
        reset = "\x1b[0m"
        if count == 1:
            print(f"Password: {pwd}")
            print(f"Strength: {color}{label}{reset} ({bits:.0f} bits)")
        else:
            print(f"  {pwd}  {color}[{label}]{reset}")
    print()


if __name__ == "__main__":
    main()
