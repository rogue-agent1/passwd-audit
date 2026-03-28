#!/usr/bin/env python3
"""passwd_audit — Audit password strength and check against common patterns.

Usage:
    passwd_audit.py check "MyP@ssw0rd123"
    passwd_audit.py check --file passwords.txt
    passwd_audit.py generate --length 20 --count 5
    passwd_audit.py entropy "correcthorsebatterystaple"
    echo "hunter2" | passwd_audit.py check -
"""

import sys
import re
import math
import string
import secrets
import argparse
import json

# Common password patterns (simplified)
COMMON_PATTERNS = [
    r'^password',
    r'^123456',
    r'^qwerty',
    r'^admin',
    r'^letmein',
    r'^welcome',
    r'^monkey',
    r'^dragon',
    r'^master',
    r'^abc123',
    r'(.)\1{3,}',  # 4+ repeated chars
    r'^[a-z]+\d{1,4}$',  # word + short number
    r'^\d{4,8}$',  # only digits
    r'^[a-z]{1,6}$',  # only short lowercase
]

LEET_MAP = {'@': 'a', '0': 'o', '1': 'l', '3': 'e', '4': 'a', '5': 's', '7': 't', '$': 's', '!': 'i'}


def calculate_entropy(password: str) -> float:
    """Calculate password entropy in bits."""
    charset_size = 0
    if re.search(r'[a-z]', password):
        charset_size += 26
    if re.search(r'[A-Z]', password):
        charset_size += 26
    if re.search(r'\d', password):
        charset_size += 10
    if re.search(r'[^a-zA-Z0-9]', password):
        charset_size += 33
    
    if charset_size == 0:
        return 0
    
    return len(password) * math.log2(charset_size)


def shannon_entropy(password: str) -> float:
    """Calculate Shannon entropy."""
    if not password:
        return 0
    freq = {}
    for c in password:
        freq[c] = freq.get(c, 0) + 1
    entropy = 0
    for count in freq.values():
        p = count / len(password)
        entropy -= p * math.log2(p)
    return entropy * len(password)


def check_password(password: str) -> dict:
    """Analyze password strength."""
    length = len(password)
    
    checks = {
        'length': length,
        'has_lower': bool(re.search(r'[a-z]', password)),
        'has_upper': bool(re.search(r'[A-Z]', password)),
        'has_digit': bool(re.search(r'\d', password)),
        'has_special': bool(re.search(r'[^a-zA-Z0-9]', password)),
        'unique_chars': len(set(password)),
        'entropy_bits': round(calculate_entropy(password), 1),
        'shannon_bits': round(shannon_entropy(password), 1),
    }
    
    # Check common patterns
    lower_pw = password.lower()
    deleet = ''.join(LEET_MAP.get(c, c) for c in lower_pw)
    
    issues = []
    if length < 8:
        issues.append('Too short (< 8 chars)')
    if length < 12:
        issues.append('Short (< 12 chars)')
    if not checks['has_lower']:
        issues.append('No lowercase letters')
    if not checks['has_upper']:
        issues.append('No uppercase letters')
    if not checks['has_digit']:
        issues.append('No digits')
    if not checks['has_special']:
        issues.append('No special characters')
    if checks['unique_chars'] < length * 0.5:
        issues.append('Low character diversity')
    
    for pattern in COMMON_PATTERNS:
        if re.search(pattern, lower_pw, re.IGNORECASE) or re.search(pattern, deleet, re.IGNORECASE):
            issues.append(f'Matches common pattern')
            break
    
    # Sequential chars
    for i in range(len(password) - 2):
        if ord(password[i]) + 1 == ord(password[i+1]) == ord(password[i+2]) - 1:
            issues.append('Contains sequential characters')
            break
    
    # Score
    score = 0
    score += min(length * 4, 40)  # length (max 40)
    score += checks['unique_chars'] * 2  # diversity
    if checks['has_lower']: score += 5
    if checks['has_upper']: score += 10
    if checks['has_digit']: score += 10
    if checks['has_special']: score += 15
    score -= len(issues) * 10
    score = max(0, min(100, score))
    
    if score >= 80:
        strength = 'Strong'
    elif score >= 60:
        strength = 'Moderate'
    elif score >= 40:
        strength = 'Weak'
    else:
        strength = 'Very Weak'
    
    checks['score'] = score
    checks['strength'] = strength
    checks['issues'] = issues
    
    # Crack time estimate (rough, based on entropy)
    bits = checks['entropy_bits']
    if bits < 30:
        checks['crack_time'] = 'Instant'
    elif bits < 40:
        checks['crack_time'] = 'Minutes'
    elif bits < 50:
        checks['crack_time'] = 'Hours'
    elif bits < 60:
        checks['crack_time'] = 'Days'
    elif bits < 70:
        checks['crack_time'] = 'Months'
    elif bits < 80:
        checks['crack_time'] = 'Years'
    else:
        checks['crack_time'] = 'Centuries'
    
    return checks


def cmd_check(args):
    if args.password == '-':
        passwords = [l.strip() for l in sys.stdin if l.strip()]
    elif args.file:
        with open(args.file) as f:
            passwords = [l.strip() for l in f if l.strip()]
    else:
        passwords = [args.password]
    
    for pw in passwords:
        result = check_password(pw)
        masked = pw[:2] + '*' * (len(pw) - 4) + pw[-2:] if len(pw) > 4 else '****'
        
        if args.json:
            result['masked'] = masked
            print(json.dumps(result, indent=2))
        else:
            icon = {'Strong': '🟢', 'Moderate': '🟡', 'Weak': '🟠', 'Very Weak': '🔴'}
            print(f'{icon.get(result["strength"], "?")} {masked}: {result["strength"]} ({result["score"]}/100)')
            print(f'  Entropy: {result["entropy_bits"]} bits | Crack time: {result["crack_time"]}')
            print(f'  Length: {result["length"]} | Unique: {result["unique_chars"]} | Charset: {"lower " if result["has_lower"] else ""}{"upper " if result["has_upper"] else ""}{"digit " if result["has_digit"] else ""}{"special" if result["has_special"] else ""}')
            if result['issues']:
                print(f'  Issues: {"; ".join(result["issues"])}')
            print()


def cmd_generate(args):
    charset = ''
    if not args.no_lower:
        charset += string.ascii_lowercase
    if not args.no_upper:
        charset += string.ascii_uppercase
    if not args.no_digits:
        charset += string.digits
    if not args.no_special:
        charset += '!@#$%^&*()-_=+[]{}|;:,.<>?'
    
    for _ in range(args.count):
        pw = ''.join(secrets.choice(charset) for _ in range(args.length))
        result = check_password(pw)
        print(f'{pw}  ({result["entropy_bits"]} bits)')


def cmd_entropy(args):
    pw = args.password
    bits = calculate_entropy(pw)
    shannon = shannon_entropy(pw)
    print(f'Password: {pw}')
    print(f'Length: {len(pw)}')
    print(f'Charset entropy: {bits:.1f} bits')
    print(f'Shannon entropy: {shannon:.1f} bits')
    print(f'Unique chars: {len(set(pw))} / {len(pw)}')


def main():
    p = argparse.ArgumentParser(description='Password strength auditor')
    p.add_argument('--json', action='store_true')
    sub = p.add_subparsers(dest='cmd', required=True)

    s = sub.add_parser('check', help='Check password strength')
    s.add_argument('password', nargs='?', default='-')
    s.add_argument('--file', help='Check passwords from file')
    s.set_defaults(func=cmd_check)

    s = sub.add_parser('generate', help='Generate strong passwords')
    s.add_argument('--length', type=int, default=20)
    s.add_argument('--count', type=int, default=5)
    s.add_argument('--no-lower', action='store_true')
    s.add_argument('--no-upper', action='store_true')
    s.add_argument('--no-digits', action='store_true')
    s.add_argument('--no-special', action='store_true')
    s.set_defaults(func=cmd_generate)

    s = sub.add_parser('entropy', help='Calculate password entropy')
    s.add_argument('password')
    s.set_defaults(func=cmd_entropy)

    args = p.parse_args()
    args.func(args)


if __name__ == '__main__':
    main()
