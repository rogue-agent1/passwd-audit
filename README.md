# passwd_audit

Audit password strength, calculate entropy, detect common patterns, and generate secure passwords.

## Usage

```bash
# Check password strength
python3 passwd_audit.py check "MyP@ssw0rd123"

# Check from stdin
echo "hunter2" | python3 passwd_audit.py check -

# Generate secure passwords
python3 passwd_audit.py generate --length 20 --count 5

# Calculate entropy
python3 passwd_audit.py entropy "correcthorsebatterystaple"
```

## Features
- Entropy calculation (charset + Shannon)
- Common pattern detection (leet speak aware)
- Sequential character detection
- Crack time estimation
- Strength scoring (0-100)
- Secure password generation (secrets module)

## Zero dependencies. Single file. Python 3.8+.
