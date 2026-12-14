# che_guevara_otp

HOTP and TOTP library with a terminal authenticator that unlocks encrypted account secrets using a PIN.

![Irish Che Guevara commemorative stamp](https://raw.githubusercontent.com/wdbm/che_guevara_otp/master/2017_Che_Guevara_%C3%89ire_stamp.png)

This module generates one-time passcodes based on a counter or time, using a secret key assumed known by server and client. Counter-based passcodes are hash-based one-time passcodes (HOTP), defined in [RFC 4226](https://www.rfc-editor.org/rfc/rfc4226). Time-based one-time passcodes (TOTP) are defined in [RFC 6238](https://www.rfc-editor.org/rfc/rfc6238).

For HOTP, the pseudorandom function is HMAC-SHA1 and the associated counter should be incremented after each passcode generation. TOTP is HOTP with a time-derived counter. A common validity interval is 30 seconds. This implementation produces six-digit codes.

## Setup

Python 3.10 or later is required. Create a virtual environment and install the package:

```Bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install che_guevara_otp
che_guevara_otp --version
```

For installation from a source checkout, run the following from the repository directory instead:

```Bash
python -m pip install .
```

Dependencies are installed automatically. The package uses `docopt` for command-line options and `william_blake_crypto`, `cryptography` and `PyYAML` for encrypted storage.

### Desktop launcher

The icon `Che.svg` and terminal launcher `che_guevara_otp.desktop` are supplied as package data. To install both for the current user, the following command can be run using the installed application environment:

```Bash
python - <<'PY'
from importlib.resources import files
from pathlib import Path
import sys

resources = files("che_guevara_otp") / "data"
icon_directory = Path.home() / ".local/share/icons/hicolor/scalable/apps"
launcher_directory = Path.home() / ".local/share/applications"
icon_directory.mkdir(parents=True, exist_ok=True)
launcher_directory.mkdir(parents=True, exist_ok=True)
(icon_directory / "Che.svg").write_bytes((resources / "Che.svg").read_bytes())
launcher = (resources / "che_guevara_otp.desktop").read_text(encoding="utf8")
executable = sys.executable.replace("\\", "\\\\").replace('"', '\\"')
launcher = launcher.replace("Exec=che_guevara_otp", f'Exec="{executable}" -m che_guevara_otp')
(launcher_directory / "che_guevara_otp.desktop").write_text(launcher, encoding="utf8")
PY
```

The launcher uses that environment directly, so activation is not required when launching from the application menu. Keep the environment at the same location. Create the encrypted account files before using the launcher.

## Usage

### Create encrypted accounts

```Bash
che_guevara_otp --create
```

Specify a six-digit PIN twice, then an account name and base32 secret for each account. PINs and secrets are read without echo. Specify an empty account name to finish. At least one valid account is required.

Encrypted accounts are saved at `~/.config/che_guevara_otp/.secrets.enc`, with a matching random salt at `~/.config/che_guevara_otp/.salt.b64`. New files are created with owner-only permissions. Existing files are never overwritten, and validation failures do not write account files. Keep both files together when making backups.

To prepare another account set or PIN, specify two unused file paths:

```Bash
che_guevara_otp --create --secrets-file=accounts.enc --salt-file=accounts.salt.b64
```

Account names must be non-empty printable strings. Base32 secrets may use lowercase letters or omit padding. The stored content is an encrypted YAML mapping with a structure like the following:

```YAML
OmegaBay: XXXXXXXXXXXXXXXXXXXXXXXX
Missile Emporium: YYYYYYYYYYYYYYYYYYYYYYYY
```

### Display codes

```Bash
che_guevara_otp
```

Specify the PIN at the hidden prompt. Naturally sorted accounts, six-digit codes and a refresh countdown are displayed. All accounts use the same time counter and interval.

![Time-based passcodes displayed at a terminal](https://raw.githubusercontent.com/wdbm/che_guevara_otp/master/che_guevara_otp.png)

The interactive display uses an alternate terminal screen, restoring the preceding screen and cursor when closed. Use `--no-clear` for a scrolling record or a large account list.

For one display followed by exit, the following command can be run:

```Bash
che_guevara_otp --once
```

For explicitly selected files, a command like the following can be run:

```Bash
che_guevara_otp --secrets-file=accounts.enc --salt-file=accounts.salt.b64 --once
```

## Controls

|**Cause**   |**Effect**                                                  |
|------------|------------------------------------------------------------|
|`Ctrl+C`    |Close the display or cancel input.                          |
|`--create`  |Request accounts and a PIN, then create new encrypted files.|
|`--once`    |Print current codes and remaining validity, then exit.      |
|`--no-clear`|Append refreshed tables without replacing terminal contents.|
|`--help`    |Show the opening banner, usage and options.                 |
|`--version` |Show the package version.                                   |

## Configuration

|**Option**           |**Default**                             |**Effect**                                                              |
|---------------------|----------------------------------------|------------------------------------------------------------------------|
|`--secrets-file=PATH`|`~/.config/che_guevara_otp/.secrets.enc`|Select the encrypted YAML account file.                                 |
|`--salt-file=PATH`   |`~/.config/che_guevara_otp/.salt.b64`   |Select its matching base64 salt.                                        |
|`--interval=SECONDS` |`30`                                    |Set a positive whole-number interval matching the account configuration.|

Relative paths are resolved from the working directory and tilde expansion is supported. The salt must contain at least 16 decoded bytes.

### PIN and storage protection

PBKDF2-HMAC-SHA256 with 200000 iterations derives a Fernet key from the PIN and stored salt. Decrypted secrets are not written to disk by the application.

Python does not guarantee secure memory erasure and a six-digit PIN has only one million possible values. Possession of the encrypted account file and salt permits offline guessing, so additional protection such as encrypted storage is assumed.

## Code

HOTP passcodes can be generated using a shared base32 secret and an increasing counter:

```Python
>>> import che_guevara_otp
>>> secret = "XXXXXXXXXXXXXXXX"
>>> for nonce in range(3):
...     print(che_guevara_otp.HOTP(secret=secret, nonce=nonce))
...
561452
686073
840123
```

TOTP passcodes use a default interval of 30 seconds:

```Python
>>> import che_guevara_otp
>>> secret = "XXXXXXXXXXXXXXXX"
>>> print(che_guevara_otp.TOTP(secret=secret))
826402
```
