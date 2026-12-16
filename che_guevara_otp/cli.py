"""
################################################################################
#                                                                              #
# che_guevara_otp                                                              #
#                                                                              #
################################################################################
#                                                                              #
# LICENCE INFORMATION                                                          #
#                                                                              #
# This program generates one-time passcodes that are based either on a counter #
# or time using a secret key that is assumed known by server and client.       #
#                                                                              #
# Copyright (C) 2018 William Breaden Madden                                    #
# SPDX-License-Identifier: GPL-3.0-or-later                                    #
#                                                                              #
# This software is released under the terms of the GNU General Public License  #
# version 3 (GPLv3).                                                           #
#                                                                              #
# This program is free software: you can redistribute it and/or modify it      #
# under the terms of the GNU General Public License as published by the Free   #
# Software Foundation, either version 3 of the License, or (at your option)    #
# any later version.                                                           #
#                                                                              #
# This program is distributed in the hope that it will be useful, but WITHOUT  #
# ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or        #
# FITNESS FOR A PARTICULAR PURPOSE. See the GNU General Public License for     #
# more details.                                                                #
#                                                                              #
# For a copy of the GNU General Public License, see                            #
# <http://www.gnu.org/licenses/>.                                              #
#                                                                              #
################################################################################

Usage:
    che_guevara_otp [--secrets-file=PATH] [--salt-file=PATH] [--interval=SECONDS]
                   [--algorithm=NAME] [--once] [--no-clear]
    che_guevara_otp --create [--secrets-file=PATH] [--salt-file=PATH]
    che_guevara_otp --migrate --new-secrets-file=PATH --new-salt-file=PATH
                    [--secrets-file=PATH] [--salt-file=PATH]
    che_guevara_otp (-h | --help)
    che_guevara_otp --version

Options:
    -h --help                Show usage and options.
    --version                Show the application version.
    --create                 Create an encrypted account file and salt.
    --migrate                Copy a Fernet store to new AES-256-GCM files.
    --new-secrets-file=PATH  Unused path for migrated accounts.
    --new-salt-file=PATH     Unused path for the new salt.
    --algorithm=NAME         OTP hash for all accounts: sha1, sha256 or sha512 [default: sha512].
    --secrets-file=PATH      Encrypted YAML file (default: see below).
    --salt-file=PATH         Base64 salt file (default: see below).
    --interval=SECONDS       Code validity interval [default: 30].
    --once                   Display current codes once and exit.
    --no-clear               Append updates instead of replacing the display.

Default files are ~/.config/che_guevara_otp/.secrets.enc and .salt.b64.
"""

import getpass
import os
import re
import sys
import time
import warnings
from dataclasses import dataclass
from pathlib import Path

from docopt import docopt

from . import (
    __VERSION__,
    DEFAULT_ALGORITHM,
    HOTP,
    natural_sort_list,
    normalise_algorithm,
)
from .storage import (
    CODE_LENGTH,
    create_store,
    derive_key,
    load_secrets,
    migrate_store,
    read_salt,
    validate_secrets,
)

DEFAULT_INTERVAL       = 30
DISPLAY_POLL_SECONDS   = 0.2
DEFAULT_DATA_DIRECTORY = Path.home() / ".config" / "che_guevara_otp"
DEFAULT_SECRETS_PATH   = DEFAULT_DATA_DIRECTORY / ".secrets.enc"
DEFAULT_SALT_PATH      = DEFAULT_DATA_DIRECTORY / ".salt.b64"


@dataclass(frozen=True)
class Configuration:
    secrets_path: Path
    salt_path: Path
    interval_seconds: int
    once: bool
    clear_terminal: bool
    create_requested: bool
    algorithm: str
    migration_paths: tuple[Path, Path] | None


def parse_args(arguments: list[str] | None = None) -> Configuration:
    """
    Parse options and reject invalid intervals before requesting a PIN.
    """
    arguments = list(sys.argv[1:] if arguments is None else arguments)
    options = docopt(__doc__, argv=arguments, version=__VERSION__)
    try:
        interval_seconds = int(options["--interval"])
    except ValueError as error:
        raise ValueError("--interval must be a positive whole number of seconds") from error
    if interval_seconds <= 0:
        raise ValueError("--interval must be a positive whole number of seconds")

    def resolve_path(option: str, default_path: Path) -> Path:
        return Path(options[option]).expanduser() if options[option] is not None else default_path

    migration_paths = None
    if options["--migrate"]:
        migration_paths = (
            Path(options["--new-secrets-file"]).expanduser(),
            Path(options["--new-salt-file"]).expanduser(),
        )
    return Configuration(
        secrets_path=resolve_path("--secrets-file", DEFAULT_SECRETS_PATH),
        salt_path=resolve_path("--salt-file", DEFAULT_SALT_PATH),
        interval_seconds=interval_seconds,
        once=options["--once"],
        clear_terminal=not options["--no-clear"],
        create_requested=options["--create"],
        algorithm=normalise_algorithm(options["--algorithm"]),
        migration_paths=migration_paths,
    )


def request_code(prompt: str = "Unlock with 6-digit PIN: ") -> str:
    """
    Request a hidden PIN and refuse the echoed-input fallback.
    """
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("error", getpass.GetPassWarning)
            code = getpass.getpass(prompt=prompt)
    except getpass.GetPassWarning as error:
        raise ValueError("hidden PIN input is unavailable; run from an interactive terminal") from error
    if not re.fullmatch(rf"[0-9]{{{CODE_LENGTH}}}", code):
        raise ValueError(f"PIN must contain exactly {CODE_LENGTH} digits (0-9)")
    return code


def create_accounts(configuration: Configuration) -> None:
    """
    Request accounts and a confirmed PIN, then create a new encrypted store.
    """
    for path in (configuration.secrets_path, configuration.salt_path):
        if path.exists() or path.is_symlink():
            raise FileExistsError(f"file already exists at {path}; specify unused account and salt paths")
    if configuration.secrets_path.resolve() == configuration.salt_path.resolve():
        raise ValueError("the encrypted account file and salt must have different paths")
    accounts = {}
    code = secret = None
    try:
        print("Specify the new PIN twice.")
        code = request_code("New 6-digit PIN: ")
        if code != request_code("Confirm 6-digit PIN: "):
            raise ValueError("PINs do not match; no account files were written")
        while True:
            name = input("Account name (blank to finish): ").strip()
            if not name:
                break
            if name in accounts:
                raise ValueError("duplicate account name; no account files were written")
            try:
                with warnings.catch_warnings():
                    warnings.simplefilter("error", getpass.GetPassWarning)
                    secret = getpass.getpass("Base32 secret: ")
            except getpass.GetPassWarning as error:
                raise ValueError("hidden secret input is unavailable; run from an interactive terminal") from error
            accounts.update(validate_secrets({name: secret}))
            secret = None
        create_store(accounts, code, configuration.secrets_path, configuration.salt_path)
        print(f"Encrypted accounts saved at {configuration.secrets_path}")
        print(f"Salt saved at {configuration.salt_path}")
    finally:
        code = secret = None
        accounts.clear()


def render_accounts(
    secrets: dict[str, str], cycle: int, algorithm: str = DEFAULT_ALGORITHM
) -> str:
    """
    Render naturally sorted accounts using one shared time counter.
    """
    names = natural_sort_list(list(secrets))
    width = max(len("Account"), *(len(name) for name in names))
    lines = [f"{'Account':<{width}}  Code", f"{'-' * width}  ------"]
    for name in names:
        code = HOTP(secret=secrets[name], nonce=cycle, algorithm=algorithm)
        lines.append(f"{name:<{width}}  {code}")
    return "\n".join(lines)


def display_totp(
    secrets: dict[str, str],
    interval: int = DEFAULT_INTERVAL,
    clear_terminal: bool = True,
    once: bool = False,
    algorithm: str = DEFAULT_ALGORITHM,
) -> None:
    """
    Display codes with a countdown and restore the terminal when interrupted.
    """
    if interval <= 0:
        raise ValueError("code interval must be positive")
    if not secrets:
        raise ValueError("at least one account is required")
    interactive = (
        clear_terminal and not once and sys.stdout.isatty()
        and os.environ.get("TERM", "dumb") != "dumb"
    )
    previous_cycle = None
    previous_remaining = None
    try:
        if interactive:
            sys.stdout.write("\033[?1049h\033[?25l")
        while True:
            timestamp = int(time.time())
            cycle = timestamp // interval
            remaining = interval - timestamp % interval
            if cycle != previous_cycle:
                if interactive:
                    sys.stdout.write("\033[2J\033[H")
                elif previous_cycle is not None:
                    print()
                print(f"che_guevara_otp | {len(secrets)} account(s) | {interval} s interval | HMAC-{algorithm.upper()}\n")
                print(render_accounts(secrets, cycle, algorithm))
                if interactive:
                    print()
                previous_cycle = cycle
                previous_remaining = None
                if not interactive:
                    print(f"\nCodes valid for {remaining} s", flush=True)
                if once:
                    return
            if interactive and remaining != previous_remaining:
                sys.stdout.write(f"\r\033[2KRefresh in {remaining:02d} s | Ctrl+C to close")
                sys.stdout.flush()
                previous_remaining = remaining
            time.sleep(DISPLAY_POLL_SECONDS)
    finally:
        if interactive:
            sys.stdout.write("\033[?25h\033[?1049l")
            sys.stdout.flush()


def main(arguments: list[str] | None = None) -> int:
    """
    Run the display and report failures without exposing secret values.
    """
    secrets = {}
    code = key = None
    try:
        configuration = parse_args(arguments)
        if configuration.create_requested:
            create_accounts(configuration)
            return 0
        if configuration.migration_paths is not None:
            new_secrets, new_salt = configuration.migration_paths
            migrate_store(
                request_code(), configuration.secrets_path, configuration.salt_path,
                new_secrets, new_salt,
            )
            print(f"Encrypted accounts saved at {new_secrets}")
            print(f"Salt saved at {new_salt}")
            print("Use --algorithm sha1 to reproduce the original codes.")
            return 0
        salt = read_salt(configuration.salt_path)
        # Check access before requesting the PIN, without decrypting the file.
        with configuration.secrets_path.open("rb"):
            pass
        code = request_code()
        key = derive_key(code, salt)
        code = None
        secrets = load_secrets(configuration.secrets_path, key)
        key = None
        display_totp(
            secrets, configuration.interval_seconds,
            clear_terminal=configuration.clear_terminal, once=configuration.once,
            algorithm=configuration.algorithm,
        )
        return 0
    except KeyboardInterrupt:
        print("\nClosed.", file=sys.stderr)
        return 130
    except EOFError:
        print("error: input ended before completion", file=sys.stderr)
        return 1
    except (OSError, ValueError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
    finally:
        # Drop references; Python does not guarantee secure memory erasure.
        code = key = None
        secrets.clear()
