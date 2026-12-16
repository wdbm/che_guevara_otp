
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
# Copyright (C) 2018-2026 William Breaden Madden                               #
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
"""

import base64
import hmac
import re
import struct
import time

__version__ = "2026.12.15.1952"
__VERSION__ = __version__


DEFAULT_ALGORITHM = "sha512"


def normalise_algorithm(algorithm: str) -> str:
    """Return a supported HMAC digest name."""
    name = algorithm.lower()
    if name not in ("sha1", "sha256", "sha512"):
        raise ValueError("select sha1, sha256 or sha512 for the OTP algorithm")
    return name


def HOTP(
    secret: str,
    nonce: int = 0,
    leading_zeros: bool = True,
    algorithm: str = DEFAULT_ALGORITHM,
) -> str | int:
    """
    Return a six-digit counter-based passcode for a padded base32 secret.

    Specify `sha1` for RFC 4226. Return an integer when `leading_zeros` is false.
    """
    if not isinstance(nonce, int) or not 0 <= nonce < 2 ** 64:
        raise ValueError("counter must be an integer between 0 and 2**64 - 1")
    algorithm = normalise_algorithm(algorithm)
    key = base64.b32decode(secret, casefold=True)
    message = struct.pack(">Q", nonce)
    digest = hmac.digest(key, message, algorithm)
    offset = digest[-1] & 15
    code = (struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7fffffff) % 1000000
    return str(code).zfill(6) if leading_zeros else code


def TOTP(
    secret: str,
    interval: int = 30,
    leading_zeros: bool = True,
    algorithm: str = DEFAULT_ALGORITHM,
) -> str | int:
    """Return a time-based passcode for a positive whole-number interval."""
    if not isinstance(interval, int) or interval <= 0:
        raise ValueError("interval must be a positive whole number of seconds")
    return HOTP(secret, nonce=int(time.time()) // interval,
                leading_zeros=leading_zeros, algorithm=algorithm)


def natural_sort_list(values: list[str]) -> list[str]:
    """
    Return strings ordered naturally, ignoring letter case.
    """
    def sort_key(value: str):
        return [int(part) if part.isdigit() else part.lower() for part in re.split(r"(\d+)", value)]

    return sorted(values, key=sort_key)
