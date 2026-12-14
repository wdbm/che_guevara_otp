# -*- coding: utf-8 -*-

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
import hashlib
import hmac
import re
import struct
import time

__version__ = "2026.12.14.2006"
__VERSION__ = __version__


def HOTP(secret: str, nonce: int = 0, leading_zeros: bool = True) -> str | int:
    """
    Return a six-digit HMAC-SHA1 passcode for a non-negative counter. Return an
    integer when `leading_zeros` is false, otherwise return all all six digits
    as a string. The secret is a padded base32 string.
    """
    if not isinstance(nonce, int) or not 0 <= nonce < 2 ** 64:
        raise ValueError("counter must be an integer between 0 and 2**64 - 1")
    key = base64.b32decode(secret, casefold=True)
    message = struct.pack(">Q", nonce)
    digest = hmac.new(key, message, hashlib.sha1).digest()
    offset = digest[-1] & 15
    code = (struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7fffffff) % 1000000
    return str(code).zfill(6) if leading_zeros else code


def TOTP(secret: str, interval: int = 30, leading_zeros: bool = True) -> str | int:
    """
    Return a time-based passcode for a positive whole-number interval.
    """
    if not isinstance(interval, int) or interval <= 0:
        raise ValueError("interval must be a positive whole number of seconds")
    return HOTP(secret, nonce=int(time.time()) // interval, leading_zeros=leading_zeros)


def natural_sort_list(values: list[str]) -> list[str]:
    """
    Return strings ordered naturally, ignoring letter case.
    """
    def sort_key(value: str):
        return [int(part) if part.isdigit() else part.lower() for part in re.split(r"(\d+)", value)]

    return sorted(values, key=sort_key)
