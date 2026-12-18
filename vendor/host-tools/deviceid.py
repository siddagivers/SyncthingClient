#!/usr/bin/env python3
"""Compute Syncthing device IDs from a DER certificate, replicating
lib/protocol/deviceid.go + luhn.go exactly (verified against real
syncthing v2.2.0 `device-id` output)."""
import base64, hashlib, sys

ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"

def codepoint32(b):
    if ord('A') <= b <= ord('Z'):
        return b - ord('A')
    if ord('2') <= b <= ord('7'):
        return b + 26 - ord('2')
    raise ValueError(f"invalid char {chr(b)}")

def luhn32(s):
    factor = 1
    total = 0
    for ch in s:
        cp = codepoint32(ord(ch))
        addend = factor * cp
        factor = 2 if factor == 1 else 1
        addend = (addend // 32) + (addend % 32)
        total += addend
    return ALPHABET[(32 - total % 32) % 32]

def luhnify(s):
    assert len(s) == 52
    res = []
    for i in range(4):
        p = s[i*13:(i+1)*13]
        res.append(p)
        res.append(luhn32(p))
    return "".join(res)

def chunkify(s):
    return "-".join(s[i*7:(i+1)*7] for i in range(len(s)//7))

def device_id_string(der):
    raw = base64.b32encode(hashlib.sha256(der).digest()).decode().rstrip("=")
    assert len(raw) == 52
    return chunkify(luhnify(raw))

if __name__ == "__main__":
    for path in sys.argv[1:]:
        der = open(path, "rb").read()
        print(f"{path}: {device_id_string(der)}")