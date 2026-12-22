"""An extended key vault that the 17559 HV accepts, holding the IPTV key.

HvpKeysExLoadKeyVault accepts a 0x4000-byte vault that sub_3760 accepts
(ida/h3_exkv.py). sub_3760 is the KV check, keyed by the CPU key:
  digest = vault[0:0x10]
  plaintext = RC4(HMAC-SHA(cpukey, digest)[:16], vault[0x10:0x4000])
  ok = HMAC-SHA(cpukey, plaintext || 07 12)[:16] == digest
`verify` models it, and it accepts the console's real KV (STATUS.md).

The chain builds the vault at run time in the temp page, so the addon
carries 0x20 bytes, not 0x4000: it zeroes 0x4000 bytes, copies the key to
KEY_OFF and the digest to 0, then RC4s 0x10..0x4000 with the RC4 key.
`material` returns that digest and RC4 key. Both are derived from the CPU
key and are unique to the console: never print them or put them in logs.
`jtag2/out/` is in .gitignore.
"""

import hashlib
import hmac
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SIZE = 0x4000
KEY_OFF = 0xA18         # slot 0x103 (HV slot table 0x10FA4: 0xA00, +0x18); 0x104 follows at 0xDA8
SALT = b"\x07\x12"      # sub_3760: sth 0x712 at var_60, hashed after the plaintext


def cpukey():
    m = re.search(r"\b[0-9A-Fa-f]{32}\b", (ROOT / "nand_data" / "cpukey.txt").read_text(encoding="latin-1"))
    assert m, "no CPU key in nand_data/cpukey.txt"
    return bytes.fromhex(m.group(0))


def rc4(key, data):
    S = list(range(256))
    j = 0
    for i in range(256):
        j = (j + S[i] + key[i % len(key)]) & 0xFF
        S[i], S[j] = S[j], S[i]
    out = bytearray()
    i = j = 0
    for c in data:
        i = (i + 1) & 0xFF
        j = (j + S[i]) & 0xFF
        S[i], S[j] = S[j], S[i]
        out.append(c ^ S[(S[i] + S[j]) & 0xFF])
    return bytes(out)


def _hmac(key, *parts):
    return hmac.new(key, b"".join(parts), hashlib.sha1).digest()[:0x10]


def verify(vault, key):
    """sub_3760: (accepted, plaintext[0x10:])."""
    assert len(vault) == SIZE
    pt = rc4(_hmac(key, vault[:0x10]), vault[0x10:])
    return _hmac(key, pt, SALT) == vault[:0x10], pt


def plaintext(slot_key):
    pt = bytearray(SIZE)
    assert KEY_OFF + len(slot_key) <= 0x1138          # slots 0x103 and 0x104 only (0x105 starts at 0x1138)
    pt[KEY_OFF:KEY_OFF + len(slot_key)] = slot_key
    return bytes(pt)


def material(slot_key, key=None):
    """(digest, rc4 key) for the vault holding slot_key at KEY_OFF, self-checked."""
    key = key or cpukey()
    assert len(key) == 0x10
    pt = plaintext(slot_key)
    digest = _hmac(key, pt[0x10:], SALT)
    rk = _hmac(key, digest)
    # what the chain does at run time: zero, key, digest, RC4 in place
    run = bytearray(SIZE)
    run[KEY_OFF:KEY_OFF + len(slot_key)] = slot_key
    run[:0x10] = digest
    run[0x10:] = rc4(rk, bytes(run[0x10:]))
    ok, got = verify(bytes(run), key)
    assert ok and got == pt[0x10:]
    bad = bytearray(run)
    bad[KEY_OFF] ^= 1
    assert not verify(bytes(bad), key)[0]
    assert not verify(bytes(run), bytes(a ^ 1 for a in key))[0]
    return digest, rk
