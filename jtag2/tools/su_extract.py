"""Extract and decrypt the CF/CG from a system update container, as xeBuild does.

  python jtag2/tools/su_extract.py [--key FILE] [su20076000_00000000] [out_dir]

Defaults: su17559/su20076000_00000000 and jtag2/out/. Always prints the CF
and CG headers, which are plaintext. With a real 1BL key it also writes
cf_<ver>.bin and cg_<ver>.bin (decrypted, padded to 16 like suGetCF/suGetCG)
and asserts that their xeBuild CRCs match XeBuild/_build/17559/_jtag.ini.

Port of xeBuild-reBuild/src: stfsCheckHeader/stfsCheckHashes/stfsGetFile
(stfs.c), suGetFile/suExtractBl (sysupdate.c:52-108), cfDecrypt/cgDecrypt
(bootloaders.c:224-252).

The 1BL key comes from FILE: either a "1blkey = <hex>" line (options.ini) or
32 hex characters at the start (1blkey.txt). Without --key, xeBuild's own
XeBuild/_build/1blkey.txt and mydata/options.ini are tried; both hold
xeBuild's dummy key. A key counts only if its byte sum is KEY1BL_SUM
(xebuild.h:283). It is never printed or written.
"""
import argparse
import hashlib
import hmac
import re
import struct
import sys
from pathlib import Path

from w1_zeropair import ROOT, be16, be32, ini_crcs, xebuild_crc

KEY_FILES = (ROOT / "XeBuild" / "_build" / "1blkey.txt", ROOT / "XeBuild" / "_build" / "mydata" / "options.ini")

# stfs.c:16-30, stfs.h:9-14, sysupdate.c:14-15
HDR_HASH, HDR_SIZE, CONTENT_TYPE, TITLE_ID, TOP_HASH, SUPD = 0x32C, 0x340, 0x344, 0x360, 0x381, 0x971A
BLOCK, HASH_ENTRY, HASHES, ENTRY = 0x1000, 24, 170, 64
SUPD_MAGIC, SU_CONTENT_TYPE, SU_TITLE_ID = 0x53555044, 0xB0000, 0xFFFE07D1
# xebuild.h:471-496
BL_SIZE, BL_NONCE, BL_BODY, CF_NONCE, CF_BODY, CF_CG_KEY = 0xC, 0x10, 0x20, 0x20, 0x30, 0x330


def rc4(key, data):
    s = list(range(256))
    j = 0
    for i in range(256):
        j = (j + s[i] + key[i % len(key)]) & 0xFF
        s[i], s[j] = s[j], s[i]
    out = bytearray(len(data))
    i = j = 0
    for n, b in enumerate(data):
        i = (i + 1) & 0xFF
        j = (j + s[i]) & 0xFF
        s[i], s[j] = s[j], s[i]
        out[n] = b ^ s[(s[i] + s[j]) & 0xFF]
    return bytes(out)


def hmac16(key, msg):  # XeCryptHmacSha with a 16-byte output
    return hmac.new(key, msg, hashlib.sha1).digest()[:16]


def sha1(b):
    return hashlib.sha1(b).digest()


def key1bl(path):
    """The key in path if its byte sum is right, else None."""
    text = Path(path).read_text(encoding="latin-1")
    m = (re.search(r"^\s*1blkey\s*=\s*([0-9A-Fa-f]{32})\s*$", text, re.M)
         or re.match(r"([0-9A-Fa-f]{32})", text))
    key = bytes.fromhex(m.group(1)) if m else None
    return key if key and sum(key) == 0x983 else None


def stfs_blocks(d):
    """stfsCheckHeader + stfsCheckHashes: the data block offsets, every hash checked."""
    assert be32(d, CONTENT_TYPE) == SU_CONTENT_TYPE and be32(d, TITLE_ID) == SU_TITLE_ID
    assert be32(d, SUPD) == SUPD_MAGIC
    hdr_size = (be32(d, HDR_SIZE) + BLOCK - 1) & ~(BLOCK - 1)
    assert sha1(d[CONTENT_TYPE:hdr_size]) == d[HDR_HASH:HDR_HASH + 20], "header hash"
    blk, ent, off, l2, blocks, more = hdr_size + BLOCK, hdr_size, HASH_ENTRY, None, [], True
    while more:
        i = 0
        while i < HASHES and more:
            if not any(d[ent:ent + HASH_ENTRY]):
                more = False
            else:
                assert sha1(d[blk:blk + BLOCK]) == d[ent:ent + 20], "block 0x%X" % blk
                blocks.append(blk)
                blk += BLOCK
                ent += HASH_ENTRY
            i += 1
        if blk + 2 * BLOCK >= len(d):
            more = False
        else:
            ent = blk
            if be32(d, ent + 20) == 0:
                assert sha1(d[ent:ent + BLOCK]) == d[TOP_HASH:TOP_HASH + 20], "top hash"
                assert sha1(d[hdr_size:hdr_size + BLOCK]) == d[ent:ent + 20], "level-0 table"
                l2 = ent
                blk += BLOCK
                ent = blk
            if l2 is not None:
                assert sha1(d[ent:ent + BLOCK]) == d[l2 + off:l2 + off + 20], "table 0x%X" % ent
            blk += BLOCK
            off += HASH_ENTRY
    return hdr_size + BLOCK, blocks


def stfs_file(d, table, blocks, name):
    """stfsGetFile, trying name then $flash_name (suGetFile)."""
    for want in (name, "$flash_" + name):
        i = 0
        while any(d[table + i * ENTRY:table + (i + 1) * ENTRY]):
            e = d[table + i * ENTRY:table + (i + 1) * ENTRY]
            if e[:40].split(b"\0")[0].decode("latin-1").lower() == want.lower():
                assert e[40] >> 6 & 1, name + " is not contiguous"
                n = int.from_bytes(e[44:47], "little")
                fb = int.from_bytes(e[47:50], "little")
                buf = b"".join(d[blocks[fb + j]:blocks[fb + j] + BLOCK] for j in range(n))
                return buf[:be32(e, 52)]
            i += 1
    raise AssertionError(name + " not found in the container")


def xboxupd(su_path):
    d = Path(su_path).read_bytes()
    table, blocks = stfs_blocks(d)
    upd = stfs_file(d, table, blocks, "xboxupd.bin")
    size = be32(upd, BL_SIZE)
    assert upd[:2] == b"CF" and size <= len(upd)
    assert upd[size:size + 2] == b"CG" and size + be32(upd, size + BL_SIZE) <= len(upd)
    return upd


def headers(upd):
    """The plaintext part: CF 0x00..0x1F (the body starts at 0x30) and CG 0x00..0x0F."""
    size = be32(upd, BL_SIZE)
    cf, cg = upd[:0x20], upd[size:size + 0x10]
    return ("CF: build %d, flags 0x%04X, size 0x%X, base %d.%d, target %d.%d\n"
            "CG: build %d, flags 0x%04X, size 0x%X" % (
                be16(cf, 2), be16(cf, 6), size, be16(cf, 0x10), be16(cf, 0x12),
                be16(cf, 0x14), be16(cf, 0x16), be16(cg, 2), be16(cg, 6), be32(cg, BL_SIZE)))


def decrypt(upd, k):
    # suExtractBl + cfDecrypt
    size = be32(upd, BL_SIZE)
    cf = bytearray((size + 15) & ~15)
    cf[:size] = upd[:size]
    cf[CF_BODY:size] = rc4(hmac16(k, bytes(cf[CF_NONCE:CF_NONCE + 16])), cf[CF_BODY:size])
    assert not any(cf[496:528]), "CF decrypt check (bootloaders.c:237)"
    # cgDecrypt
    cg_size = be32(upd, size + BL_SIZE)
    cg = bytearray((cg_size + 15) & ~15)
    cg[:cg_size] = upd[size:size + cg_size]
    cg[BL_BODY:cg_size] = rc4(hmac16(bytes(cf[CF_CG_KEY:CF_CG_KEY + 16]), bytes(cg[BL_NONCE:BL_NONCE + 16])),
                              cg[BL_BODY:cg_size])
    assert be32(cg, 32) == 0x120000, "CG decrypt check (bootloaders.c:251)"
    return bytes(cf), bytes(cg)


def main(argv):
    ap = argparse.ArgumentParser()
    ap.add_argument("--key", help="file holding the 1BL key")
    ap.add_argument("su", nargs="?", default=str(ROOT / "su17559" / "su20076000_00000000"))
    ap.add_argument("out", nargs="?", default=str(ROOT / "jtag2" / "out"))
    a = ap.parse_args(argv)
    upd = xboxupd(a.su)
    print("%s: container and content hashes OK\n%s" % (a.su, headers(upd)))
    k = next(filter(None, (key1bl(f) for f in ([a.key] if a.key else KEY_FILES))), None)
    if not k:
        print("no valid 1BL key (byte sum check failed): pass --key FILE to decrypt")
        return 2
    out = Path(a.out)
    cf, cg = decrypt(upd, k)
    ver = be16(cf, 20)  # the CF's target build, as iniWriteBl names it (mode_ini.c:138)
    crcs = ini_crcs()
    out.mkdir(parents=True, exist_ok=True)
    for name, data in (("cf_%d.bin" % ver, cf), ("cg_%d.bin" % ver, cg)):
        crc = xebuild_crc(data)
        assert crc in crcs.get(name, ()), "%s: xeBuild crc %08x not in _jtag.ini" % (name, crc)
        (out / name).write_bytes(data)
        print("%s: 0x%X bytes, xeBuild crc %08x matches _jtag.ini" % (out / name, len(data), crc))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
