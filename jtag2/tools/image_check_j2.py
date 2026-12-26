"""W4: pre-flash check of a JTAG2 image (`build_image.py`) and its xeBuild log.

Prints offsets, versions, flags and hashes only, never the CPU key, KV or
pairing bytes. The expected payload, chain and SMC are regenerated
(`jtag2_chain.py`, `smc_jtag2.py`), so the image must hold exactly what the
generators give today.

- **Log**:
  - the external payload, read verbatim (no size patch);
  - `data_j2/smc.bin`, "unknown SMC found", "jtag hack found in SMC binary!";
  - CF/CG 17559 as ini lines 4-5 and 8-9, at 0x70000 and 0x80000;
  - the LDV;
  - the addon byte count;
  - both CG overflow files;
  - pairing not all zero;
  - no ERROR, and no WARNING but the missing user ini.
- **Every page of the system area** (NAND 0..0xE4000) has the right ECC
  (FullChain `nand.calculate_ecc`), and no block there is bad.
- **Layout** (PLAN.md §2): CB/CD/CE 5770/5770/1888 at 0x8000, CF/CG 17559
  in both slots, CB/CD 5771/8453 at 0xD5060.
- **Unchanged from the known-good image** (what boots today):
  - the flash header, KV, first chain (CB/CD/CE), virtual fuses and XeLL.
- **Unchanged from the probe image** (booted on hardware 2026-12-22):
  - freeboot;
  - the slot-1 CG;
  - the slot-1 CF, apart from xeBuild's `-norandom` filler (plaintext
    0x30-0x67, 0x220-0x22F);
  - CB 5771/CD 8453, apart from CB 0x30-0x3F.
  That CB field is HMAC-SHA(CPU key, CB key | CB 0x20-0x2F | smcChecksum of
  this image's SMC) (`keys.c` `cbaEncrypt`, `smcChecksum`), recomputed here.
- **Payload and SMC**:
  - NAND 0x200 is stage 0;
  - the SMC decrypts to the W2 SMC (apart from xeBuild's key word at 0).
- **Patch area**:
  - the stock file byte for byte (its last word is set 4's FFFFFFFF, now
    `jtag2.bin`'s first);
  - then the rest of `jtag2.bin`, xeBuild's FFFFFFFF and the count;
  - the chain at NAND 0x92000.
- **`native`** (xebuildBugFix's `-t jtag2`, PLAN.md §4.7): the image must hold
  exactly what `h3kvraw`'s does. The log instead has the built-in stage 0
  and chain, the JTAG slot's CF/CG copied from the system update, the SMC as
  the known "ARGON_DATA JTAG2", the chain's copy to 0xF7D000, and no
  `[rawpatch]`.
- **`native-split`** (PLAN.md §4.8, phase 2): as `native`, but the first
  chain is CB_A, CB_B, CD 5774 and CE 1888 (10 `[falconbl]` lines), paired
  to the console as a retail split CB is (STATUS.md, H5 and H5b). Each is
  decrypted with xeBuild's key derivation and must equal `common/`'s
  plaintext: the CB_A with its pairing (0x20-0x3F) zero; the CB_B with the
  known-good image's pairing and a recomputed SMC HMAC. The chain must end
  before the JTAG CF. The JTAG CF has the CB_B's pairing, xeBuild's LDV
  and a valid CPU-key HMAC; `cd5774_slot` must give 0xD000 for it and
  0xE000 for slot 1. The LDV must equal the fused one (`nand_data/fuses.txt`
  or `JTAG2_FUSED_CF_LDV`), or the check says not for flashing.
- **Raw variants** (`h3kvraw`), instead of the above:
  - the log has the `[rawpatch]` entry and its copy, and no addon;
  - the patch area is the stock file, FFFFFFFF and count 0;
  - the SMC config block (0xF7C000): the config page is the known-good
    image's, the chain is at 0xF7D000, the rest is erased, and every
    written page has the right ECC.
- **CF slot 0**:
  - slot byte 0x21B and word 0x21C are 0, so CD 5770 gives 0xD000
    (`native-split`: see above);
  - its code (0x230 on) is the same as slot 1's and the extracted CF's.
- **CF slot 1**:
  - slot byte 1, pairing and LDV equal the known-good image's, pairing not
    all zero.

usage: python image_check_j2.py <image> <h2|h3|h3post|h3map|h3kv|h3kvpost|h3kvraw|native|native-split|s0entry|s0copy|s1copy> <full|dry> <build log>
         [known-good image] [probe image]
"""

import hashlib
import hmac
import os
import re
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(ROOT / "third_party" / "Xbox360FullChain"))
sys.path.insert(0, str(HERE / "ida"))
sys.path.insert(0, str(HERE))
import nand  # noqa: E402  (FullChain)
import jtag2_chain as J  # noqa: E402
import smc_jtag2 as S  # noqa: E402
from image_check import PATCHES, STOCK, SYSTEM_END, cf_plain, load  # noqa: E402
from su_extract import hmac16, key1bl, rc4  # noqa: E402
from w1_zeropair import be16, be32, cd5770_slot  # noqa: E402

P = nand.RAW_PAGE_SIZE
M64 = (1 << 64) - 1
LAYOUT = [  # (offset, magic, build, size), from the xeBuild log
    (0x8000, b"CB", 5770, 0x8E40), (0x10E40, b"CD", 5770, 0x56C0), (0x16500, b"CE", 1888, None),
    (0x70000, b"CF", 17559, 0x4560), (0x74560, b"CG", 17559, None),
    (0x80000, b"CF", 17559, 0x4560), (0x84560, b"CG", 17559, None),
    (0xD5060, b"CB", 5771, 0x9340), (0xDE3A0, b"CD", 8453, 0x5780)]
SAME_AS_KNOWN = {"header": (0, 0x200), "KV": (0x4000, 0x8000), "CB/CD/CE 5770": (0x8000, 0x6C570),
                 "virtual fuses 0-6": (0x95000, 0x95038), "XeLL": (0x95060, 0xD5060)}
CB2, CB2_END = 0xD5060, 0xE3B20          # CB 5771 + CD 8453
FILLER = set(range(0x30, 0x68)) | set(range(0x220, 0x230))
NATIVE = {"native": "h3kvraw", "native-split": "h3kvraw"}   # the variant whose image a native build must equal
SPLIT_LAYOUT = [  # the first chain of native-split, from its xeBuild log
    (0x8000, b"CB", 5774, 0x2000), (0xA000, b"CB", 5774, 0x9680), (0x13680, b"CD", 5774, 0x5080),
    (0x18700, b"CE", 1888, 0x5606A)]
SPLIT_END = 0x6E770                      # the CE's end, xeBuild's padded size 0x56070
FUSES = ROOT / "nand_data" / "fuses.txt"  # the console's fuse lines, XeLL's print (optional; secret, gitignored)
STATED_LDV = os.environ.get("JTAG2_FUSED_CF_LDV")   # or the fused CF LDV as the user states it
STATED_CB_LDV = os.environ.get("JTAG2_FUSED_CB_LDV") or None   # and the fused CB LDV


def check_log(log, addon_len, raw_len=None, native=False, split=False):
    """addon_len: jtag2.bin's size; raw_len: jtag2raw.bin's, for a raw variant (no addon) or a
    native build (the same chain, placed by xeBuild)."""
    t = Path(log).read_text(encoding="latin-1")
    if native:    # xebuildBugFix build.c loadJtag2, placeJtag2Chain; sysupdate.c suCopyBl; smc.c
        need = ["building jtag2 image", "parsing ini at '17559j2/_jtag2.ini'", "[rawpatch] label not found in ini",
                "using built in jtag2 stage 0 (0x200 bytes)", "using built in jtag2 chain (0x%x bytes)" % (raw_len + 0x10),
                "copied SUPD/xboxupd.bin/CF_17559.bin (0x4560 bytes) for the JTAG slot",
                "copied SUPD/xboxupd.bin/CG_17559.bin", "reading data_j2/smc.bin (0x3000 bytes)",
                "known modified SMC found, type: ARGON_DATA JTAG2", "jtag hack found in SMC binary!",
                "found (4) 'cf_17559.bin'", "found (5) 'cg_17559.bin'", "found (8) 'cf_17559.bin'", "found (9) 'cg_17559.bin'",
                "adding cf_17559.bin at raw offset 0x00070000", "adding cf_17559.bin at raw offset 0x00080000",
                "adding payload_jtag2.bin at raw offset 0x00000200 len 0x200",
                "jtag2: jtag2chain.bin (0x%x bytes) copied to raw offset 0x%x (end: 0x%x), its key vault digest filled in"
                % (raw_len, J.RAW_NAND, J.RAW_NAND + raw_len),
                "Writing CG patch slot overflow data to sysupdate.xexp1",
                "Writing target CG patch slot overflow data to sysupdate.xexp2"]
        if split:     # filelist_ini.c's 10-line [falconbl]; build.c encodeBls, loadBlFiles
            need = [n.replace("found (9)", "found (10)").replace("found (8)", "found (9)").replace("found (5)", "found (6)")
                    .replace("found (4)", "found (5)") for n in need]
            need += ["ini dictates a split CB JTAG chain for this model", "found (1) 'cba_5774.bin'",
                     "found (2) 'cbb_5774.bin'", "found (3) 'cd_5774.bin'", "found (4) 'ce_1888.bin'",
                     "pairing cbb_5774.bin to the console", "jtag2: the first chain ends at 0x%x" % SPLIT_END]
        assert not re.search(r"(?<![\w])jtag2\.bin|jtag2raw|\[rawpatch\] \(|external patch files", t)
        ldv = check_log_tail(t, need)
        # build.c encodeBls FILE_JTAG_CF: the split chain's JTAG CF is paired for CD 5774 (cfEncrypt keep 2)
        assert ("jtag2: pairing the JTAG CF for the split chain's CD, LDV %d" % ldv in t) == split
        return ldv
    # the older exe calls the W2 SMC unknown; xebuildBugFix's jtag2 build knows it (smc.c)
    assert "unknown SMC found" in t or "known modified SMC found, type: ARGON_DATA JTAG2" in t
    need = ["reading 17559j2/bin/payload.bin (0x200 bytes)", "reading data_j2/smc.bin (0x3000 bytes)",
            "jtag hack found in SMC binary!",
            "found (4) 'cf_17559.bin'", "found (5) 'cg_17559.bin'", "found (8) 'cf_17559.bin'", "found (9) 'cg_17559.bin'",
            "adding cf_17559.bin at raw offset 0x00070000", "adding cf_17559.bin at raw offset 0x00080000",
            "Writing CG patch slot overflow data to sysupdate.xexp1",
            "Writing target CG patch slot overflow data to sysupdate.xexp2"]
    if raw_len is None:
        need += ["reading 17559j2/bin/jtag2.bin (0x%x bytes)" % addon_len,
                 "added 0x%x bytes to patches via 1 external patch files" % (addon_len - 4)]
    else:     # parseIni and buildFlash's messages (filelist_ini.c:712, build.c:4049)
        need += ["found (1) 'jtag2raw.bin' offset: 0x%08x" % J.RAW_NAND,
                 "[rawpatch] (1): 'jtag2raw.bin' copied to offset 0x%x len: 0x%x (end: 0x%x) successfully!"
                 % (J.RAW_NAND, raw_len, J.RAW_NAND + raw_len)]
        assert "jtag2.bin" not in t and "external patch files" not in t
    return check_log_tail(t, need)


def check_log_tail(t, need):
    missing = [n for n in need if n not in t]
    assert not missing, missing
    assert "patching payload.bin to load size" not in t       # only the built-in payload is patched
    assert "ERROR" not in t
    warn = [l for l in t.splitlines() if "WARNING" in l]
    assert warn == ["******* WARNING: could not open user ini at 'data_j2/options.ini', skipping"], warn
    m = re.search(r"LDV was already set to (\d+)", t)     # build_image.py's -o cfldv=N (image_read.c)
    if m:
        ldv = int(m.group(1))
        assert "setting LDV from image" not in t
    else:
        ldv = int(re.search(r"setting LDV from image to (\d+)", t).group(1))
    pair = re.findall(r"pairing set to: ([0-9a-fA-F ]+)", t)
    assert pair and all(any(int(x, 16) for x in p.split()) for p in pair), "pairing all zero"
    return ldv


def check_split(data, k, pair):
    """native-split's first chain: decrypt CB_A > CB_B > CD > CE as keys.c encrypts them
    (cbaEncrypt2 zero-paired, cbbEncrypt paired with the CB_A's flags 0x1000, cdEncrypt,
    ceEncrypt) and compare with common/'s plaintext, the nonces put back. The CB_B carries the
    console's pairing (pair, 3 bytes), xeBuild's CB_LDV byte and the SMC HMAC, as in a retail
    split-CB image. Returns the names and the CB_B's 0x20-0x23 word."""
    common = ROOT / "work" / "xebuild" / "common"
    prev, out = None, []
    for i, (off, _, _, size) in enumerate(SPLIT_LAYOUT):
        enc = data[off:off + size]
        nonce = enc[0x10:0x20]
        if i == 0:
            key = hmac16(k, nonce)
        elif i == 1:
            flags = be16(data, 0x8006)
            assert flags & 0x1000 and not flags & 1, hex(flags)      # cbbEncrypt: hdr form, CPU key (retail CB_A)
            hdr = bytearray(data[0x8000:0x8010])
            hdr[6:8] = b"\0\0"
            key = hmac16(prev, nonce + cpukey() + bytes(hdr))
        else:
            key = hmac16(prev, nonce)
        plain = bytearray(enc[:0x20]) + rc4(key, enc[0x20:])
        name = ("cba_5774", "cbb_5774", "cd_5774", "ce_1888")[i]
        want = bytearray((common / (name + ".bin")).read_bytes()[:size])
        want[0x10:0x20] = nonce
        if i == 0:
            want[0x20:0x40] = bytes(0x20)                              # checkBl's zeroing: pairing, LDV, HMAC
            assert not any(plain[0x20:0x40]), name
        elif i == 1:                                                   # cbbEncrypt, not zero
            assert plain[0x20:0x23] == pair and not any(plain[0x24:0x30]), name
            mac = hmac.new(cpukey(), key + bytes(plain[0x20:0x30]) + smc_checksum(data[0x1000:0x4000]), hashlib.sha1)
            assert plain[0x30:0x40] == mac.digest()[:16], "CB_B SMC HMAC"
            cbb_word = be32(plain, 0x20)
            want[0x20:0x40] = plain[0x20:0x40]
        assert plain == want, name
        prev = key
        out.append(name)
    assert set(data[SPLIT_END:0x70000]) <= {0}
    return out, cbb_word


def ecd(raw_page):
    """The page's 4 ECD bytes by the 17559 kernel's rule (`SfcxEncodeECC`, 0x800969F0): over the
    0x200 data bytes and the spare's first 102 bits as stored (bytes 0-11 and byte 12's low 6
    bits, the block type), into the top 26 bits of the spare's last LE word. FullChain's
    `nand.calculate_ecc` zeroes the block type first, so it agrees only on type-0 pages. The
    [rawpatch] pages have an FF spare: block type 0x3F."""
    page = bytearray(raw_page[:P])
    bt = page[0x20C] & 0x3F
    page[0x20C], page[0x20D:P] = bt, b"\0\0\0"
    val = 0
    for bit in range(0x1066):
        if bit & 31 == 0:
            v = ~int.from_bytes(page[bit // 8:bit // 8 + 4], "little") & 0xFFFFFFFF
        val ^= v & 1
        v >>= 1
        if val & 1:
            val ^= 0x6954559
        val >>= 1
    return ((((~val & 0xFFFFFFFF) << 6) & 0xFFFFFFFF) | bt).to_bytes(4, "little")


def smc_plain(enc):
    """keys.c smcEncrypt, inverted."""
    out, s, j = bytearray(enc), list(b"BuNy"), 0
    for i, c in enumerate(enc):
        out[i] = c ^ s[j]
        t = c * 251
        j = (j + 1) & 3
        s[j] = (s[j] + t) & 0xFF
        s[(j + 1) & 3] = (s[(j + 1) & 3] + (t >> 8)) & 0xFF
    return bytes(out)


def smc_checksum(enc):
    """keys.c smcChecksum: two 64-bit sums, each rotated per word."""
    s1 = s2 = 0
    rotl = lambda v, n: ((v << n) | (v >> (64 - n))) & M64  # noqa: E731
    for (v,) in struct.iter_unpack(">I", enc):
        s1, s2 = rotl((s1 + v) & M64, 29), rotl((s2 - v) & M64, 31)
    return struct.pack(">QQ", s1, s2)


def fused_cf_ldv(text):
    """The fused CF LDV as CD 5774 reads it (0x948-0xA40, like CD 5770's 0x8A0): the highest
    nonzero line of 7-11 (line 7 alone if line 0 has 0x03 in its top byte), as 16 per line before
    it plus that line's nibbles down to its lowest nonzero one. Reads lines 0 and 7-11 only (3-6
    are the CPU key); XeLL's "fuseset NN: <16 hex>" lines."""
    f = {int(n): int(v, 16) for n, v in re.findall(r"fuse ?set ?(\d\d)\s*:\s*(?:0x)?([0-9A-Fa-f]{16})", text, re.I)
         if int(n) == 0 or 7 <= int(n) <= 11}
    assert sorted(f) == [0, 7, 8, 9, 10, 11], sorted(f)
    for i in range(0 if f[0] & 3 << 56 else 4, -1, -1):
        if f[7 + i]:
            return i * 16 + nibbles(f[7 + i])
    return 0


def nibbles(v):
    """A fuse line's nibbles down to its lowest nonzero one (0 for 0)."""
    n = 16
    while n and not v & 0xF:
        n, v = n - 1, v >> 4
    return n


def fused_cb_ldv(text):
    """The fused CB LDV as CB_B 5774 reads it (0x6914-0x6940): line 2's nibbles. CB_B 5774 sets
    flag 8 only if it equals its header's sequence (0x3B1, at 0x6944); another value passes if the
    allow mask (0x3B2) has its bit. Zero-paired, that's enough; paired, the user says the chain
    boots only on the exact sequence (H5c). Reads line 2 only."""
    f = [int(v, 16) for n, v in re.findall(r"fuse ?set ?(\d\d)\s*:\s*(?:0x)?([0-9A-Fa-f]{16})", text, re.I)
         if int(n) == 2]
    assert len(f) == 1, len(f)
    return nibbles(f[0])


def fuse_self_test():
    def lines(d):
        return "".join("fuseset %02d: %016X\n" % (n, d.get(n, 0)) for n in (0, 7, 8, 9, 10, 11))
    r = 0xC0FFFFFFFFFFFFFF                                            # retail line 0
    assert fused_cf_ldv(lines({0: r})) == 0
    assert fused_cf_ldv(lines({0: r, 7: 0xF000000000000000})) == 1
    assert fused_cf_ldv(lines({0: r, 7: M64, 8: 0xFF00000000000000})) == 18
    assert fused_cf_ldv(lines({0: 3 << 56, 7: 0xFF00000000000000, 8: M64})) == 2   # line 7 only
    assert [fused_cb_ldv("fuseset 02: %016X\n" % v) for v in (0, 0xFFFF000000000000, 0xF0F0000000000000, M64)] \
        == [0, 4, 3, 16]


def virtual_ldv(data):
    """The CF LDV in an image's virtual fuses (FILE_FUSES at 0x95000: 12 big-endian lines; lines
    3-6 are the CPU key and aren't read)."""
    f = [data[0x95000 + 8 * i:0x95008 + 8 * i].hex() for i in range(12)]
    return fused_cf_ldv("".join("fuseset %02d: %s\n" % (i, f[i]) for i in (0, 7, 8, 9, 10, 11)))


def cd5774_slot(cf, slot, expected, k):
    """BldrFlags bits CD 5774 adds for this decrypted CF in this slot, or None if it rejects it
    (W7.2). After the RSA check, it always checks HMAC-SHA(CPU key, CF 0-0x21F, with the RC4 key at
    0x20) against CF+0x220 (0x830-0x868; CD 5770 skips that when zero-paired, 0x780), then gates
    the slot as CD 5770 does (0x86C-0x8E0). expected = (CD+0x20 & ~0xFF) | the fused CF LDV
    (0xD04-0xD24): the CB_B's pairing, so just the LDV when zero-paired."""
    c = bytearray(cf)
    c[0x20:0x30] = hmac16(k, bytes(cf[0x20:0x30]))                    # keys.c cfEncrypt
    if hmac.new(cpukey(), bytes(c[:0x220]), hashlib.sha1).digest()[:16] != bytes(cf[0x220:0x230]):
        return None
    return cd5770_slot(cf, slot, expected)


def cpukey():
    m = re.search(r"\b[0-9A-Fa-f]{32}\b", (ROOT / "nand_data" / "cpukey.txt").read_text(encoding="latin-1"))
    return bytes.fromhex(m.group(0))


def main(image, variant, smc_kind, log, known=ROOT / "nand_data" / "updflash.bin",
         probe=ROOT / "work" / "xebuild" / "out_probe.bin"):
    fuse_self_test()
    raw, data = load(image)
    _, kdata = load(known)
    _, pdata = load(probe)
    k = key1bl(ROOT / "xebuild_folder" / "options.ini")
    assert k is not None

    # what the generators give for this variant
    native, split = variant in NATIVE, variant == "native-split"
    variant = NATIVE.get(variant, variant)
    raw_base = J.RAW.get(variant)
    base, probe = J.PROBES.get(variant, (raw_base or variant, None))
    full, landing, stop, route = J.VARIANTS[base]
    chain = J.build(full, landing, stop, route)[0]
    if raw_base:
        page = J.stage0(len(chain), chain_nand=J.RAW_NAND, window_nand=J.RAW_WINDOW)
    else:
        page = J.probe_stage0(probe, len(chain)) if probe else J.stage0(len(chain))
    stock = STOCK.read_bytes()
    addon = J.addon(chain, stock, [])[0]
    smc = S.patch(open(ROOT / "SMC_blobs" / "SMCfzj.bin", "rb").read(), {"full": S.DATA_PA, "dry": S.SCRATCH_PA}[smc_kind])

    ldv = check_log(log, len(addon), len(chain) if raw_base else None, native, split)
    if native:
        print("log: -t jtag2, built-in stage 0 and chain, JTAG CF/CG copied from the system update, "
              "data_j2/smc.bin as ARGON_DATA JTAG2, CF/CG 17559 in both slots, LDV %d, chain 0x%x bytes at 0x%x, "
              "no [rawpatch] or addon, both CG overflow files, pairing not zero, no errors: OK" % (ldv, len(chain), J.RAW_NAND))
    else:
        print("log: external payload, data_j2/smc.bin as an unknown JTAG SMC, CF/CG 17559 in both slots, "
              "LDV %d, %s, both CG overflow files, pairing not zero, no errors: OK"
              % (ldv, "[rawpatch] jtag2raw.bin 0x%x bytes at 0x%x, no addon" % (len(chain), J.RAW_NAND) if raw_base
                 else "addon 0x%x bytes" % (len(addon) - 4)))

    bad = [p for p in range(SYSTEM_END // 0x200) if nand.calculate_ecc(raw[p * P:(p + 1) * P]) != raw[(p + 1) * P - 4:(p + 1) * P]]
    assert not bad, [hex(p * 0x200) for p in bad[:8]]
    print("ECC: all %d pages of NAND 0..%#x OK, no bad blocks" % (SYSTEM_END // 0x200, SYSTEM_END))

    assert data[0:2] == b"\xff\x4f" and be32(data, 8) == 0x8000 and be32(data, 0xC) == 0x70000
    for off, magic, build, size in (SPLIT_LAYOUT + LAYOUT[3:] if split else LAYOUT):
        assert data[off:off + 2] == magic and be16(data, off + 2) == build, hex(off)
        assert size is None or be32(data, off + 0xC) == size, hex(off)
    print("layout: %s at 0x8000, CF/CG 17559 at 0x70000 and 0x80000, CB/CD 5771/8453 at 0xD5060: OK"
          % ("CB_A/CB_B/CD/CE 5774/5774/5774/1888" if split else "CB/CD/CE 5770/5770/1888"))
    if split:
        names, cbb_word = check_split(data, k, cf_plain(kdata, 0x80000, k)[0x21C:0x21F])
        print("first chain: %s decrypt to common/'s plaintext; CB_A pairing zero; CB_B paired (the "
              "known-good image's pairing, CB_LDV %d, SMC HMAC recomputed); ends at 0x%X, zeros to 0x70000: OK"
              % (", ".join(names), cbb_word & 0xFF, SPLIT_END))

    same = {n: data[s:e] == kdata[s:e] for n, (s, e) in SAME_AS_KNOWN.items() if not (split and "5770" in n)}
    assert all(same.values()), same
    print("same as the known-good image: %s" % ", ".join(same))
    assert virtual_ldv(kdata) == 1                                         # the known-good image's (its CFs' LDV)
    assert virtual_ldv(data) == ldv
    print("virtual fuses 7-11: CF LDV %d, the log's: OK" % ldv)

    # against the probe image
    assert data[0x90000:0x91000] == pdata[0x90000:0x91000]                  # freeboot
    assert data[0x84560:0x90000] == pdata[0x84560:0x90000]                  # slot-1 CG (to the slot end)
    pcf, rcf = cf_plain(data, 0x80000, k), cf_plain(pdata, 0x80000, k)
    assert len(pcf) == len(rcf) and {i for i in range(len(pcf)) if pcf[i] != rcf[i]} <= FILLER | {0x21F}  # LDV: below
    cb2 = [i for i in range(CB2, CB2_END) if data[i] != pdata[i]]
    assert set(cb2) <= set(range(CB2 + 0x30, CB2 + 0x40)), [hex(i) for i in cb2[:8]]
    cb = bytearray(data[CB2:CB2 + be32(data, CB2 + 0xC)])
    cbkey = hmac16(k, bytes(cb[0x10:0x20]))
    cb[0x20:] = rc4(cbkey, bytes(cb[0x20:]))
    want = hmac.new(cpukey(), cbkey + bytes(cb[0x20:0x30]) + smc_checksum(data[0x1000:0x4000]), hashlib.sha1).digest()[:16]
    assert bytes(cb[0x30:0x40]) == want, "CB 5771 SMC HMAC"
    print("same as the probe image: freeboot, slot-1 CG, slot-1 CF (but xeBuild's filler), CB 5771/CD 8453 "
          "(but CB 0x30-0x3F: %d bytes, the SMC HMAC, recomputed: OK)" % len(cb2))

    # payload, SMC
    assert data[0x200:0x400] == page
    plain = smc_plain(data[0x1000:0x4000])
    assert plain[4:] == smc[4:] and plain[-4:] == b"\0" * 4
    print("payload: stage 0 for %s (sha256 %s); SMC: %s W2 SMC (data PA %08X)"
          % (variant, hashlib.sha256(page).hexdigest()[:16], smc_kind, struct.unpack_from(">I", smc, S.TABLE + 8 * S.DPHYS + 4)[0]))

    # patch area
    area = data[PATCHES[0]:PATCHES[1]]
    n = len(stock) - 4
    assert area[:n + 4] == stock                                            # set 4 ends with jtag2.bin's FFFFFFFF
    if raw_base:
        # no addon: the stock file, then xeBuild's FFFFFFFF (the stock's own last word) and count 0
        assert struct.unpack_from(">II", area, n) == (0xFFFFFFFF, 0)
        assert set(area[n + 8:]) <= {0, 0xFF}
        print("patches: stock file, FFFFFFFF and count 0, nothing after: OK")
        # SMC config block 0x3DF: the config page as in the known-good image, then the chain,
        # then erased to the spare area; ECC right on every written page
        cfg = J.RAW_NAND - 0x1000
        assert data[cfg:J.RAW_NAND] == kdata[cfg:J.RAW_NAND]
        assert data[J.RAW_NAND:J.RAW_NAND + len(chain)] == chain
        assert set(data[J.RAW_NAND + len(chain):J.RAW_END]) == {0xFF}
        assert not nand._block_is_bad(raw, cfg // 0x200, 32)
        pages = [p for p in range(cfg // 0x200, J.RAW_END // 0x200) if raw[p * P:(p + 1) * P] != b"\xff" * P]
        bad = [p for p in pages if ecd(raw[p * P:(p + 1) * P]) != raw[(p + 1) * P - 4:(p + 1) * P]]
        assert not bad and len(pages) == 8 + -(-len(chain) // 0x200), (bad, len(pages))
        types = [raw[p * P + 0x20C] & 0x3F for p in pages]
        assert types == [0] * 8 + [0x3F] * (len(pages) - 8), types     # xeBuild's config pages, then FF spare
        for p in pages[:8]:                                            # the two rules agree on type 0
            assert ecd(raw[p * P:(p + 1) * P]) == nand.calculate_ecc(raw[p * P:(p + 1) * P])
        print("SMC config block %X: config page = known-good image's, chain 0x%X bytes at NAND %X, then erased; "
              "ECC OK (kernel rule) on all %d written pages, %d of them block type 0x3F"
              % (cfg, len(chain), J.RAW_NAND, len(pages), len(pages) - 8))
    else:
        assert area[n:n + len(addon) - 4] == addon[:-4]
        tail = struct.unpack_from(">II", area, n + len(addon) - 4)
        assert tail == (0xFFFFFFFF, len(addon) - 4), tail
        co = J.CHAIN_NAND - PATCHES[0]
        assert area[co:co + len(chain)] == chain
        print("patches: stock file, then jtag2.bin (%s), FFFFFFFF and count %#x; chain 0x%X bytes at NAND %X: OK"
              % (variant, tail[1], len(chain), J.CHAIN_NAND))

    # CF slots
    jcf = cf_plain(data, 0x70000, k)
    kcf = cf_plain(kdata, 0x80000, k)
    assert jcf[0x21B] == 0 and be16(jcf, 6) & 0x4000
    assert pcf[0x21B] == 1 and pcf[0x21C:0x21F] == kcf[0x21C:0x21F] and any(pcf[0x21C:0x21F]) and pcf[0x21F] == ldv
    if split:
        # CB_B writes its pairing word to CD+0x20 (CB_B 0x71DC); CD 5774 expects its top 3 bytes | the fused LDV
        expected = cbb_word & ~0xFF | ldv
        assert be32(jcf, 0x21C) == be32(pcf, 0x21C) == expected
        assert cd5774_slot(jcf, 0, expected, k) == 0xD000
        assert cd5774_slot(pcf, 1, expected, k) == 0xE000     # slot 1 is valid too; neither is the fuse path
        assert data[0x74560:0x80000] == data[0x84560:0x90000]   # and has the same CG, in-slot part
        what = ("the console's pairing, LDV %d, CPU-key HMAC; CD 5774 gives 0xD000 (slot 1: 0xE000, the same "
                "CF and CG)" % ldv)
    else:
        assert be32(jcf, 0x21C) == 0 and cd5770_slot(jcf, 0, 0) == 0xD000
        what = "pairing/LDV word 0, CD 5770 gives 0xD000"
    ext = (ROOT / "jtag2" / "out" / "cf_17559.bin").read_bytes()
    assert jcf[0x230:] == pcf[0x230:] == ext[0x230:len(jcf)]
    print("CF slot 0 (17559): slot byte 0, %s; code = slot 1's = extracted CF" % what)
    print("CF slot 1 (17559): slot byte 1, pairing equal to the known-good image's, LDV %d (known-good: %d)"
          % (pcf[0x21F], kcf[0x21F]))
    print("image sha256 %s" % hashlib.sha256(raw).hexdigest())
    if split:
        if FUSES.exists():
            fused = fused_cf_ldv(FUSES.read_text(encoding="latin-1"))
            assert fused == ldv, (fused, ldv)
            print("fused CF LDV from %s lines 7-11: %d, the JTAG CF's: OK" % (FUSES.name, fused))
        elif STATED_LDV is not None:
            assert int(STATED_LDV) == ldv, (STATED_LDV, ldv)
            print("fused CF LDV %d as the user states it (JTAG2_FUSED_CF_LDV, not a fuse dump) = the JTAG CF's: OK" % ldv)
        else:
            print("NOT FOR FLASHING: the JTAG CF's LDV %d isn't checked against the console's fuse lines 7-11 "
                  "(put XeLL's fuse lines in %s)" % (ldv, FUSES))
        seq = (ROOT / "work" / "xebuild" / "common" / "cbb_5774.bin").read_bytes()[0x3B1]   # check_split: = the image's
        cb = (fused_cb_ldv(FUSES.read_text(encoding="latin-1")) if FUSES.exists()
              else None if STATED_CB_LDV is None else int(STATED_CB_LDV))
        if cb is None:
            print("NOT FOR FLASHING: the paired CB_B's sequence %d isn't checked against the fused CB LDV "
                  "(fuse line 2 in %s, or JTAG2_FUSED_CB_LDV)" % (seq, FUSES))
        else:
            assert cb == seq, "fused CB LDV %d: a paired CB_B 5774 boots only on %d (H5c)" % (cb, seq)
            print("fused CB LDV %d (%s) = the CB_B's sequence: OK" % (cb, FUSES.name if FUSES.exists() else "JTAG2_FUSED_CB_LDV"))


if __name__ == "__main__":
    main(*sys.argv[1:7])
