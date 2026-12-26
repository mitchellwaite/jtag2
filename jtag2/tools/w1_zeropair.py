"""W1.6 follow-up: which BldrFlags a zero-paired CB/CD 5770 boot gives 17559.

Checks the bootloader code in bl_blobs/ (plaintext CB/CD from J-Runner) with
capstone, then models CD 5770's CF patch-slot gate and runs it on CF files.

  python jtag2/tools/w1_zeropair.py [cf.bin ...]

With no arguments it checks bl_blobs/cf_4532.bin (today's JTAG CF). For the
JTAG2 CF, extract it first (su_extract.py) and pass jtag2/out/cf_17559.bin.
Exit status 1 if a CF, as xeBuild builds it, opens the boot fuse path
(BldrFlags 0x4000 without 0x8000, which XeKeysLockSystemUpdate 0x8010C120
turns into KeBlowFuses(0x40); see ida/w1_fuses.py).

As xeBuild builds the JTAG CF: checkBl zeroes 0x20..0x22F in place when it
loads it (xeBuild-reBuild/src/build.c:1397), and cfEncrypt with keep=1
(build.c:3094) skips the slot byte, pairing and LDV writes (src/keys.c:727-740).
So the image's JTAG CF has slot byte 0 and word 0 whatever the file holds.
The file's own bytes are reported too.
"""
import struct
import sys
import zlib
from pathlib import Path

import capstone

ROOT = Path(__file__).resolve().parents[2]
BL = ROOT / "bl_blobs"
JTAG_INI = ROOT / "third_party" / "XeBuild" / "_build" / "17559" / "_jtag.ini"   # third_party/NOTICE.md

MD = capstone.Cs(capstone.CS_ARCH_PPC, capstone.CS_MODE_64 | capstone.CS_MODE_BIG_ENDIAN)

# CB 5770 (bl_blobs/cb_5770.bin, capstone).
CB_SITES = {
    # The four pairing qwords (r3..r6 of 0x6668) all zero: set flag 0x1 and
    # skip the per-box check (error 0xA4 at 0x6A0C). That they are the CB's
    # pairing data is inferred from xeBuild's zero-paired JTAG CB
    # (cbaEncrypt2 with "no pairing data", build.c:3080).
    0x6924: ["or r11, r26, r25", "or r11, r11, r24", "or r11, r11, r23",
             "cmpldi cr6, r11, 0", "bne cr6, 0x6944", "clrlwi r11, r22, 0x10",
             "ori r22, r11, 1", "b 0x6a1c"],
    # The CB's own header flags |= r22 (0x1, 0x2, 0x4, 0x8, 0x10).
    0x6A1C: ["lhz r11, 6(r30)", "clrlwi r10, r22, 0x10", "or r11, r11, r10",
             "sth r11, 6(r30)"],
    # Copied into the next stage's header (r29 = r8 arg at 0x6CD8; that it is
    # the CD's header is inferred).
    0x6F80: ["lhz r11, 6(r30)", "mr r3, r31", "sth r11, 6(r29)"],
}

# CD 5770 (bl_blobs/cd_5770.bin, capstone).
CD_SITES = {
    # Expected CF pairing|LDV word r25: 0 when flag 0x1 is set, else
    # (header[0x20] & ~0xFF) | bl 0x8a0 (the fused LDV: inferred).
    0xC10: ["lhz r11, 6(r26)", "li r25, 0", "clrlwi r11, r11, 0x1f",
            "cmplwi cr6, r11, 0", "bne cr6, 0xc38", "addi r3, r1, 0x70",
            "bl 0x8a0", "lwz r11, 0x20(r26)", "rlwinm r11, r11, 0, 0, 0x17",
            "or r25, r11, r3"],
    # Slot loader call: r5 = slot index, r8 = r25.
    0xD38: ["mr r8, r25", "li r7, 0x10", "addi r6, r1, 0x70", "mr r5, r31",
            "mr r4, r28", "mr r3, r23", "bl 0x5a8"],
    0x5C0: ["mr r27, r5"],
    0x5E0: ["mr r21, r8"],
    # Flag 0x1 set: skip the CF's CPU-key HMAC check.
    0x780: ["lhz r11, 6(r31)", "clrlwi r11, r11, 0x1f", "cmplwi cr6, r11, 0",
            "bne cr6, 0x7cc"],
    # The gate cd5770_slot() models.
    0x7CC: ["lbz r11, 0x21b(r30)", "cmplw cr6, r27, r11", "bne cr6, 0x820",
            "subfic r11, r27, 0", "lhz r10, 6(r30)", "subfe r11, r11, r11",
            "rlwinm r10, r10, 0, 0x11, 0x11", "rlwinm r11, r11, 0, 0x13, 0x13",
            "cmplwi cr6, r10, 0", "addi r27, r11, 0x1000", "lwz r11, 0x21c(r30)",
            "beq cr6, 0x82c", "ori r27, r27, 0x4000", "cmplw cr6, r21, r11",
            "bne cr6, 0x810", "ori r27, r27, 0x8000", "b 0x834",
            "lwz r10, 0x21c(r30)", "addi r11, r21, 1", "cmplw cr6, r11, r10",
            "beq cr6, 0x834", "li r3, 0", "addi r1, r1, 0x510", "b 0x513c",
            "cmplw cr6, r21, r11", "bne cr6, 0x820"],
    # After the slot is applied: HV header (PA 0) flags |= r27.
    0x88C: ["lhz r11, 6(0)", "or r11, r11, r27", "sth r11, 6(0)"],
    # Then HV header flags |= the CD header's flags (from the CB), and
    # HV header +0x14 = r25.
    0xD88: ["lhz r10, 6(0)", "li r4, 0x52", "lhz r11, 6(r26)", "mr r3, r30",
            "or r11, r11, r10", "sth r11, 6(0)", "stw r25, 0x14(0)"],
}

# The HV starts the kernel with r3 = HV header word 6, and KiInitializeKernel
# stores it as BldrFlags (XboxHardwareInfo+0xE): ida/w1_fuses.py.
F_SLOT0, F_SLOT1, F_UPDATE, F_APPLIED = 0x1000, 0x2000, 0x4000, 0x8000


def be16(b, o):
    return struct.unpack_from(">H", b, o)[0]


def be32(b, o):
    return struct.unpack_from(">I", b, o)[0]


# checkBl (build.c:1308-1430): the CRC skips the nonce area, zeroed first
CRC_ZERO = {b"B": (0x10, 0x30), b"D": (0x10, 0x10), b"E": (0x10, 0x10),
            b"F": (0x20, 0x210), b"G": (0x10, 0x10)}


def as_loaded(data):
    """The bootloader as checkBl leaves it: its nonce area zeroed."""
    off, n = CRC_ZERO[data[1:2]]
    out = bytearray(data)
    out[off:off + n] = bytes(n)
    return bytes(out)


def xebuild_crc(data):
    return zlib.crc32(as_loaded(data)[:be32(data, 0xC)])


def ini_crcs():
    crcs = {}
    for line in JTAG_INI.read_text().splitlines():
        name, _, crc = line.strip().partition(",")
        if crc:
            crcs.setdefault(name.lower(), set()).add(int(crc, 16))
    return crcs


def load_blob(name, magic, build, size):
    data = (BL / name).read_bytes()
    assert data[:2] == magic and be16(data, 2) == build, name
    assert be32(data, 0xC) == size == len(data), name
    assert xebuild_crc(data) in ini_crcs()[name], name + ": not the _jtag.ini file"
    return data


def check_sites(data, sites, name):
    for ea, want in sites.items():
        got = ["%s %s" % (i.mnemonic, i.op_str)
               for i in MD.disasm(data[ea:ea + 4 * len(want)], ea)]
        assert got == want, "%s 0x%X: %s" % (name, ea, got)


def cd5770_slot(cf, slot, expected):
    """BldrFlags bits CD 5770 adds for this CF in this slot, or None if it
    rejects the slot. expected = r21 (0 when zero-paired). Only the
    slot/pairing/LDV gate (0x7CC..0x834); the hash and version checks before
    it are not modelled."""
    if cf[0x21B] != slot:
        return None
    flags = F_SLOT1 if slot else F_SLOT0
    word = be32(cf, 0x21C)
    if be16(cf, 6) & F_UPDATE:
        flags |= F_UPDATE
        if word == expected:
            flags |= F_APPLIED
        elif word != expected + 1:
            return None
    elif word != expected:
        return None
    return flags


def fuse_path_open(flags):
    return flags is not None and flags & F_UPDATE and not flags & F_APPLIED


def self_test(cf4532):
    assert cd5770_slot(cf4532, 0, 0) == F_SLOT0 | F_UPDATE | F_APPLIED
    assert cd5770_slot(cf4532, 1, 0) is None
    one = bytearray(cf4532)
    struct.pack_into(">I", one, 0x21C, 1)     # pairing 0, LDV 1
    assert fuse_path_open(cd5770_slot(one, 0, 0))
    struct.pack_into(">I", one, 0x21C, 2)
    assert cd5770_slot(one, 0, 0) is None
    struct.pack_into(">H", one, 6, 0)         # no update flag: exact match only
    struct.pack_into(">I", one, 0x21C, 1)
    assert cd5770_slot(one, 0, 0) is None


def report(path, crcs):
    raw = Path(path).read_bytes()
    assert raw[:2] == b"CF", path + ": not a CF"
    cf = as_loaded(raw)
    crc = xebuild_crc(raw)
    known = crc in crcs.get(Path(path).name.lower(), ())
    print("%s: build %d, flags 0x%04X, xeBuild crc %08x (%s)" % (
        path, be16(raw, 0x14), be16(raw, 6), crc,
        "matches _jtag.ini" if known else "NOT the _jtag.ini file"))
    print("  file: byte 0x21B = %d, word 0x21C = 0x%08X; as built: %d, 0x%08X" % (
        raw[0x21B], be32(raw, 0x21C), cf[0x21B], be32(cf, 0x21C)))
    bad = False
    for slot in (0, 1):
        flags = cd5770_slot(cf, slot, 0)
        if flags is None:
            what = "rejected"
        elif fuse_path_open(flags):
            what = "ACCEPTED AS A PENDING UPDATE: 0x%04X, the kernel blows the LDV fuse" % flags
            bad = True
        else:
            what = "accepted, BldrFlags |= 0x%04X (no boot fuse path)" % flags
        print("  as built, zero-paired, slot %d: %s" % (slot, what))
    return bad


def main(paths):
    cb = load_blob("cb_5770.bin", b"CB", 5770, 0x8E40)
    cd = load_blob("cd_5770.bin", b"CD", 5770, 0x56C0)
    check_sites(cb, CB_SITES, "cb_5770")
    check_sites(cd, CD_SITES, "cd_5770")
    cf4532 = load_blob("cf_4532.bin", b"CF", 4532, 0x44C0)
    self_test(cf4532)
    print("CB/CD 5770 sites and the gate model: OK")
    crcs = ini_crcs()
    bad = [p for p in paths or [str(BL / "cf_4532.bin")] if report(p, crcs)]
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
