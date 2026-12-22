"""H3 (DF): why HvxIptvSetSessionKey returned on the zero-paired chain (STATUS.md, H3 result).

Asserts the static path, each step by instruction words or IDB names:
  1. sub_7310 sets HV flag 0x8 (dword_30) on a zero-paired boot: it returns
     early only when word_6 (the HV header flags, BldrFlags) has 0x0001
     clear and 0x0002 and 0x0008 set. CB 5770 sets 0x0001 when its pairing
     is zero (STATUS.md, zero-paired boot flags). The only writer of
     dword_30 is sub_3830, and no caller clears 0x8.
  2. HvpCreateImageMapping: with flag 0x8 set it rejects an image whose
     flags & 6 (the XEX manufacturing bits) are 0, with 0xC0000156.
     FullChain's ATTU image info has flags 0x10010000.
  3. HvpKeysExSetKey: key IDs 0x103..0x108 need sub_B100(8), jt1[0x28] =
     0x2AFB8, which tests the image-privilege table at r2+0x16940, entry 8.
     HvpCreateImageMapping fills that table from the image's flag bits 8+n
     (ATTU's 0x10000 is n = 8). Without it: 0xC8000002.
  4. HvpIptvSetSessionKey: input length must equal the key slot's size,
     else 0xC8006005, returned before the RSA call (no overflow).
Also writes every 0xC... status constant in HvpCreateImageMapping and the
functions it calls directly, by low byte, to read the h3map probe's POST code.

usage: python h3_mfg.py <out.txt>
"""

import base64
import struct
import sys

import idb

SET_FLAGS = 0x3830      # sub_3830: dword_30 = (dword_30 | r3) & ~r4
MFG_FLAGS = 0x7310      # sub_7310
MAPPING = 0x2C990       # HvpCreateImageMapping
MFG_CHECK = 0x2CC98     # dword_30 & 8, image flags & 6 -> loc_2CB64 (0xC0000156)
EX_SETKEY = 0x6498      # HvpKeysExSetKey
PRIV = 0x2AFB8          # jt1[0x28], sub_B100's target
IPTV = 0x30B70          # HvpIptvSetSessionKey

# FullChain iptv.ATTU_HV_IMAGE_INFO, ImageFlags at +0x104 (HvpCreateImageMapping copies +0x104.. to var_EC)
ATTU_FLAGS = 0x10010000


def main(out_path):
    with idb.session(out_path) as out:
        import idautils
        import idc

        w = idc.get_wide_dword
        names = {SET_FLAGS: "sub_3830", MFG_FLAGS: "sub_7310", MAPPING: "HvpCreateImageMapping",
                 EX_SETKEY: "HvpKeysExSetKey", IPTV: "HvpIptvSetSessionKey"}
        for ea, n in names.items():
            assert idc.get_func_name(ea) == n, (hex(ea), idc.get_func_name(ea))

        # dword_30's only store is in sub_3830 (or r3, andc r4)
        stores = [x.frm for x in idautils.XrefsTo(0x30, 0) if idc.print_insn_mnem(x.frm).startswith("st")]
        assert stores == [0x3860], [hex(s) for s in stores]
        assert [w(a) for a in (0x3858, 0x385C, 0x3860)] == [0x7D6BFB78, 0x7D6BF078, 0x9160_0030], \
            [hex(w(a)) for a in (0x3858, 0x385C, 0x3860)]
        # no caller passes 8 in r4 (clear)
        for c in idautils.CodeRefsTo(SET_FLAGS, 0):
            for a in range(c - 0x10, c, 4):
                x = w(a)
                if x >> 16 == 0x3880:                       # li r4, imm
                    assert not (x & 0xFFFF) & 8, hex(c)
        out.write("dword_30: one writer (sub_3830); no caller clears 0x8: OK\n")

        # sub_7310: the early returns need word_6 0x0001 clear (clrlwi r10,r10,31; bne -> set path)
        want = {0x7344: 0xA1400006, 0x7348: 0x554A07FE, 0x7350: 0x409A0024,   # lhz word_6; clrlwi 31; bne 7374
                0x7364: 0xA1400006, 0x7368: 0x554A0738, 0x7370: 0x4C9A0020,   # lhz; rlwinm 0,28,28; bnelr cr6
                0x73A0: 0x38800200, 0x73A4: 0x38600008, 0x73A8: 0x4BFFC488,   # set 8, clear 0x200
                0x73AC: 0x38800000, 0x73B0: 0x38600208, 0x73B4: 0x4BFFC47C}   # set 0x208
        bad = {hex(a): hex(w(a)) for a, v in want.items() if w(a) != v}
        assert not bad, bad
        out.write("sub_7310: zero-paired (word_6 & 1) always reaches a path that sets 0x8: OK\n")

        # HvpCreateImageMapping: flag 0x8 with image flags & 6 == 0 -> loc_2CB64 -> 0xC0000156
        want = {0x2CCA0: 0x554A0738, 0x2CCA4: 0x552B077C, 0x2CCAC: 0x419A0038,  # dw30&8, flags&6, beq !8
                0x2CCC0: 0x2B0B0002, 0x2CCC4: 0x4099FEA0,                     # 8, !0x200: (f&6) <= 2 -> err
                0x2CCD8: 0x2B0B0000, 0x2CCDC: 0x409A0018, 0x2CCE0: 0x4BFFFE84,  # 8, 0x200: (f&6) == 0 -> err
                0x2CB64: 0x3FE0C000, 0x2CB68: 0x63FF0156}                      # lis/ori 0xC0000156
        bad = {hex(a): hex(w(a)) for a, v in want.items() if w(a) != v}
        assert not bad, bad
        assert ATTU_FLAGS & 6 == 0
        out.write("HvpCreateImageMapping: flag 0x8 rejects image flags & 6 == 0 (ATTU 0x%08X) with 0xC0000156: OK\n"
                  % ATTU_FLAGS)

        # privilege table: the mapping's loop over bits 8+n, and sub_B100 -> jt1[0x28] -> table[n] != 0
        assert w(0xB100) == 0x39600028 and w(idc.get_wide_dword(0x80) + 0x28) == PRIV
        assert [w(PRIV + 4 * i) for i in range(9)] == [
            0x3D620001, 0x39400000, 0x396B6940, 0x786A178C, 0x7D6A582E,
            0x7D6B0034, 0x556BDFFE, 0x69630001, 0x4E800020]
        dis = lambda a: " ".join(idc.generate_disasm_line(a, 0).split())  # noqa: E731
        want = {0x2CDE8: "addi r27, r10, 0x6940", 0x2CE04: "addi r10, r11, 8",   # r27 = table; bit = n + 8
                0x2CE08: "slw r10, r28, r10", 0x2CE0C: "and r10, r10, r9",
                0x64F8: "li r3, 8", 0x64FC: "bl sub_B100",
                0x6508: "lis r3, -0x3800", 0x650C: "ori r3, r3, 2 # 0xFFFFFFFFC8000002"}
        bad = {hex(a): dis(a) for a, v in want.items() if dis(a) != v}
        assert not bad, bad
        assert ATTU_FLAGS >> (8 + 8) & 1
        out.write("HvpKeysExSetKey 0x103..0x108: needs table[8] from a mapped image (ATTU flag 0x10000), "
                  "else 0xC8000002: OK\n")

        # IPTV: length vs the key's size, 0xC8006005, before the RSA call at 0x30C34
        want = {0x30BD8: "cmpld cr6, r10, r11", 0x30BDC: "beq cr6, loc_30BEC",
                0x30BE0: "lis r3, -0x3800", 0x30BE4: "ori r3, r3, 0x6005 # 0xFFFFFFFFC8006005",
                0x30C34: "bla jt_XeCryptBnQwNeRsaPrvCrypt"}
        bad = {hex(a): dis(a) for a, v in want.items() if dis(a) != v}
        assert not bad, bad
        out.write("HvpIptvSetSessionKey: no key -> 0xC8006005 before the overflow: OK\n")

        # status constants by low byte, for the probe's POST code
        def consts(f):
            s, e = idc.get_func_attr(f, idc.FUNCATTR_START), idc.get_func_attr(f, idc.FUNCATTR_END)
            got = set()
            for a in range(s, e, 4):
                x = w(a)
                if x >> 26 == 15 and (x >> 16) & 31 == 0:          # lis rD, hi
                    rd, hi = (x >> 21) & 31, x & 0xFFFF
                    for b in range(a + 4, min(a + 0x14, e), 4):
                        y = w(b)
                        if y >> 26 == 24 and (y >> 21) & 31 == rd and (y >> 16) & 31 == rd:   # ori rD, rD, lo
                            v = (hi << 16) | (y & 0xFFFF)
                            if v >> 28 == 0xC:
                                got.add(v)
                            break
            return got
        s, e = idc.get_func_attr(MAPPING, idc.FUNCATTR_START), idc.get_func_attr(MAPPING, idc.FUNCATTR_END)
        callees = {idc.get_func_attr(t, idc.FUNCATTR_START) for a in range(s, e, 4)
                   for t in idautils.CodeRefsFrom(a, 0) if idc.get_func_name(t) and not (s <= t < e)}
        table = {}
        for f in [MAPPING] + sorted(callees):
            for v in consts(f):
                table.setdefault(v & 0xFF, set()).add((v, idc.get_func_name(f)))
        assert (0xC0000156, "HvpCreateImageMapping") in table[0x56]
        out.write("status constants in HvpCreateImageMapping and its callees, by POST byte:\n")
        for lo in sorted(table):
            out.write("  %02X: %s\n" % (lo, ", ".join("%08X (%s)" % t for t in sorted(table[lo]))))
        out.write("all OK\n")


if __name__ == "__main__":
    main(sys.argv[1])
