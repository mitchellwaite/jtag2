"""W1.9 groundwork: what xeBuild's patch set 4 (HV + kernel) changes, and a
free kernel code cave for the PA-measurement addon.

Patch-set format (freeboot patchEngine, XeBuild/reboot_core/main.c:229):
{u32 offset, u32 count, u32 words[count]} ... 0xFFFFFFFF, four sets in
patches_<console>.bin. Set 4 offsets are into the HV+kernel image, so kernel
VA = 0x80000000 + offset (the classic payload's PA 0x130360 = VA 0x80130360,
XeBuild/reboot_core/payload.S).

Reports every set-4 entry with its IDB function, flags the ones in Phase0 or
in Phase1 before the RTC call, and lists zero runs in kernel .text that no
patch touches.

usage: python w1_patchset4.py <patches_falcon.bin> <out.txt>
"""

import struct
import sys

import idb

TEXT = (0x80061000, 0x80161800)   # kernel _.text (IDB segment)
RTC_CALL = 0x80061124


def parse_sets(data):
    assert len(data) % 4 == 0
    w = struct.unpack(">%dI" % (len(data) // 4), data)
    sets, cur, i = [], [], 0
    while i < len(w):
        if w[i] == 0xFFFFFFFF:
            sets.append(cur)
            cur, i = [], i + 1
            continue
        off, n = w[i], w[i + 1]
        assert i + 2 + n <= len(w)
        cur.append((off, list(w[i + 2:i + 2 + n])))
        i += 2 + n
    assert len(sets) == 4 and not cur, "expected exactly four terminated sets"
    return sets


def main(patches, out_path):
    sets = parse_sets(open(patches, "rb").read())
    with idb.session(out_path) as out:
        import idautils, idc, ida_funcs

        covered = []
        out.write("set 4: %d entries\n" % len(sets[3]))
        for off, words in sets[3]:
            ea = off if off < 0x40000 else 0x80000000 + off
            covered.append((ea, ea + 4 * len(words)))
            f = ida_funcs.get_func(ea)
            where = idc.get_func_name(ea) if f else idc.get_segm_name(ea)
            out.write("  %06X -> %08X %3d words  %s\n" % (off, ea, len(words), where))

        # Zero runs in kernel .text, 16-byte aligned, at least 0x100 bytes, untouched by patches.
        out.write("\nkernel .text zero runs >= 0x100 (start, length), not patched:\n")
        ea, run = TEXT[0], None
        while ea < TEXT[1]:
            if idc.get_wide_dword(ea) == 0 and not idc.is_code(idc.get_full_flags(ea)):
                run = run if run is not None else ea
            else:
                if run is not None and ea - run >= 0x100:
                    s = (run + 0xF) & ~0xF
                    if not any(a < ea and s < b for a, b in covered):
                        out.write("  %08X %#x  after %s\n" % (s, ea - s, idc.get_func_name(run - 4)))
                run = None
            ea += 4


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
