"""W1.6: every 17559 path that can blow fuses, and what gates it at boot.

HV: HvpBlowFuses is syscall 0x24 (table 0x15FD0, see w1_hvstate.py) and no HV
code calls it; its blow helpers are called only from it.
Kernel: HvxBlowFuses (li r0,0x24; sc) is the only 0x24 stub. Its only caller
is KiQuiesceDpc, for quiesce requests of type 1, which KeBlowFuses makes.
KeBlowFuses has two code callers:
  - XeKeysInitializeFuses, which has no code callers;
  - XeKeysLockSystemUpdate, called once from Phase1Initialization *after* the
    RTC query (the JTAG2 trigger). It blows (KeBlowFuses(0x40), then maybe
    0x10000000) only if BldrFlags (XboxHardwareInfo+0xE) has 0x4000 set and
    0x8000 clear.
BldrFlags is r3 at kernel entry (KiProcessorStartup passes it through to
KiInitializeKernel), so it comes from the HV: its header word 6, which CD
5770 ORs 0x4000/0x8000 into (../w1_zeropair.py).
The HV mirrors the gate: at boot sub_3100 sets the target LDV [r2+0x165E4] to
the fused LDV [r2+0x16620] + 1 only if word 6 has 0x4000 and not 0x8000, and
no other direct store writes the target. sub_A120 computes [r2+0x16620] from
the fuse lines (read: not asserted here).
Indirect calls and calls from titles through exports are not followed. The
report lists whether the fuse functions are kernel exports.

usage: python w1_fuses.py <out.txt>
"""

import sys

import idb

SYSTAB = 0x15FD0
HVP_BLOW = 0xA560
HV_HELPERS = (0x9558, 0x9738, 0x98D8, 0x9A28, 0x9CC8, 0x9DB0, 0x9E78, 0xA068)  # HvpBlowFuses' blow helpers
PHASE1 = 0x800610E8
RTC_CALL = 0x80061124
LOCK_CALL = 0x800611B8      # Phase1Initialization: bl XeKeysLockSystemUpdate
LOCK = 0x8010C120           # XeKeysLockSystemUpdate
BLDRFLAGS = 0x8017000E      # XboxHardwareInfo.BldrFlags


def main(out_path):
    with idb.session(out_path) as out:
        import idautils, idc, ida_funcs, ida_entry

        def fn(ea):
            f = ida_funcs.get_func(ea)
            return f.start_ea if f else None

        def code_callers(ea):
            return {fn(x) for x in idautils.CodeRefsTo(ea, 0)}

        def name(ea):
            return idc.get_func_name(ea)

        # HV side
        assert idc.get_wide_dword(SYSTAB + 0x24 * 4) == HVP_BLOW and name(HVP_BLOW) == "HvpBlowFuses"
        assert code_callers(HVP_BLOW) == set()
        allowed = {HVP_BLOW, *HV_HELPERS}
        for h in HV_HELPERS:
            assert code_callers(h) and code_callers(h) <= allowed, (hex(h), [hex(x) for x in code_callers(h)])
        out.write("HV: HvpBlowFuses = syscall 0x24 only; helpers %s called only from it\n"
                  % ", ".join("%X" % h for h in HV_HELPERS))

        # HV boot: the LDV target is set only under word_6 0x4000 and not 0x8000
        hv_gate = {0x3124: 0xA1600006,   # lhz r11,word_6   (HV header +6)
                   0x3128: 0x556B0462,   # rlwinm r11,r11,0,17,17  (& 0x4000)
                   0x312C: 0x2B0B0000,   # cmplwi cr6,r11,0
                   0x3130: 0x419A0038,   # beq -> 0x3168 (skip)
                   0x3134: 0xA1600006,   # lhz r11,word_6
                   0x3138: 0x556B0020,   # clrrwi r11,r11,15  (& 0x8000)
                   0x313C: 0x2B0B0000,   # cmplwi cr6,r11,0
                   0x3140: 0x409A0028,   # bne -> 0x3168 (skip)
                   0x314C: 0x896B6620,   # lbz r11,0x6620(r11)  fused LDV
                   0x3150: 0x894A6658,   # lbz r10,0x6658(r10)  max
                   0x3158: 0x40980010,   # bge -> 0x3168 (skip)
                   0x315C: 0x396B0001,   # addi r11,r11,1
                   0x3164: 0x996A65E4}   # stb r11,0x65E4(r10)  target = fused + 1
        for ea, w in hv_gate.items():
            assert idc.get_wide_dword(ea) == w, "%X %08X" % (ea, idc.get_wide_dword(ea))
        assert fn(0x3124) == 0x3100 and {name(c) for c in code_callers(0x3100)} == {"sub_364"}

        def covering_stores(off):
            # direct D/DS-form stores whose bytes cover r2+0x10000+off (stb, sth, stw, std)
            sizes = {38: 1, 44: 2, 36: 4, 62: 8}
            hits = set()
            for ea in idautils.Heads(0, 0x40000):
                w = idc.get_wide_dword(ea)
                op = w >> 26
                if op in sizes and (op != 62 or w & 3 == 0):
                    d = w & (0xFFFC if op == 62 else 0xFFFF)
                    if d <= off < d + sizes[op] and idc.is_code(idc.get_full_flags(ea)):
                        hits.add(fn(ea))
            return hits
        assert covering_stores(0x65E4) == {0x3100}, covering_stores(0x65E4)
        out.write("HV boot: sub_3100 sets the LDV target [r2+0x165E4] = fused + 1 only if word_6 has "
                  "0x4000 and not 0x8000; the only direct store to it\n")
        out.write("  writers of the fused LDV byte [r2+0x16620]: %s\n"
                  % ", ".join("%X %s" % (f, name(f)) for f in sorted(covering_stores(0x6620))))

        # Kernel side: the one 0x24 syscall stub
        stubs = [ea for ea in idautils.Heads(0x80061000, 0x80161800)
                 if idc.get_wide_dword(ea) == 0x38000024 and idc.get_wide_dword(ea + 4) == 0x44000002]
        assert [name(s) for s in stubs] == ["HvxBlowFuses"], [hex(s) for s in stubs]
        hvx = stubs[0]
        assert {name(c) for c in code_callers(hvx)} == {"KiQuiesceDpc"}
        (site,) = list(idautils.CodeRefsTo(hvx, 0))
        assert idc.get_wide_dword(site - 0x0C) == 0x2B030001  # cmplwi cr6,r3,1 (request type 1)
        keblow = idc.get_name_ea_simple("KeBlowFuses")
        assert idc.get_wide_dword(keblow + 0x24) == 0x39600001             # li r11,1  (request type 1)
        assert idc.print_operand(keblow + 0x3C, 0) == "KiQuiesce"
        assert {name(c) for c in code_callers(keblow)} == {"XeKeysLockSystemUpdate", "XeKeysInitializeFuses"}
        assert code_callers(idc.get_name_ea_simple("XeKeysInitializeFuses")) == set()
        out.write("kernel: HvxBlowFuses %X <- KiQuiesceDpc (type 1) <- KeBlowFuses %X <- "
                  "XeKeysLockSystemUpdate, XeKeysInitializeFuses (no callers)\n" % (hvx, keblow))

        # The boot path and its gate
        assert name(LOCK) == "XeKeysLockSystemUpdate"
        assert list(idautils.CodeRefsTo(LOCK, 0)) == [LOCK_CALL] and fn(LOCK_CALL) == PHASE1
        assert LOCK_CALL > RTC_CALL
        gate = {0x8010C138: 0xA17F000E,   # lhz r11,0xE(r31)    BldrFlags
                0x8010C13C: 0x556A0463,   # rlwinm. r10,r11,0,17,17  (& 0x4000)
                0x8010C140: 0x41820084,   # beq -> return
                0x8010C144: 0x556B0421,   # rlwinm. r11,r11,0,16,16  (& 0x8000)
                0x8010C148: 0x4082007C,   # bne -> return
                0x8010C158: 0x38600040}   # li r3,0x40 ; bl KeBlowFuses
        for ea, w in gate.items():
            assert idc.get_wide_dword(ea) == w, "%08X %08X" % (ea, idc.get_wide_dword(ea))
        assert idc.get_operand_value(0x8010C15C, 0) == keblow and idc.get_operand_value(0x8010C194, 0) == keblow
        for br in (0x8010C140, 0x8010C148):
            assert br + (idc.get_wide_dword(br) & 0xFFFC) == 0x8010C1C4  # both skip to: return r29 (0)
        assert idc.get_wide_dword(0x8010C130) == 0x3BA00000               # li r29,0
        kii = idc.get_name_ea_simple("KiInitializeKernel")
        assert idc.get_wide_dword(kii + 0x1C) == 0xB06B000E  # sth r3,0xE(r11)  BldrFlags = entry r3
        out.write("boot: XeKeysLockSystemUpdate called at %X (after the RTC call %X); blows only if "
                  "BldrFlags & 0x4000 and not & 0x8000; BldrFlags = r3 at kernel entry\n" % (LOCK_CALL, RTC_CALL))

        # Report: kernel exports among the fuse functions (callable by titles)
        exported = {ida_entry.get_entry(ida_entry.get_entry_ordinal(i)): ida_entry.get_entry_ordinal(i)
                    for i in range(ida_entry.get_entry_qty())}
        for f in ("KeBlowFuses", "XeKeysInitializeFuses", "XeKeysLockSystemUpdate", "HvxBlowFuses"):
            ea = idc.get_name_ea_simple(f)
            out.write("  %-24s %08X exported: %s\n" % (f, ea, "ordinal %d" % exported[ea] if ea in exported else "no"))
        out.write("OK\n")


if __name__ == "__main__":
    main(sys.argv[1])
