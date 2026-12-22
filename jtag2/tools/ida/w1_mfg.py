"""W1.6 follow-up: what a zero-paired ("MFG") boot of retail 17559 runs after the kernel.

HV and kernel (ce_17559 IDB):
  - XeKeysGetStatus -> HvxKeysGetStatus (li r0,0x32; sc) -> syscall table 0x15FD0
    entry 0x32 -> HvpKeysGetStatus 0x5B38, which returns HV header dword_30.
  - sub_3830(set, clear) is the only direct store to dword_30: |= r3, &= ~r4.
  - HvpKeysInitialize -> sub_73C0 -> sub_7310. sub_7310 returns early only if
    status 0x2000 is set, or if BldrFlags (HV word_6) has 0x1 clear and 0x2 and
    0x8 set. Otherwise both of its exits set status 0x8. So with the
    zero-paired flag 0x1 set, status 0x8 is set at boot.
  - No sub_3830 caller sets 0x2000 (r3 found by a linear walk back), and the
    IDB image's dword_30 has it clear. No CB/CD 5770 store reaches HV
    offset 0x30 (checked by hand, 2026-12-22).
xam (17559_xam.xex IDB, names matched from a 17489 debug xam's PDB):
  - XamIsSystemInManufacturingMode = XeKeysGetStatus & 0x8.
  - XamSystemStartupTaskProc: MFG mode and not booting for recovery -> reason 6
    -> XamLoaderLaunchTitleForReason(6).
  - DetermineTitleParamsFromReason: reason 6 -> "\\SystemRoot\\MfgBootLauncher.xex".
    That the startup reason becomes the launch params' reason (+0x444) is
    inferred: startup's 5/7/9 (recovery, crash dump) match cases 5/7/9
    (xbupdate/default, ProcessDump). The path through
    XamLoaderLaunchTitleForReason isn't traced.
  - xam imports none of the fuse exports (KeBlowFuses 80, XeKeysInitializeFuses
    572, XeKeysLockSystemUpdate 606) and not XeKeysSaveSystemUpdate. It does
    import XexGetProcedureAddress; its users are listed, not followed.
Not checked: MfgBootLauncher.xex itself.

usage: python w1_mfg.py <out.txt>
"""

import sys

import idb

SYSTAB = 0x15FD0            # HV syscall table (w1_hvstate.py)
SET_STATUS = 0x3830         # sub_3830(set, clear)
STATUS = 0x30               # HV header dword_30


def hv(out):
    import idautils, idc, ida_funcs

    def fn(ea):
        f = ida_funcs.get_func(ea)
        return f.start_ea if f else None

    def words(table):
        for ea, w in table.items():
            assert idc.get_wide_dword(ea) == w, "%X %08X" % (ea, idc.get_wide_dword(ea))

    # kernel -> HV: the status word
    get = idc.get_name_ea_simple("XeKeysGetStatus")
    assert idc.get_operand_value(get + 0x14, 0) == idc.get_name_ea_simple("HvxKeysGetStatus")
    assert idc.get_wide_dword(get + 0x18) == 0x907F0000          # stw r3,0(r31): *out = status
    stub = idc.get_name_ea_simple("HvxKeysGetStatus")
    words({stub: 0x38000032, stub + 4: 0x44000002})              # li r0,0x32 ; sc
    assert idc.get_wide_dword(SYSTAB + 0x32 * 4) == 0x5B38 and idc.get_func_name(0x5B38) == "HvpKeysGetStatus"
    words({0x5B38: 0x80600030, 0x5B3C: 0x4E800020})              # lwz r3,dword_30 ; blr

    # sub_3830: dword_30 = (dword_30 | r3) & ~r4, the only direct store to it
    words({0x3840: 0x7C7F1B78,    # mr r31,r3
           0x3848: 0x7C9E2378,    # mr r30,r4
           0x3854: 0x81600030,    # lwz r11,dword_30
           0x3858: 0x7D6BFB78,    # or r11,r11,r31
           0x385C: 0x7D6BF078,    # andc r11,r11,r30
           0x3860: 0x91600030})   # stw r11,dword_30
    sizes = {38: 1, 44: 2, 36: 4, 62: 8}   # stb, sth, stw, std (D/DS-form)
    writers = set()
    for ea in idautils.Heads(0, 0x40000):
        w = idc.get_wide_dword(ea)
        op = w >> 26
        if op in sizes and (w >> 16) & 31 == 0 and idc.is_code(idc.get_full_flags(ea)):
            d = w & (0xFFFC if op == 62 else 0xFFFF)
            if d <= STATUS + 3 and STATUS < d + sizes[op]:
                writers.add(fn(ea))
    assert writers == {SET_STATUS}, [hex(x) for x in writers]

    # sub_3830's callers never set 0x2000
    def r3_before(call):
        p = call
        for _ in range(10):
            p = idc.prev_head(p, 0)
            w = idc.get_wide_dword(p)
            if (w >> 16) & 31 == 0 and (w >> 21) & 31 == 3 and w >> 26 in (14, 15):  # li / lis r3
                return (w & 0xFFFF) << (16 if w >> 26 == 15 else 0)
        return None
    sets = {c: r3_before(c) for c in idautils.CodeRefsTo(SET_STATUS, 0)}
    assert None not in sets.values(), [hex(c) for c, v in sets.items() if v is None]
    assert not any(v & 0x2000 for v in sets.values())
    assert idc.get_wide_dword(STATUS) & 0x2000 == 0               # the IDB image's dword_30

    # boot: HvpKeysInitialize -> sub_73C0 -> sub_7310
    assert idc.get_func_name(fn(0x7930)) == "HvpKeysInitialize" and idc.get_operand_value(0x7930, 0) == 0x73C0
    assert idc.get_operand_value(0x7478, 0) == 0x7310 and fn(0x7478) == 0x73C0
    words({0x7310: 0x81600030,    # lwz r11,dword_30
           0x7314: 0x556B0630,    # & 0x80 (KV keys loaded)
           0x7324: 0x419A0050,    # beq -> 0x7374
           0x7330: 0x409A0044,    # KV[0x18] != 0 -> 0x7374
           0x7338: 0x554A04A4,    # & 0x2000
           0x7340: 0x4C9A0020,    # bnelr
           0x7344: 0xA1400006,    # lhz r10,word_6
           0x7348: 0x554A07FE,    # & 0x1 (zero-paired)
           0x7350: 0x409A0024,    # bne -> 0x7374
           0x7358: 0x554A07BC,    # & 0x2
           0x7360: 0x419A0014,    # beq -> 0x7374
           0x7368: 0x554A0738,    # & 0x8
           0x7370: 0x4C9A0020,    # bnelr: the normal retail return
           0x73A0: 0x38800200,    # li r4,0x200
           0x73A4: 0x38600008,    # li r3,8      -> sub_3830(8, 0x200)
           0x73A8: 0x4BFFC488,    # b sub_3830
           0x73AC: 0x38800000,    # li r4,0
           0x73B0: 0x38600208,    # li r3,0x208  -> sub_3830(0x208, 0)
           0x73B4: 0x4BFFC47C})   # b sub_3830
    for b in (0x73A8, 0x73B4):
        assert b + ((idc.get_wide_dword(b) & 0x03FFFFFC) - 0x04000000) == SET_STATUS
    out.write("HV: XeKeysGetStatus = HV dword_30 (syscall 0x32); only sub_3830 writes it; no caller sets 0x2000.\n"
              "HV: HvpKeysInitialize -> sub_73C0 -> sub_7310 sets status 0x8 unless BldrFlags has 0x1 clear "
              "and 0x2, 0x8 set: a zero-paired boot sets it\n")


def xam(out):
    import idautils, idc, ida_nalt

    def words(table):
        for ea, w in table.items():
            assert idc.get_wide_dword(ea) == w, "%X %08X" % (ea, idc.get_wide_dword(ea))

    def callee(ea):
        return idc.get_func_name(idc.get_operand_value(ea, 0))

    mfg = idc.get_name_ea_simple("?XamIsSystemInManufacturingMode@@YAHXZ")
    assert mfg == 0x816E0D28 and callee(mfg + 0x18) == "XeKeysGetStatus"
    words({mfg + 0x10: 0x38610050,   # addi r3,r1,0x50
           mfg + 0x1C: 0x81610050,   # lwz r11,0x50(r1)
           mfg + 0x20: 0x5563EFFE})  # extrwi r3,r11,1,28  (status & 0x8)

    start = idc.get_name_ea_simple("?XamSystemStartupTaskProc@@YAJPAX@Z")
    assert start == 0x81696558 and callee(0x81696564) == "?XamIsSystemInManufacturingMode@@YAHXZ"
    words({0x81696568: 0x7C7D1B78,   # mr r29,r3          (MFG)
           0x81696578: 0x2F1D0000,   # cmpwi cr6,r29,0
           0x816965A0: 0x2F1E0000,   # cmpwi cr6,r30,0    (recovery -> reason 5)
           0x816965B0: 0x2F1D0000,   # cmpwi cr6,r29,0
           0x816965B4: 0x419A000C,   # beq -> 0x816965C0
           0x816965B8: 0x3BE00006,   # li r31,6
           0x816965BC: 0x48000080,   # b 0x8169663C
           0x81696788: 0x7FE3FB78})  # mr r3,r31
    assert idc.get_wide_dword(0x8169657C) == 0x409A0024             # bne cr6 -> 0x816965A0
    assert callee(0x8169678C) == "XamLoaderLaunchTitleForReason"
    for ea in idautils.Heads(0x8169663C, 0x81696788):               # r31 kept to the launch
        if idc.print_operand(ea, 0) == "r31":
            assert idc.print_insn_mnem(ea).startswith("st"), "%X %s" % (ea, idc.GetDisasm(ea))

    det = idc.get_name_ea_simple("?DetermineTitleParamsFromReason@CXamTitleLoader@@AAAKPAU_XAM_LOADER_TITLE_LAUNCH_PARAMS@1@@Z")
    assert det == 0x8169D448
    words({0x8169D4DC: 0x817F0444,   # lwz r11,0x444(r31)  reason
           0x8169D4E0: 0x2B0B000D,   # cmplwi cr6,r11,0xD
           0x8169D4E8: 0x3D80815F,   # lis r12, table@ha
           0x8169D4EC: 0x398C5538,   # addi r12,r12,0x5538
           0x8169D4F0: 0x7C0C58AE,   # lbzx r0,r12,r11
           0x8169D4F4: 0x5400103A,   # slwi r0,r0,2
           0x8169D4F8: 0x3D80816A,   # lis r12, 0x8169D510@ha
           0x8169D500: 0x398CD510,   # addi r12,r12,-0x2AF0
           0x8169D504: 0x7D8C0214,   # add r12,r12,r0
           0x8169D50C: 0x4E800420,   # bctr
           0x8169D658: 0x3D60815F,   # lis r11, string@ha
           0x8169D660: 0x3BCB53B4})  # addi r30,r11,0x53B4
    assert 0x8169D510 + idc.get_wide_byte(0x815F5538 + 6) * 4 == 0x8169D654
    s = bytes(idc.get_wide_byte(0x815F53B4 + i) for i in range(32)).split(b"\0")[0]
    assert s == b"\\SystemRoot\\MfgBootLauncher.xex", s
    out.write("xam: XamIsSystemInManufacturingMode = status & 0x8; at startup MFG and not recovery -> "
              "reason 6 -> %s (reason path inferred)\n" % s.decode())

    items = []
    ida_nalt.enum_import_names(0, lambda ea, name, o: items.append((ea, name or "", o)) or True)
    assert len(items) > 900
    fuse = {"KeBlowFuses", "XeKeysInitializeFuses", "XeKeysLockSystemUpdate", "XeKeysSaveSystemUpdate"}
    assert not [n for e, n, o in items if n in fuse or o in (80, 572, 606)]
    out.write("xam: imports none of %s\n" % ", ".join(sorted(fuse)))
    users = sorted({idc.get_func_name(r) or "%X" % r for e, n, o in items if n == "XexGetProcedureAddress"
                    for r in list(idautils.DataRefsTo(e)) + list(idautils.CodeRefsTo(e, 0))})
    assert users
    out.write("  XexGetProcedureAddress users (not followed): %s\n" % ", ".join(users))


def main(out_path):
    with idb.session(out_path) as out:
        hv(out)
    with idb.session(out_path + ".xam", idb.XAM) as out:
        xam(out)
        out.write("OK\n")


if __name__ == "__main__":
    main(sys.argv[1])
