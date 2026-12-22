"""W1.3: which 17559 HV/kernel code can touch the SFCX registers, and when.

The SMC sets the SFCX DMA registers (ADDRESS 0xC, DPHYSADDR 0x1C, MPHYSADDR
0x20) at arming. If anything rewrites them before the first RTC query, the
DMA goes somewhere else. The SFCX is at PA 0xEA00C000 (SMC_blobs table) and
kernel VA 0x7FEAC000 (0x7FEA1080 is the SMC FIFO at PA 0xEA001080, see
HalpSendSMCMessage).

Every addis/oris that loads a high half of 0x7FEA/0x7FEB/0xEA00/0xEA01 is
followed through ori/addi and load/store displacements in the same function
(simple register tracking), to find every SFCX address any code builds.
Indirect addresses (pointers loaded from memory) are not covered, so the
asserted set can't rule out SFCX pointers kept in data.

usage: python w1_sfcx.py <out.txt>
"""

import sys

import idb

SFCX = ((0x7FEAC000, 0x7FEAC100), (0xEA00C000, 0xEA00C100))
HIGH = (0x7FEA, 0x7FEB, 0xEA00, 0xEA01)

# HalQueryRealTimeClock's call site in Phase1Initialization (the trigger).
RTC_CALL = 0x80061124
PHASE1 = 0x800610E8


def sext16(v):
    return v - 0x10000 if v & 0x8000 else v


def scan(out):
    import idautils, idc, ida_funcs, ida_segment

    found = {}
    for s in idautils.Segments():
        seg = ida_segment.getseg(s)
        for ea in idautils.Heads(seg.start_ea, seg.end_ea):
            if not idc.is_code(idc.get_full_flags(ea)):
                continue
            w = idc.get_wide_dword(ea)
            if w >> 26 not in (15, 25) or (w & 0xFFFF) not in HIGH:
                continue
            f = ida_funcs.get_func(ea)
            end = f.end_ea if f else ea + 0x60
            dest = (w >> 16) & 31 if w >> 26 == 25 else (w >> 21) & 31  # oris writes rA, addis rD
            regs = {dest: (w & 0xFFFF) << 16}
            a = ea
            for _ in range(24):
                a = idc.next_head(a, end)
                if a == idc.BADADDR or a >= end:
                    break
                w = idc.get_wide_dword(a)
                op, rd, ra, imm = w >> 26, (w >> 21) & 31, (w >> 16) & 31, w & 0xFFFF
                hits = []
                if op == 24 and rd in regs:                     # ori rA,rS,imm
                    regs[ra] = regs[rd] | imm; hits.append(regs[ra])
                elif op == 14 and ra in regs:                   # addi rD,rA,simm
                    regs[rd] = (regs[ra] + sext16(imm)) & 0xFFFFFFFF; hits.append(regs[rd])
                elif op in (32, 33, 34, 36, 37, 38, 40, 44, 58, 62) and ra in regs:  # D-form load/store
                    hits.append((regs[ra] + sext16(imm & ~3 if op in (58, 62) else imm)) & 0xFFFFFFFF)
                for h in hits:
                    if any(lo <= h < hi for lo, hi in SFCX):
                        fs = f.start_ea if f else ea
                        found.setdefault(fs, set()).add((a, h))
    # Second look at the HV: any instruction with an SFCX DMA-register offset
    # (ADDRESS, DPHYSADDR, MPHYSADDR) as its 16-bit immediate, however built.
    hv = [ea for ea in idautils.Heads(0, 0x40000) if idc.is_code(idc.get_full_flags(ea))
          and idc.get_wide_dword(ea) & 0xFFFF in (0xC00C, 0xC01C, 0xC020)]
    out.write("HV instructions with immediate 0xC00C/0xC01C/0xC020: %d\n" % len(hv))
    for ea in hv:
        out.write("    %08X  %s\n" % (ea, idc.GetDisasm(ea)))
    for fs, acc in sorted(found.items()):
        out.write("%08X %s\n" % (fs, idc.get_func_name(fs)))
        for a, h in sorted(acc):
            out.write("    %08X -> %08X  %s\n" % (a, h, idc.GetDisasm(a)))
    return found


def callers(ea):
    import idautils
    return set(idautils.CodeRefsTo(ea, 0)), set(idautils.DataRefsTo(ea))


def main(out_path):
    with idb.session(out_path) as out:
        import idc, ida_funcs

        found = {idc.get_func_name(fs): fs for fs in scan(out)}
        assert not [n for n, fs in found.items() if fs < 0x40000], "HV code builds an SFCX address"
        expected = {
            # only reached once the flash driver is up (Phase1, after the RTC query)
            "SfcxInitializeHardware", "SfcxStartFlashPassThrough", "SfcxFinishFlashPassThrough",
            "SfcxStartNextPartialWriteCommand", "MmcxInitializeDeviceExtension",
            # Phase0, read-only: lwbrx 0x7FEAC0FC when XboxHardwareInfo+5 >= 0x70
            "HalpDetectFlashControllerType",
        }
        assert set(found) == expected, sorted(set(found) ^ expected)

        # The driver entries are the only code callers, and only from Phase1
        # after the RTC query; the pass-through routines are dispatch-table only.
        def code_callers(name):
            return {ida_funcs.get_func(x).start_ea for x in callers(idc.get_name_ea_simple(name))[0]}

        p1 = []
        for drv in ("SfcxDriverEntry", "MmcxDriverEntry"):
            sites = callers(idc.get_name_ea_simple(drv))[0]
            assert sites and all(ida_funcs.get_func(x).start_ea == PHASE1 and x > RTC_CALL for x in sites), drv
            p1 += sorted(sites)
        assert code_callers("SfcxInitializeHardware") == {idc.get_name_ea_simple("SfcxDriverEntry")}
        assert code_callers("MmcxInitializeDeviceExtension") == {idc.get_name_ea_simple("MmcxDriverEntry")}
        assert code_callers("SfcxStartFlashPassThrough") == set()
        assert code_callers("SfcxFinishFlashPassThrough") == set()
        assert code_callers("SfcxStartNextPartialWriteCommand") <= {
            found["SfcxStartFlashPassThrough"], found["SfcxFinishFlashPassThrough"]}

        # Phase1Initialization runs straight from the RTC call to the driver
        # entries: no branch in between jumps back to before the RTC call.
        f = ida_funcs.get_func(PHASE1)
        a, back = f.start_ea, []
        while a < max(p1):
            if idc.print_insn_mnem(a).startswith("b") and not idc.print_insn_mnem(a).startswith("bl"):
                t = idc.get_operand_value(a, 0)
                if PHASE1 <= t <= RTC_CALL and a > RTC_CALL:
                    back.append(a)
            a = idc.next_head(a, f.end_ea)
        assert not back, ["%08X" % x for x in back]
        out.write("\nRTC query %08X; driver entries at %s\nOK\n" % (RTC_CALL, ["%08X" % x for x in p1]))


if __name__ == "__main__":
    main(sys.argv[1])
