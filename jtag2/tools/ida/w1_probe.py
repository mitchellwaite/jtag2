"""W1.9: check the probe addon's targets (../jtag2pa.py) against the 17559 IDB.

- HalQueryRealTimeClock is at HQRTC, 0xC0 bytes, with the expected original
  bytes (SHA-256 below).
- Its first call at boot is Phase1Initialization's bl at 0x80061124:
  Phase1Initialization runs straight from its entry to that call. The other
  code callers are reached only from later in Phase1Initialization
  (HalChargeModeMonitor at 0x80061258) or not from code at all, only through
  the export table or .pdata. Indirect calls aren't covered, which is why
  the probe also posts its return address.
- The callees: HvxPostOutput is syscall 0xD -> HvpPostOutput (r3 << 56 to
  SoC 0x61010); KeStallExecutionProcessor spins us * 50 timebase ticks and
  uses only r3-r5; MmGetPhysicalAddress saves r30/r31, and for a VA up to
  0x3FFFFFFF returns (PTE & ~0xFFF) | (VA & 0xFFF).
- No stock set-4 patch touches any of them (the generator checks the probe's
  own words against the stock addons too).
The page offset (entry r1 - 0xA0) is checked by w1_frames.py.

usage: python w1_probe.py <patches_falcon.bin> <out.txt>
"""

import hashlib
import os
import struct
import sys

import idb
from w1_patchset4 import parse_sets

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import jtag2pa as p  # noqa: E402

HQRTC_SHA256 = "af22164d932277294d6d7626ee96f2ce3664446fda9a321933e542928f76aa08"
RTC_CALL = 0x80061124       # Phase1Initialization: bl HalQueryRealTimeClock
P1_ENTRY = 0x800610E8       # Phase1Initialization
SYSTAB = 0x15FD0            # HV syscall table (w1_hvstate.py)
HV_POST = 0x2540            # HvpPostOutput, syscall 0xD


def main(patches, out_path):
    sets = parse_sets(open(patches, "rb").read())
    with idb.session(out_path) as out:
        import idautils, idc, ida_funcs

        def fstart(ea):
            f = ida_funcs.get_func(ea)
            return f.start_ea if f else None

        def bounds(name, ea):
            f = ida_funcs.get_func(ea)
            assert f and f.start_ea == ea and idc.get_func_name(ea) == name, (name, hex(ea))
            return f.start_ea, f.end_ea

        def words(table):
            for ea, w in table.items():
                assert idc.get_wide_dword(ea) == w, "%X %08X" % (ea, idc.get_wide_dword(ea))

        def code_callers(name):
            ea = idc.get_name_ea_simple(name)
            calls, other = [], []
            for r in idautils.XrefsTo(ea, 0):
                if idc.is_code(idc.get_full_flags(r.frm)):
                    calls.append(r.frm)
                else:
                    other.append(idc.get_segm_name(r.frm))
            assert set(other) <= {"_.pdata"}, (name, other)
            return calls

        # the target and its original bytes
        s, e = bounds("HalQueryRealTimeClock", p.HQRTC)
        assert e - s == p.HQRTC_SIZE
        orig = bytes(idc.get_wide_byte(a) for a in range(s, e))
        assert hashlib.sha256(orig).hexdigest() == HQRTC_SHA256

        # the first call at boot
        assert idc.get_operand_value(RTC_CALL, 0) == p.HQRTC and idc.print_insn_mnem(RTC_CALL) == "bl"
        assert fstart(RTC_CALL) == P1_ENTRY and RTC_CALL + 4 == p.RTC_RET
        for ea in idautils.Heads(P1_ENTRY, RTC_CALL):
            m = idc.print_insn_mnem(ea)
            assert not m.startswith("b") or m == "bl", "%X %s" % (ea, idc.GetDisasm(ea))
        direct = {idc.get_func_name(fstart(c)) for c in code_callers("HalQueryRealTimeClock")}
        assert direct == {"Phase1Initialization", "ExSetAlarm", "ExCancelAlarm",
                          "HalChargeModeMonitor", "HalSetRealTimeClockAlarm"}, direct
        assert [c for c in code_callers("HalQueryRealTimeClock") if fstart(c) == P1_ENTRY] == [RTC_CALL]
        assert code_callers("HalChargeModeMonitor") == [0x80061258]
        assert not code_callers("ExSetAlarm") and not code_callers("ExCancelAlarm")
        alarm = {idc.get_func_name(fstart(c)) for c in code_callers("HalSetRealTimeClockAlarm")}
        assert alarm <= {"ExSetAlarm", "ExCancelAlarm", "ExSetAlarmOnRealTimeClockChange", "HalChargeModeMonitor"}
        assert {idc.get_func_name(fstart(c)) for c in code_callers("ExSetAlarmOnRealTimeClockChange")} == {"NtSetSystemTime"}
        assert not code_callers("NtSetSystemTime")

        # callees
        ranges = {"HvxPostOutput": bounds("HvxPostOutput", p.POST),
                  "KeStallExecutionProcessor": bounds("KeStallExecutionProcessor", p.STALL),
                  "MmGetPhysicalAddress": bounds("MmGetPhysicalAddress", p.MMPA)}
        words({p.POST: 0x3800000D, p.POST + 4: 0x44000002, p.POST + 8: 0x4E800020})   # li r0,0xD ; sc ; blr
        assert idc.get_wide_dword(SYSTAB + 0xD * 4) == HV_POST and idc.get_func_name(HV_POST) == "HvpPostOutput"
        words({0x2550: 0x7C6B1B78,    # mr r11,r3
               0x2554: 0x3C600006,    # lis r3,6
               0x2558: 0x797FC1C6,    # sldi r31,r11,56
               0x255C: 0x60631000,    # ori r3,r3,0x1000   (SoC 0x61000)
               0x2564: 0xFBE30010})   # std r31,0x10(r3)
        assert idc.get_func_name(idc.get_operand_value(0x2560, 0)) == "HvpGetSocMMIORegs"
        ranges["HvpPostOutput"] = (HV_POST, ida_funcs.get_func(HV_POST).end_ea)
        ranges["syscall 0xD entry"] = (SYSTAB + 0xD * 4, SYSTAB + 0xD * 4 + 4)
        words({p.STALL: 0x78630020,        # clrldi r3,r3,32
               p.STALL + 0x04: 0x1C630032,  # mulli r3,r3,50
               p.STALL + 0x08: 0x7C8C42E6,  # mftb r4
               p.STALL + 0x0C: 0x7CAC42E6,  # mftb r5
               p.STALL + 0x10: 0x7CA42850,  # subf r5,r4,r5
               p.STALL + 0x14: 0x7C232840,  # cmpld r3,r5
               p.STALL + 0x18: 0x4CC10020,  # blelr
               p.STALL + 0x1C: 0x7FFFFB78,  # mr r31,r31 (priority hint)
               p.STALL + 0x20: 0x4BFFFFEC})  # b mftb
        assert ranges["KeStallExecutionProcessor"][1] == p.STALL + 0x24
        words({p.MMPA + 0x08: 0xFBC1FFE8,   # std r30
               p.MMPA + 0x0C: 0xFBE1FFF0,   # std r31
               p.MMPA + 0x18: 0x7C7F1B78,   # mr r31,r3 (VA)
               p.MMPA + 0x28: 0x3D603FFF,   # lis r11,0x3FFF
               p.MMPA + 0x34: 0x41990058,   # bgt: VA > 0x3FFFFFFF takes another path
               p.MMPA + 0x50: 0x57EBB2BA,   # rlwinm r11,r31,22,10,29  PTE index
               p.MMPA + 0x54: 0x3D6B3FC0,   # addis r11,r11,0x3FC0     PTE array
               p.MMPA + 0x58: 0x816B0000,   # lwz r11,0(r11)
               p.MMPA + 0x64: 0x7D6AFA78,   # xor r10,r11,r31
               p.MMPA + 0x68: 0x554A053E,   # clrlwi r10,r10,20
               p.MMPA + 0x6C: 0x7D5E5A78,   # xor r30,r10,r11  -> (PTE & ~0xFFF) | (VA & 0xFFF)
               p.MMPA + 0x70: 0x7FC3F378,   # mr r3,r30
               p.MMPA + 0x80: 0xEBC1FFE8,   # ld r30
               p.MMPA + 0x84: 0xEBE1FFF0})  # ld r31

        # no stock set-4 entry touches the callees
        def ea_of(off):
            return off if off < 0x40000 else p.SET4_VA + off
        for off, w in sets[3]:
            a, b = ea_of(off), ea_of(off) + 4 * len(w)
            for n, (rs, rend) in ranges.items():
                assert not (a < rend and rs < b), (n, hex(off))

        out.write("HalQueryRealTimeClock %X..%X, original bytes as expected; first boot call %X from Phase1Initialization\n"
                  % (s, e, RTC_CALL))
        out.write("callees as expected: %s; none touched by set 4\n" % ", ".join(sorted(ranges)))
        out.write("OK\n")


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
