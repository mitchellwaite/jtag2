"""W1.5: the HV state when HvpIptvSetSessionKey's overflowed epilogue returns.

freeboot (XeBuild/reboot_core/startup2.S) expects HV real mode, every address
0x8000... (HRMOR bypassed), and PIR 0 for the primary path. It sets its own
stack, TOC and EE. Here:
  - the kernel stub is syscall 0x6B; the HV dispatcher (0xB04-0xB30) indexes
    the syscall table at 0x15FD0, whose entry 0x6B is a stub (li r11,0x110;
    b jt1_jumper); jt1_jumper indexes the table at [0x80] = 0xAE80 by r11 and
    lands on HvpIptvSetSessionKey, whose epilogue is as expected;
  - no HV code writes the MSR (mtmsr/mtmsrd) or HRMOR (SPR 0x139), so the
    MSR at the return is the one the sc interrupt set, as in the classic
    King Kong entry.
PIR 0 comes from the chain's KeSetAffinityThread(thread, 1); that kernel
processor 0 is PIR 0 is inferred.

usage: python w1_hvstate.py <out.txt>
"""

import sys

import idb

KSTUB = 0x8006FC88      # HvxIptvSetSessionKey (FullChain gadgets.FUNCS)
SYSTAB = 0x15FD0        # HV syscall table: dispatcher builds 0x2_0001_5FD0 at 0xB20-0xB2C
JUMPER = 0x77C          # jt1_jumper: lwz r12,[0x80]; lwzx r12,r12,r11; ... bctr
HVP = 0x30B70           # HvpIptvSetSessionKey
EPILOGUE = 0x30D0C      # addi r1,r1,0x190 ... blr


def main(out_path):
    with idb.session(out_path) as out:
        import idautils, idc

        for ea, w in ((KSTUB, 0x3800006B), (KSTUB + 4, 0x44000002), (KSTUB + 8, 0x4E800020)):
            assert idc.get_wide_dword(ea) == w, "%08X" % ea
        assert idc.get_func_name(KSTUB) == "HvxIptvSetSessionKey"
        for ea, w in ((0xB04, 0x28000078), (0xB1C, 0x5401103A), (0xB2C, 0x38845FD0), (0xB30, 0x7C81202E)):
            assert idc.get_wide_dword(ea) == w, "dispatcher %X" % ea  # cmplwi r0,0x78 .. lwzx r4,r1,r4
        stub = idc.get_wide_dword(SYSTAB + 0x6B * 4)
        assert idc.get_wide_dword(stub) == 0x39600110, "%X" % stub          # li r11,0x110
        assert idc.get_operand_value(stub + 4, 0) == JUMPER                # b jt1_jumper
        assert idc.get_wide_dword(JUMPER) == 0x81800080                    # lwz r12,0x80(0)
        assert idc.get_wide_dword(JUMPER + 4) == 0x7D8C582E                # lwzx r12,r12,r11
        assert idc.get_wide_dword(idc.get_wide_dword(0x80) + 0x110) == HVP
        assert idc.get_func_name(HVP) == "HvpIptvSetSessionKey"
        for ea, w in zip(range(EPILOGUE, EPILOGUE + 0x18, 4),
                         (0x38210190, 0xE981FFF8, 0x7D8803A6, 0xEBC1FFE8, 0xEBE1FFF0, 0x4E800020)):
            assert idc.get_wide_dword(ea) == w, "%08X %08X" % (ea, idc.get_wide_dword(ea))
        out.write("syscall 0x6B -> table %X -> stub %X -> jt1_jumper -> [%X+0x110] = %X "
                  "HvpIptvSetSessionKey, epilogue %X OK\n"
                  % (SYSTAB, stub, idc.get_wide_dword(0x80), HVP, EPILOGUE))

        msr, hrmor = [], []
        code = [ea for ea in idautils.Heads(0, 0x40000) if idc.is_code(idc.get_full_flags(ea))]
        for ea in code:
            w = idc.get_wide_dword(ea)
            op, xo = w >> 26, (w >> 1) & 0x3FF
            spr = ((w >> 16) & 0x1F) | (((w >> 11) & 0x1F) << 5)
            if op == 31 and xo in (146, 178):                  # mtmsr, mtmsrd
                msr.append(ea)
            if op == 31 and xo == 467 and spr == 0x139:        # mtspr HRMOR
                hrmor.append(ea)
        assert not msr, ["%X" % x for x in msr]
        assert not hrmor, ["%X" % x for x in hrmor]
        out.write("HV code: no mtmsr/mtmsrd, no HRMOR write\n")
        out.write("OK\n")


if __name__ == "__main__":
    main(sys.argv[1])
