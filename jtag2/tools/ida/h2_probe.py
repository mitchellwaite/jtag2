"""H2 bisection probes: check the kernel and HV code they rely on (17559 IDB).

- SPIN 0x80071670 is `b .` in KiBugCheckDebugBreak (the probes park there).
- HvxPostOutput 0x80061000 is `li r0,0xD; sc; blr`, and syscall 0xD (table at
  HV 0x15FD0) is HvpPostOutput 0x2540, which posts r3 << 56 and returns 0.
- MmMapPCISpace 0x8007FFF8 uses only r3: one PTE for r3's 64 KB at 0x7FED0000,
  returning 0x7FED0000 + (r3 & 0xFFFF).
- memcpy 0x8010CC40 reads its source with `ld` (8-byte loads).
- XeCryptBnDw_Copy 0x80111720 is a lwz/stwx loop (r3 src, r4 dst, r5 words).
- HvpGetFlashBase 0x68C returns 0x80000200_C8000000. Its callers copy from
  flash with CopyBy64, which reads two lwz per 8 bytes (no 8-byte load).
- HalpFlagsInitialization maps 0xC8000000 with MmMapPCISpace and reads the
  flash header with a lwz loop.

usage: python h2_probe.py <out.txt>
"""
import sys

import idb

WORDS = {   # address: expected instruction words (IDB listing, 2026-12-22)
    0x80071670: [0x48000000],
    0x80061000: [0x3800000D, 0x44000002, 0x4E800020],
    # XeCryptBnDw_Copy: cmplwi r5,0; cmplw cr6,r3,r4; subf r4,r3,r4; mtctr r5; beqlr; beqlr cr6;
    # lwz r6,0(r3); stwx r6,r3,r4; addi r3,r3,4; bdnz; blr
    0x80111720: [0x28050000, 0x7F032040, 0x7C832050, 0x7CA903A6, 0x4DC20020, 0x4DDA0020,
                 0x80C30000, 0x7CC3212E, 0x38630004, 0x4320FFF4, 0x4E800020],
    0x8007FFF8: [0x7D8802A6, 0x9181FFF8, 0xFBE1FFF0, 0x9421FFA0, 0x546B043E, 0x39400351, 0x3FEB7FED,
                 0x7D6B1850, 0x3D20A1F8, 0x514B053E, 0x7FE3FB78, 0x9169FFB4],
}

with idb.session(sys.argv[1]) as out:
    import ida_bytes
    import idc
    for ea, want in WORDS.items():
        got = [ida_bytes.get_dword(ea + 4 * i) for i in range(len(want))]
        assert got == want, (hex(ea), [hex(g) for g in got])
        out.write("%08X %s: %d words OK\n" % (ea, idc.get_func_name(ea), len(want)))
    assert idc.get_func_name(0x80071670) == "KiBugCheckDebugBreak"
    assert ida_bytes.get_dword(0x15FD0 + 4 * 0xD) == 0x2540 and idc.get_func_name(0x2540) == "HvpPostOutput"
    dis = lambda a: " ".join(idc.generate_disasm_line(a, 0).split()[:4])  # noqa: E731
    assert dis(0x2558).startswith("sldi r31, r11, 56") and dis(0x256C).startswith("li r3, 0"), (dis(0x2558), dis(0x256C))
    f = idc.get_func_attr(0x8010CC40, idc.FUNCATTR_END)
    mn = {idc.print_insn_mnem(a) for a in range(0x8010CC40, f, 4)}
    assert "ld" in mn and not mn & {"lvx", "lvx128", "dcbz", "dcbz128"}, sorted(mn)
    assert [idc.generate_disasm_line(0x68C + 4 * i, 0).split()[0] for i in range(5)] == ["li", "oris", "sldi", "oris", "blr"]
    out.write("syscall 0xD -> HvpPostOutput 0x2540 posts r3 << 56, returns 0: OK\n")
    out.write("memcpy loads: ld, no VMX or dcbz: OK\n")
    # the kernel's and HV's own flash reads are 32-bit
    m = lambda a, b: [idc.print_insn_mnem(x) for x in range(a, b, 4)]  # noqa: E731
    assert m(0x484, 0x4A8) == ["subf", "mtctr", "lwz", "lwz", "insrdi", "stdx", "addi", "bdnz+", "blr"], m(0x484, 0x4A8)
    assert idc.get_func_name(0x484) == "CopyBy64"
    assert ida_bytes.get_dword(0x8015C02C) == 0x3C60C800 and idc.get_func_name(0x8015C030) == "HalpFlagsInitialization"
    assert m(0x8015C048, 0x8015C05C) == ["addi", "addic.", "lwz", "stwx", "bne"]
    out.write("CopyBy64 (HV) and HalpFlagsInitialization (MmMapPCISpace(0xC8000000)) read flash with lwz: OK\n")
    out.write("all OK\n")
