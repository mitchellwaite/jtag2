"""W1.7: the kernel's single 64 KB PCI mapping window, and who can remap it.

MmMapPCISpace(pa) points the one PTE behind VA 0x7FED0000 at pa's 64 KB page
and returns 0x7FED0000 + (pa & 0xFFFF), flushing only the current CPU's TLB.
FullChain (iptv.MM_PCI_SPACE_MAPPING_BASE) relies on that window. This checks
that its code is that, and that no function the JTAG2 chain calls can reach
MmMapPCISpace through direct calls. It lists every other caller.
Indirect calls (bctrl through pointers) are not followed.

usage: python w1_pci.py <out.txt>
"""

import sys

import idb

MMMAP = 0x8007FFF8  # MmMapPCISpace (FullChain gadgets.FUNCS)
# Functions the JTAG2 chain calls (PLAN.md 4.2-4.4), by IDB name.
CHAIN = ("KeSetAffinityThread", "MmAllocatePhysicalMemoryEx", "XeKeysExCreateKeyVault",
         "HvxKeysSetKey", "HvxCreateImageMapping", "HvxKeysExSetKey", "HvxIptvSetSessionKey",
         "memcpy", "HvxPostOutput")


def main(out_path):
    with idb.session(out_path) as out:
        import idautils, idc, ida_funcs

        assert idc.get_func_name(MMMAP) == "MmMapPCISpace"
        want = {0x80080008: 0x546B043E,  # clrlwi r11,r3,16
                0x80080010: 0x3FEB7FED,  # addis r31,r11,0x7FED   VA = 0x7FED0000 + low 16
                0x80080024: 0x9169FFB4}  # stw r11,-0x4C(r9)      the one PTE
        for ea, w in want.items():
            assert idc.get_wide_dword(ea) == w, "%08X %08X" % (ea, idc.get_wide_dword(ea))
        assert idc.print_operand(0x80080028, 0) == "KeFlushCurrentSingleTb"

        def callees(fs):
            f = ida_funcs.get_func(fs)
            for a in idautils.FuncItems(fs):
                for t in idautils.CodeRefsFrom(a, 0):
                    g = ida_funcs.get_func(t)
                    if g and g.start_ea != f.start_ea:
                        yield g.start_ea

        def closure(fs):
            seen, todo = set(), [fs]
            while todo:
                x = todo.pop()
                if x not in seen:
                    seen.add(x)
                    todo += list(callees(x))
            return seen

        for name in CHAIN:
            ea = idc.get_name_ea_simple(name)
            assert ea != idc.BADADDR and ida_funcs.get_func(ea).start_ea == ea, name
            reach = closure(ea)
            assert MMMAP not in reach, name
            out.write("%-28s %08X  %4d functions reachable, MmMapPCISpace not among them\n"
                      % (name, ea, len(reach)))

        out.write("\nAll direct callers of MmMapPCISpace, and theirs:\n")
        for x in sorted(set(idautils.CodeRefsTo(MMMAP, 0))):
            fs = ida_funcs.get_func(x).start_ea
            out.write("  %08X %s\n" % (x, idc.get_func_name(fs)))
            for y in sorted(set(idautils.CodeRefsTo(fs, 0))):
                out.write("      <- %08X %s\n" % (y, idc.get_func_name(y)))
        out.write("OK\n")


if __name__ == "__main__":
    main(sys.argv[1])
