"""W1.1: check Xbox360FullChain's gadget and function addresses against the IDB.

Each GADGETS entry in gadgets.py is preceded by comment lines that spell out
its instructions; those are compared with the IDB's disassembly at the address
(up to a "..." line). FUNCS entries must be the start of a function.

usage: python w1_gadgets.py <out.txt>
"""

import os
import re
import sys

import idb

FC = os.path.join(idb.ROOT, "third_party", "Xbox360FullChain")
sys.path.insert(0, FC)
from gadgets import FUNCS, GADGETS  # noqa: E402


def num(tok):
    return int(tok, 0)


def norm(text):
    """Canonical form: lower case, numbers as decimal ints, var_N as -N, and
    rlwinm in its extrwi form, so FullChain's comments and IDA's disassembly
    compare exactly."""
    t = text.split("#")[0].strip().lower()
    t = re.sub(r"\s*,\s*", ",", re.sub(r"\s+", " ", t))
    t = re.sub(r"(0x[0-9a-f]+)\+var_([0-9a-f]+)", lambda m: str(num(m.group(1)) - int(m.group(2), 16)), t)
    t = re.sub(r"var_([0-9a-f]+)", lambda m: str(-int(m.group(1), 16)), t)
    t = re.sub(r"-?0x[0-9a-f]+|(?<![\w])-?\d+(?![\w])", lambda m: str(num(m.group(0))), t)
    m = re.match(r"rlwinm (r\d+),(r\d+),(\d+),(\d+),31$", t)
    if m:  # extrwi ra,rs,n,b == rlwinm ra,rs,b+n,32-n,31 (PowerPC simplified mnemonic)
        n = 32 - int(m.group(4))
        t = "extrwi %s,%s,%d,%d" % (m.group(1), m.group(2), n, int(m.group(3)) - n)
    return t


def ida_insn(ea):
    """IDA's listing line with every base+displacement operand as a number,
    since stack-variable names (back_chain, 0x60+var_10) depend on the frame."""
    import idc

    line = idc.GetDisasm(ea)
    for n in range(4):
        op = idc.print_operand(ea, n)
        m = re.match(r"^(.*)\((r\d+)\)$", op or "")
        if m and idc.get_operand_type(ea, n) == idc.o_displ:
            d = idc.get_operand_value(ea, n) & 0xFFFFFFFF
            line = line.replace(op, "%d(%s)" % (d - (1 << 32) if d & 0x80000000 else d, m.group(2)), 1)
    return line


def expected_insns():
    exp, pending = {}, []
    for line in open(os.path.join(FC, "gadgets.py")):
        m = re.match(r'\s*"(\w+)":\s*0x[0-9A-Fa-f]+,', line)
        c = re.match(r"\s*#\s?(.*)$", line)
        if m:
            exp[m.group(1)] = pending
            pending = []
        elif c and c.group(1).strip():
            text = c.group(1).strip()
            pending.append(None if text.startswith("...") else text)
        elif not line.strip().startswith("#"):
            pending = []
    return exp


def main(out_path):
    assert norm("lwz r12, var_8(r1)") == norm("lwz r12, -8(r1)")
    assert norm("rlwinm r3, r11, 0xe, 0x1f, 0x1f") == norm("extrwi r3, r11, 1,13")
    assert norm("lwz r11, 0x60+var_10(r1)") == norm("lwz r11, 0x50(r1)")
    exp = expected_insns()
    with idb.session(out_path) as out:
        import ida_funcs
        import idc

        bad = 0
        for name, ea in GADGETS.items():
            want = exp.get(name, [])
            assert want, f"no instruction comment for gadget {name}"
            got, a = [], ea
            for w in want:
                if w is None:
                    break
                got.append(ida_insn(a))
                a = idc.next_head(a, a + 0x100)
            ok = [norm(w) for w in want if w is not None] == [norm(g) for g in got]
            bad += not ok
            out.write("%-30s %08X %s\n" % (name, ea, "OK" if ok else "MISMATCH"))
            if not ok:
                for w, g in zip([w for w in want if w is not None], got):
                    out.write("    want %-40s got %s\n" % (w, g))
        for name, ea in FUNCS.items():
            f = ida_funcs.get_func(ea)
            start = f is not None and f.start_ea == ea
            idb_name = ida_funcs.get_func_name(ea) or ""
            ok = start and name.lower() in idb_name.lower()
            bad += not ok
            out.write("%-30s %08X %s (IDB: %s, function start: %s)\n"
                      % (name, ea, "OK" if ok else "CHECK", idb_name, start))
        out.write("\n%d entries need a look\n" % bad)


if __name__ == "__main__":
    main(sys.argv[1])
