"""W2: check a patched SMC with IDA's 8051 decoder, independent of `smc_jtag2.py`.

For a fresh scratch copy of the stock and of the patched blob:
- Every instruction of the stub, and the patched hook, decodes to the
  mnemonic, length and operands of `smc_jtag2.stub()`. The hook at 0x2D81
  becomes `ljmp 0x2F10`, and the stub ends in `ljmp 0x2D84`.
- Code references into the zero area that come from outside it (so acall
  and ajmp count too) are none in the stock blob, and only the hook in the
  patched one.
  - IDA decodes the tail word at 0x2FF8 (`e1 56`) as `ajmp 0x2F56`. That's
    data: the only way to reach it is to run through the zero area, and
    it's allowed for that reason only.

usage: python w2_smc.py <stock SMC> <patched SMC> <out.txt>
"""

import os
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
import smc_jtag2 as S  # noqa: E402

TAIL = S.ZERO[1]    # 0x2FF8


def analyse(blob, out_path):
    """Child process: idalib opens one database per process."""
    import idapro

    work = tempfile.mkdtemp(prefix="jtag2-w2-")
    copy = os.path.join(work, "smc.bin")
    shutil.copyfile(blob, copy)
    if idapro.open_database(copy, True, args="-p8051"):
        raise RuntimeError("idalib could not open " + copy)
    import ida_auto
    import ida_ua
    import idautils
    import idc

    ida_auto.auto_wait()
    lines = []
    for a in (S.HOOK, S.FIRE, S.RESUME) + tuple(r[0] for r in S.stub(S.DELAY_OUTER)):
        ida_ua.create_insn(a)
        ins = ida_ua.insn_t()
        n = ida_ua.decode_insn(ins, a)
        ops = []
        for i in range(3):
            o = ins.ops[i]
            if not o.type:
                break
            name = idc.print_operand(a, i)
            ops.append({ida_ua.o_reg: lambda: {"A": 0xE0, "R0": 0}[name],
                        ida_ua.o_mem: lambda: o.addr,
                        ida_ua.o_imm: lambda: o.value,
                        ida_ua.o_near: lambda: o.addr,
                        ida_ua.o_phrase: lambda: {"@R0": 0x100}[name]}[o.type]())
        lines.append("I %X %d %s %s" % (a, n, idc.print_insn_mnem(a), " ".join("%X" % v for v in ops)))
    for t in range(*S.ZERO):
        for r in idautils.CodeRefsTo(t, 0):
            if not S.ZERO[0] <= r < S.ZERO[1]:
                lines.append("R %X %X" % (r, t))
    lines.append("T %s" % " ".join("%X" % r for r in idautils.CodeRefsTo(TAIL, 1)))
    idapro.close_database(False)
    shutil.rmtree(work, ignore_errors=True)
    with open(out_path, "w", newline="\n") as f:
        f.write("\n".join(lines) + "\n")


def child(blob):
    fd, path = tempfile.mkstemp(suffix=".txt")
    os.close(fd)
    subprocess.run([sys.executable, os.path.abspath(__file__), "--child", blob, path], check=True)
    with open(path) as f:
        res = f.read().split("\n")
    os.remove(path)
    insns = {int(p[1], 16): (int(p[2]), p[3], [int(v, 16) for v in p[4:]])
             for p in (l.split() for l in res if l.startswith("I "))}
    refs = [tuple(int(v, 16) for v in l.split()[1:]) for l in res if l.startswith("R ")]
    tail = [int(v, 16) for l in res if l.startswith("T ") for v in l.split()[1:]]
    return insns, refs, tail


def main(stock, patched, out_path):
    s_insns, s_refs, s_tail = child(stock)
    p_insns, p_refs, p_tail = child(patched)
    with open(out_path, "w", newline="\n") as out:
        assert s_insns[S.FIRE] == (3, "mov", [0xF5, 7]), s_insns[S.FIRE]
        assert p_insns[S.FIRE] == (3, "ljmp", [S.STUB]), p_insns[S.FIRE]
        for a in (S.HOOK, S.RESUME):
            assert s_insns[a] == p_insns[a], (hex(a), s_insns[a], p_insns[a])
        for a, code, mnem, ops, note in S.stub(S.DELAY_OUTER):
            assert p_insns[a] == (len(code), mnem, ops), (hex(a), p_insns[a], (len(code), mnem, ops))
            out.write("%04X  %-5s %-14s ; %s\n" % (a, mnem, ",".join("%X" % o for o in ops), note))
        assert p_insns[S.stub(S.DELAY_OUTER)[-1][0]] == (3, "ljmp", [S.RESUME])
        tail_ok = lambda r, t, refs: r == TAIL and set(refs) <= {TAIL - 1}  # noqa: E731
        s_bad = [(r, t) for r, t in s_refs if not tail_ok(r, t, s_tail)]
        p_bad = [(r, t) for r, t in p_refs if not tail_ok(r, t, p_tail)]
        assert s_bad == [], s_bad
        assert p_bad == [(S.FIRE, S.STUB)], p_bad
        out.write("refs into %04X-%04X from outside: stock none, patched %04X -> %04X\n"
                  % (S.ZERO[0], S.ZERO[1] - 1, S.FIRE, S.STUB))
        out.write("tail word at %04X: reached from %s (stock), %s (patched)\n"
                  % (TAIL, [hex(r) for r in s_tail] or "nothing", [hex(r) for r in p_tail] or "nothing"))
        out.write("OK\n")


if __name__ == "__main__":
    if sys.argv[1] == "--child":
        analyse(sys.argv[2], sys.argv[3])
    else:
        main(*sys.argv[1:4])
