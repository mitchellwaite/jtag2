"""W2: patch a decrypted JTAG SMC for JTAG2: `SMCfzj` or `SMCaud` (Falcon, Zephyr,
Jasper) or `SMCx` (Xenon).

Two changes to the stock JTAG hack (PLAN.md §1 and §4.1):

1. DMA targets, table entries 7 and 8 (the nine writes that the table writer
   runs at arming: `code_2F01` from DPTR 0x2EB9, or Xenon's `code_2F3B` from
   DPTR 0x2EF3):
   - SFCX_DPHYSADDR: data PA 0x00130360 -> 0x00873E00, the Phase1 stack page.
     That's FullChain's README value, measured on hardware by W1.9 on
     2026-12-22.
   - SFCX_MPHYSADDR: spare PA 0x00002080 -> 0x04018000, FullChain README's
     "scratch". That this page is free at boot is inferred.
   - The dry-fire variant (H1) sends the data to 0x04018000 too. It differs
     from the full SMC in those 4 bytes only.
2. The reply waits for the DMA. In the hook, `mov 0xF5,#7` (start the DMA;
   that SFR 0xF5 is the SFCX command register is inferred) becomes an
   `ljmp` to a stub in the zero area after the table writer. The stub:
   - does the `mov`;
   - busy-waits;
   - restores R0 and A to the values they hold there in the stock hook;
   - jumps back to the instruction after the `mov`.
   It uses no stack, and leaves the carry flag, DPTR and the other registers
   alone.

The two hooks (SMCaud.bin.asm and SMCx.bin.asm, IDA 8051, scratch copies):
- F/Z/J: dispatch 0x0859 `ljmp 0x2D73`. Command 4 with iRAM 0xBA = 0xAA
  fires at 0x2D81, then `mov @R0,#0` and the stock reply at 0x08C5. R0 =
  0xBA and A = 4 at 0x2D84.
- Xenon: dispatch 0x0851 `ljmp 0x2DC0`. Command 4 fires at 0x2DD3 if
  `code_2E1D` finds the 8-byte signature 00..07 (code 0x2EEB) in iRAM
  0xB4-0xBB and IRCON.2 is set. The arming code at 0x2DE3 sets both. Then
  `clr IRCON.2`, `code_2E35` (zeroes the signature) and the stock reply
  at 0x08AC. R0 = 0xBC and A = 0 at 0x2DD6.

The delay is DELAY_OUTER x 515 machine cycles; with the default, about 132k
cycles. The SMC clock is unknown. A standard 8051 at 12 clocks per cycle and
12 MHz would take about 132 ms; a single-cycle core at 48 MHz about 2.7 ms.
Either is more than FullChain's 1 ms. Erring long is safe on the kernel side:
`HalSendSMCMessage` waits with no timeout (W1.2).

Checks:
- The input is plaintext (last word 0), with a CRC from reBuild's
  known-modified table (`xeBuild-reBuild/src/smc.c:39-41`).
- The table, the hook, the dispatch jump and the zero area hold their
  expected bytes, found exactly once (the zero area just once by position).
  No absolute ljmp/lcall/mov DPTR points into it. Xenon's signature is
  00..07.
- Only the expected bytes change. xeBuild still sees a JTAG SMC: `pat1`
  (78 BA B6, F/Z/J only) and `pat2` (the table's first address) are
  intact. Its reset-limit, no-eject and no-blink patterns match where they
  did before.
- A small 8051 interpreter runs the hook in the original and the patched
  blob: armed, unarmed (each way the hook can refuse) and for another
  command. Each run ends in the same state (registers, carry, DPTR, SP,
  iRAM, bits) in both blobs, and only the armed run starts a DMA. The
  patched one just waits longer before the reply.
- The IDA side (an independent decoder for the stub) is `ida/w2_smc.py`.

usage: python smc_jtag2.py [SMC.bin] [out_dir]
  writes smc_jtag2.bin (H2 onwards) and smc_jtag2_dry.bin (H1); for SMCx,
  smc_jtag2_x.bin and smc_jtag2_x_dry.bin
"""

import hashlib
import os
import struct
import sys
import zlib
from types import SimpleNamespace

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))

SIZE = 0x3000
TABLE_STOCK = [         # (address|3, value), PLAN.md §1; the same in SMCx (0x2EF3)
    (0xD000001B, 0x00020100), (0xD000001B, 0x00020100),
    (0xD0140013, 0xEA00C000), (0xD0140007, 0x00000006),
    (0xD0150013, 0xEA001000), (0xD0150007, 0x00000006),
    (0xEA00C00F, 0x00000200),    # SFCX_ADDRESS: NAND 0x200
    (0xEA00C01F, 0x00130360),    # SFCX_DPHYSADDR
    (0xEA00C023, 0x00002080),    # SFCX_MPHYSADDR
]
DPHYS, MPHYS = 7, 8     # table entries
DATA_PA = 0x00873E00    # FullChain README; W1.9 measured, STATUS.md hardware log 2026-12-22
SCRATCH_PA = 0x04018000  # FullChain README "scratch 0x04018000" (spare)
DELAY_OUTER = 256        # 1..256; 256 is encoded as 0. Calibrate here.
IRCON = 0xC0             # SFR; IRCON.2 is bit 0xC2 (SMCx.bin.asm)
XENON_SIG = {0xB4 + i: i for i in range(8)}   # code_2E15 copies code 0x2EEB..0x2EF2 to iRAM 0xB4 at arming

FZJ = SimpleNamespace(
    name="F/Z/J", suffix="",
    known={0xC507F5BA: "ARGON_DATA JTAG", 0x260EED31: "AUD_CLAMP JTAG"},  # smc.c:39-40, crc32 of smc[4:]
    table=0x2EB9,        # code_2F01: mov R6,#9; mov DPTR,#0x2EB9 (SMCaud.bin.asm); PLAN.md §1 table
    dispatch=0x0859,     # code_859: ljmp code_2D73 (SMCaud.bin.asm)
    hook=0x2D73,         # cjne A,#4 ... the JTAG hook chunk of code_83E
    hook_stock=bytes.fromhex(
        "B40403"    # 2D73 cjne A,#4,2D79
        "022D7C"    # 2D76 ljmp 2D7C
        "02085E"    # 2D79 ljmp 085E (the other commands)
        "78BA"      # 2D7C mov  R0,#0xBA     (the arm flag; xeBuild pat1 starts here)
        "B6AA03"    # 2D7E cjne @R0,#0xAA,2D84
        "75F507"    # 2D81 mov  0xF5,#7      (start the DMA, inferred)
        "7600"      # 2D84 mov  @R0,#0
        "0208C5"),  # 2D86 ljmp 08C5 (the stock RTC reply)
    fire=0x2D81, resume=0x2D84, reply=0x2D86, other=0x2D79,
    zero=(0x2F0B, 0x2FF8),   # after code_2F01's ret (0x2F0A) up to the tail word (e1 56 21 3a)
    stub=0x2F10,             # PLAN.md §4.1
    restore=((0x00, 0xBA, "restore R0 (0x2D7C)"), (0xE0, 4, "restore A: command 4 (0x2D73)")),
    pat1_at=0x2D7C, sig=None,
    # (what, command, iRAM, SFRs, exit, F5 writes); the armed run last
    runs=(("another command", 5, {0xBA: 0xAA}, {}, "other", []),
          ("unarmed", 4, {0xBA: 0x00}, {}, "reply", []),
          ("armed", 4, {0xBA: 0xAA}, {}, "reply", [7])),
    disarmed=lambda iram, sfr: iram[0xBA] == 0,
)

XENON = SimpleNamespace(
    name="Xenon", suffix="_x",
    known={0xC69F53A0: "Xenon JTAG"},     # smc.c:41, crc32 of smc[4:]
    table=0x2EF3,        # code_2F3B: mov R6,#9; mov DPTR,#0x2EF3 (SMCx.bin.asm)
    dispatch=0x0851,     # code_836: ljmp code_2DC0 at 0x851 (SMCx.bin.asm)
    hook=0x2DC0,         # code_2DC0, a chunk of code_836
    hook_stock=bytes.fromhex(
        "B40403"    # 2DC0 cjne A,#4,2DC6
        "022DC9"    # 2DC3 ljmp 2DC9
        "020856"    # 2DC6 ljmp 0856 (the other commands)
        "902EEB"    # 2DC9 mov  DPTR,#0x2EEB  (the signature)
        "D11D"      # 2DCC acall 2E1D        (C = iRAM 0xB4..0xBB == code 0x2EEB..)
        "5008"      # 2DCE jnc  2DD8
        "30C205"    # 2DD0 jnb  IRCON.2,2DD8 (the arm bit)
        "75F507"    # 2DD3 mov  0xF5,#7      (start the DMA, inferred; IDA names 0xF5 CMH7)
        "C2C2"      # 2DD6 clr  IRCON.2
        "D135"      # 2DD8 acall 2E35        (zero the signature)
        "0208AC"),  # 2DDA ljmp 08AC (the stock RTC reply)
    fire=0x2DD3, resume=0x2DD6, reply=0x2DDA, other=0x2DC6,
    zero=(0x2F5C, 0x2FF8),   # after the ret at 0x2F5B up to the tail word (e1 56 21 3a)
    stub=0x2F60,
    restore=((0x00, 0xBC, "restore R0 (0x2E28's last inc R0)"), (0xE0, 0, "restore A: 0 (0x2E21's last xrl)")),
    pat1_at=None, sig=(0x2EEB, bytes(range(8))),
    runs=(("another command", 5, XENON_SIG, {IRCON: 0x04}, "other", []),
          ("unarmed: IRCON.2 clear", 4, XENON_SIG, {IRCON: 0x00}, "reply", []),
          ("unarmed: no signature", 4, {0xB4: 0xFF}, {IRCON: 0x04}, "reply", []),
          ("armed", 4, XENON_SIG, {IRCON: 0x04}, "reply", [7])),
    disarmed=lambda iram, sfr: not sfr[IRCON] & 4 and not any(iram[a] for a in XENON_SIG),
)

PROFILES = (FZJ, XENON)
TABLE = FZJ.table       # image_check_j2.py reads the F/Z/J SMC's DMA PA here

# xeBuild's SMC patterns (xeBuild-reBuild/src/smc.c: smcCheck pat1/pat2, smcPatch no-eject/no-blink)
XEBUILD_PATTERNS = [bytes.fromhex(h) for h in ("78bab6", "d000001b", "22b390a2", "92cfa2e422cea2e0")]


def profile(src):
    crc = zlib.crc32(src[4:])
    p = [p for p in PROFILES if crc in p.known]
    assert len(p) == 1, "SMC crc %08x isn't a known JTAG SMC" % crc
    return p[0]


def reset_limit(b):
    """smc.c smcFindResetLimit: the first 05 ?? E5 ?? B4 05."""
    for i in range(4, len(b) - 6):
        if b[i] == 0x05 and b[i + 2] == 0xE5 and b[i + 4] == 0xB4 and b[i + 5] == 0x05:
            return i
    return 0


def stub(p, outer):
    """The stub as (address, bytes, mnemonic, operand values, comment)."""
    assert 1 <= outer <= 256
    a = p.stub
    rows = []

    def emit(code, mnem, ops, note):
        nonlocal a
        rows.append((a, bytes(code), mnem, ops, note))
        a += len(code)

    def rel(src_next, dst):
        d = dst - src_next
        assert -128 <= d < 128
        return d & 0xFF

    emit([0x75, 0xF5, 0x07], "mov", [0xF5, 7], "the hook's own instruction: start the DMA")
    emit([0x78, outer & 0xFF], "mov", [0, outer & 0xFF], "R0 = outer count (0 means 256)")
    outer_top = a
    emit([0xE4], "clr", [0xE0], "A = 0: 256 inner rounds")
    emit([0xD5, 0xE0, rel(a + 3, a)], "djnz", [0xE0, a], "inner: 2 cycles a round")
    emit([0xD8, rel(a + 2, outer_top)], "djnz", [0, outer_top], "outer")
    for reg, v, note in p.restore:
        emit([{0x00: 0x78, 0xE0: 0x74}[reg], v], "mov", [reg, v], note)
    emit([0x02, p.resume >> 8, p.resume & 0xFF], "ljmp", [p.resume], "back after the mov")
    return rows


def run(p, b, cmd, iram, sfr, limit=10 ** 6):
    """Interpret the hook from p.hook until it reaches p.reply or p.other.

    Returns (exit, state, F5 writes as (value, cycle), cycles). The state is
    everything the path can change: A, R0-R7, C, DPTR, SP, iRAM and SFRs. Only
    the opcodes the two hooks and the stub use are modelled; anything else is
    an error.
    """
    pc, A, C, dptr, sp = p.hook, cmd, 0, 0x1234, 0x60
    R = [0x55] * 8
    iram, sfr = dict(iram), dict(sfr)
    f5, cyc = [], 0

    def sj(off):
        return off - 0x100 if off & 0x80 else off

    def bit(a):
        assert a >= 0x80, "bit %02X: only SFR bits are modelled" % a
        return a & 0xF8, 1 << (a & 7)

    for _ in range(limit):
        if pc in (p.reply, p.other):
            state = (A, tuple(R), C, dptr, sp, sorted(iram.items()), sorted(sfr.items()))
            return "reply" if pc == p.reply else "other", state, f5, cyc
        op = b[pc]
        if op == 0x02:                       # ljmp addr16
            pc, cyc = b[pc + 1] << 8 | b[pc + 2], cyc + 2
        elif op & 0x1F == 0x11:              # acall addr11
            ret = pc + 2
            iram[sp + 1], iram[sp + 2], sp = ret & 0xFF, ret >> 8, sp + 2
            pc, cyc = (ret & 0xF800) | (op >> 5) << 8 | b[pc + 1], cyc + 2
        elif op == 0x22:                     # ret
            pc, sp, cyc = iram[sp] << 8 | iram[sp - 1], sp - 2, cyc + 2
        elif op == 0xB4:                     # cjne A,#imm,rel
            pc, cyc = pc + 3 + (sj(b[pc + 2]) if A != b[pc + 1] else 0), cyc + 2
        elif op in (0xB6, 0xB7):             # cjne @Ri,#imm,rel
            v = iram.get(R[op & 1], 0)
            pc, cyc = pc + 3 + (sj(b[pc + 2]) if v != b[pc + 1] else 0), cyc + 2
        elif 0x78 <= op <= 0x7F:             # mov Rn,#imm
            R[op & 7], pc, cyc = b[pc + 1], pc + 2, cyc + 1
        elif op == 0x74:                     # mov A,#imm
            A, pc, cyc = b[pc + 1], pc + 2, cyc + 1
        elif op == 0x75:                     # mov direct,#imm
            d, v = b[pc + 1], b[pc + 2]
            if d == 0xE0:
                A = v
            elif d == 0xF5:
                f5.append((v, cyc))
            else:
                raise AssertionError("mov to direct %02X at %04X" % (d, pc))
            pc, cyc = pc + 3, cyc + 2
        elif op in (0x76, 0x77):             # mov @Ri,#imm
            iram[R[op & 1]], pc, cyc = b[pc + 1], pc + 2, cyc + 1
        elif op in (0xF6, 0xF7):             # mov @Ri,A
            iram[R[op & 1]], pc, cyc = A, pc + 1, cyc + 1
        elif op == 0x90:                     # mov DPTR,#imm16
            dptr, pc, cyc = b[pc + 1] << 8 | b[pc + 2], pc + 3, cyc + 2
        elif op == 0xA3:                     # inc DPTR
            dptr, pc, cyc = (dptr + 1) & 0xFFFF, pc + 1, cyc + 2
        elif op == 0x93:                     # movc A,@A+DPTR
            A, pc, cyc = b[(A + dptr) & 0xFFFF], pc + 1, cyc + 2
        elif op == 0xE4:                     # clr A
            A, pc, cyc = 0, pc + 1, cyc + 1
        elif op in (0x66, 0x67):             # xrl A,@Ri
            A, pc, cyc = A ^ iram.get(R[op & 1], 0), pc + 1, cyc + 1
        elif op == 0x60:                     # jz rel
            pc, cyc = pc + 2 + (sj(b[pc + 1]) if not A else 0), cyc + 2
        elif op in (0xC3, 0xD3):             # clr C / setb C
            C, pc, cyc = int(op == 0xD3), pc + 1, cyc + 1
        elif op == 0x50:                     # jnc rel
            pc, cyc = pc + 2 + (sj(b[pc + 1]) if not C else 0), cyc + 2
        elif op == 0x30:                     # jnb bit,rel
            r, m = bit(b[pc + 1])
            pc, cyc = pc + 3 + (sj(b[pc + 2]) if not sfr.get(r, 0) & m else 0), cyc + 2
        elif op == 0xC2:                     # clr bit
            r, m = bit(b[pc + 1])
            sfr[r], pc, cyc = sfr.get(r, 0) & ~m, pc + 2, cyc + 1
        elif 0x08 <= op <= 0x0F:             # inc Rn
            R[op & 7], pc, cyc = (R[op & 7] + 1) & 0xFF, pc + 1, cyc + 1
        elif op == 0xD5:                     # djnz direct,rel (ACC only)
            assert b[pc + 1] == 0xE0, "djnz on direct %02X" % b[pc + 1]
            A = (A - 1) & 0xFF
            pc, cyc = pc + 3 + (sj(b[pc + 2]) if A else 0), cyc + 2
        elif 0xD8 <= op <= 0xDF:             # djnz Rn,rel
            R[op & 7] = (R[op & 7] - 1) & 0xFF
            pc, cyc = pc + 2 + (sj(b[pc + 1]) if R[op & 7] else 0), cyc + 2
        else:
            raise AssertionError("opcode %02X at %04X not modelled" % (op, pc))
    raise AssertionError("no exit after %d steps" % limit)


def patch(src, data_pa, outer=DELAY_OUTER):
    p = profile(src)
    b = bytearray(src)
    for n, pa in ((DPHYS, data_pa), (MPHYS, SCRATCH_PA)):
        struct.pack_into(">I", b, p.table + 8 * n + 4, pa)
    b[p.fire:p.fire + 3] = bytes([0x02, p.stub >> 8, p.stub & 0xFF])     # ljmp stub
    for a, code, _, _, _ in stub(p, outer):
        b[a:a + len(code)] = code
    return bytes(b)


def check_input(src):
    assert len(src) == SIZE, hex(len(src))
    assert src[-4:] == b"\0" * 4, "encrypted SMC: give the decrypted blob"
    p = profile(src)
    table = b"".join(struct.pack(">II", *e) for e in TABLE_STOCK)
    assert src.count(table) == 1 and src.find(table) == p.table
    assert src.count(p.hook_stock) == 1 and src.find(p.hook_stock) == p.hook
    assert p.hook_stock[p.fire - p.hook:p.resume - p.hook] == bytes.fromhex("75F507")
    assert src[p.dispatch:p.dispatch + 3] == bytes([0x02, p.hook >> 8, p.hook & 0xFF])
    if p.sig:
        assert src[p.sig[0]:p.sig[0] + len(p.sig[1])] == p.sig[1]
    z0, z1 = p.zero
    assert src[z0 - 1] == 0x22 and src[z0:z1] == bytes(z1 - z0)
    assert src[z1:z1 + 4] != b"\0" * 4
    # No absolute ljmp/lcall/mov DPTR into the zero area (acall/ajmp: ida/w2_smc.py).
    absrefs = [i for i in range(len(src) - 2)
               if src[i] in (0x02, 0x12, 0x90) and z0 <= (src[i + 1] << 8 | src[i + 2]) < z1]
    assert not absrefs, absrefs
    return p, p.known[zlib.crc32(src[4:])]


def check_output(p, src, out, data_pa, outer):
    rows = stub(p, outer)
    end = rows[-1][0] + len(rows[-1][1])
    assert p.zero[0] <= p.stub and end <= p.zero[1]
    want = {p.table + 8 * DPHYS + 4 + i for i in range(4)} | {p.table + 8 * MPHYS + 4 + i for i in range(4)}
    want |= set(range(p.fire, p.fire + 3)) | set(range(p.stub, end))
    diff = {i for i in range(SIZE) if src[i] != out[i]}
    assert diff <= want, sorted(diff - want)
    assert out[-4:] == b"\0" * 4
    for pat in XEBUILD_PATTERNS:
        assert out.count(pat) == src.count(pat) and out.find(pat) == src.find(pat), pat.hex()
    assert out.count(XEBUILD_PATTERNS[0]) == (1 if p.pat1_at else 0)
    assert p.pat1_at is None or out.find(XEBUILD_PATTERNS[0]) == p.pat1_at
    assert out.find(XEBUILD_PATTERNS[1]) == p.table            # pat2: how xeBuild finds a Xenon JTAG SMC
    assert reset_limit(out) == reset_limit(src)
    assert struct.unpack_from(">I", out, p.table + 8 * DPHYS + 4)[0] == data_pa
    assert struct.unpack_from(">I", out, p.table + 8 * MPHYS + 4)[0] == SCRATCH_PA

    # The hook, interpreted: the same outcome as the stock hook, with the delay before the reply.
    for what, cmd, iram, sfr, end_at, f5 in p.runs:
        s_end, s_state, s_f5, s_cyc = run(p, src, cmd, iram, sfr)
        o_end, o_state, o_f5, o_cyc = run(p, out, cmd, iram, sfr)
        assert s_end == o_end == end_at, (what, s_end, o_end)
        assert s_state == o_state, (what, s_state, o_state)
        assert [v for v, _ in s_f5] == [v for v, _ in o_f5] == f5, (what, s_f5, o_f5)
    assert p.disarmed(dict(s_state[5]), dict(s_state[6]))     # the armed run (last) fires once, then disarms
    wait, stock_wait = o_cyc - o_f5[0][1], s_cyc - s_f5[0][1]
    # mov R0 1, outer x (clr 1 + 256 x djnz 2 + djnz 2), the restores 1 each, ljmp back 2
    assert wait - stock_wait == 515 * outer + 3 + len(p.restore), (wait, stock_wait)
    return wait, stock_wait


def main(src_path, out_dir):
    src = open(src_path, "rb").read()
    p, kind = check_input(src)
    os.makedirs(out_dir, exist_ok=True)
    names = ("smc_jtag2%s.bin" % p.suffix, "smc_jtag2%s_dry.bin" % p.suffix)
    for name, data_pa in zip(names, (DATA_PA, SCRATCH_PA)):
        out = patch(src, data_pa)
        assert patch(src, data_pa) == out                       # deterministic
        wait, stock_wait = check_output(p, src, out, data_pa, DELAY_OUTER)
        path = os.path.join(out_dir, name)
        with open(path, "wb") as f:
            f.write(out)
        print("%s: data PA %08X, spare PA %08X, sha256 %s" % (path, data_pa, SCRATCH_PA, hashlib.sha256(out).hexdigest()))
    full = patch(src, DATA_PA)
    dry = patch(src, SCRATCH_PA)
    d = [i for i in range(SIZE) if full[i] != dry[i]]
    dp = p.table + 8 * DPHYS + 4
    assert d and set(d) <= set(range(dp, dp + 4)), d                       # the data PA only
    print("input %s (%s, %s hook), crc32 %08x" % (src_path, kind, p.name, zlib.crc32(src[4:])))
    print("hook runs, stock = patched end state: %s" % ", ".join(r[0] for r in p.runs))
    print("DMA start to the hook's exit: %d machine cycles (stock %d)" % (wait, stock_wait))
    for a, code, mnem, ops, note in stub(p, DELAY_OUTER):
        print("  %04X  %-10s %-5s %-14s ; %s" % (a, code.hex(" "), mnem, ",".join("%X" % o for o in ops), note))


if __name__ == "__main__":
    a = sys.argv[1:]
    main(a[0] if a else os.path.join(ROOT, "SMC_blobs", "SMCfzj.bin"),
         a[1] if len(a) > 1 else os.path.join(ROOT, "jtag2", "out"))
