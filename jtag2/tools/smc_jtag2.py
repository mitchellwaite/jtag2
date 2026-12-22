"""W2: patch a decrypted JTAG SMC (`SMCfzj` or `SMCaud`) for JTAG2.

Two changes to the stock JTAG hack (PLAN.md §1 and §4.1):

1. DMA targets, table entries 7 and 8 (the nine writes that `code_2F01` runs
   at arming, from DPTR 0x2EB9):
   - SFCX_DPHYSADDR: data PA 0x00130360 -> 0x00873E00, the Phase1 stack page.
     That's FullChain's README value, measured on hardware by W1.9 on
     2026-12-22.
   - SFCX_MPHYSADDR: spare PA 0x00002080 -> 0x04018000, FullChain README's
     "scratch". That this page is free at boot is inferred.
   - The dry-fire variant (H1) sends the data to 0x04018000 too. It differs
     from the full SMC in those 4 bytes only.
2. The reply waits for the DMA. In the hook, `mov 0xF5,#7` at 0x2D81 (start
   the DMA; that SFR 0xF5 is the SFCX command register is inferred) becomes
   `ljmp 0x2F10`. The stub there, in the zero area after `code_2F01`'s `ret`:
   - does the `mov`;
   - busy-waits;
   - restores R0 = 0xBA and A = 4, the values they must hold on this path
     (`cjne A,#4` at 0x2D73, `mov R0,#0xBA` at 0x2D7C);
   - jumps back to 0x2D84 (`mov @R0,#0`, then the stock reply at 0x08C5).
   It uses no stack, and leaves the carry flag and the other registers alone.

The delay is DELAY_OUTER x 515 machine cycles; with the default, about 132k
cycles. The SMC clock is unknown. A standard 8051 at 12 clocks per cycle and
12 MHz would take about 132 ms; a single-cycle core at 48 MHz about 2.7 ms.
Either is more than FullChain's 1 ms. Erring long is safe on the kernel side:
`HalSendSMCMessage` waits with no timeout (W1.2).

Checks:
- The input is plaintext (last word 0), with a CRC from reBuild's
  known-modified table (`xeBuild-reBuild/src/smc.c:39-40`).
- The table, the hook and the zero area hold their expected bytes, found
  exactly once (the zero area just once by position). No absolute
  ljmp/lcall/mov DPTR points into it.
- Only the expected bytes change. xeBuild still sees a JTAG SMC: `pat1`
  (78 BA B6) and `pat2` (the table's first address) are intact. Its
  reset-limit, no-eject and no-blink patterns match where they did before.
- A small 8051 interpreter runs the hook from 0x2D73 in the original and
  the patched blob, armed, unarmed and for another command. The patched
  blob behaves the same, except that the reply waits.
- The IDA side (an independent decoder for the stub) is `ida/w2_smc.py`.

usage: python smc_jtag2.py [SMCfzj.bin] [out_dir]
  writes smc_jtag2.bin (H2 onwards) and smc_jtag2_dry.bin (H1)
"""

import hashlib
import os
import struct
import sys
import zlib

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))

SIZE = 0x3000
KNOWN = {0xC507F5BA: "ARGON_DATA JTAG", 0x260EED31: "AUD_CLAMP JTAG"}  # smc.c:39-40, crc32 of smc[4:]

TABLE = 0x2EB9          # code_2F01: mov R6,#9; mov DPTR,#0x2EB9 (SMCaud.bin.asm); PLAN.md §1 table
TABLE_STOCK = [         # (address|3, value), PLAN.md §1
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

DISPATCH = 0x0859       # code_859: ljmp code_2D73 (SMCaud.bin.asm)
HOOK = 0x2D73           # cjne A,#4 ... the JTAG hook chunk of code_83E
HOOK_STOCK = bytes.fromhex(
    "B40403"    # 2D73 cjne A,#4,2D79
    "022D7C"    # 2D76 ljmp 2D7C
    "02085E"    # 2D79 ljmp 085E (the other commands)
    "78BA"      # 2D7C mov  R0,#0xBA     (the arm flag; xeBuild pat1 starts here)
    "B6AA03"    # 2D7E cjne @R0,#0xAA,2D84
    "75F507"    # 2D81 mov  0xF5,#7      (start the DMA, inferred)
    "7600"      # 2D84 mov  @R0,#0
    "0208C5")   # 2D86 ljmp 08C5 (the stock RTC reply)
FIRE, RESUME, REPLY, OTHER = 0x2D81, 0x2D84, 0x2D86, 0x2D79
ARM_FLAG, ARMED = 0xBA, 0xAA

ZERO = (0x2F0B, 0x2FF8)  # after code_2F01's ret (0x2F0A) up to the tail word (e1 56 21 3a)
STUB = 0x2F10            # PLAN.md §4.1
DELAY_OUTER = 256        # 1..256; 256 is encoded as 0. Calibrate here.

# xeBuild's SMC patterns (xeBuild-reBuild/src/smc.c: smcCheck pat1/pat2, smcPatch no-eject/no-blink)
XEBUILD_PATTERNS = [bytes.fromhex(h) for h in ("78bab6", "d000001b", "22b390a2", "92cfa2e422cea2e0")]


def reset_limit(b):
    """smc.c smcFindResetLimit: the first 05 ?? E5 ?? B4 05."""
    for i in range(4, len(b) - 6):
        if b[i] == 0x05 and b[i + 2] == 0xE5 and b[i + 4] == 0xB4 and b[i + 5] == 0x05:
            return i
    return 0


def stub(outer):
    """The stub as (address, bytes, mnemonic, operand values, comment)."""
    assert 1 <= outer <= 256
    a = STUB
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
    emit([0x78, ARM_FLAG], "mov", [0, ARM_FLAG], "restore R0 (0x2D7C)")
    emit([0x74, 0x04], "mov", [0xE0, 4], "restore A: command 4 (0x2D73)")
    emit([0x02, RESUME >> 8, RESUME & 0xFF], "ljmp", [RESUME], "back to mov @R0,#0")
    return rows


def run(b, a_in, flag, limit=10 ** 6):
    """Interpret the hook from 0x2D73 until it reaches the reply or the other commands.

    Returns (end pc, A, R0, flag, F5 writes as (value, cycle), cycles). Only the
    opcodes this path uses are modelled; anything else is an error.
    """
    pc, A, R = HOOK, a_in, [0x55] * 8
    iram = {ARM_FLAG: flag}
    f5, cyc = [], 0

    def sj(off):
        return off - 0x100 if off & 0x80 else off

    for _ in range(limit):
        if pc in (REPLY, OTHER):
            assert R[1:] == [0x55] * 7, "R1-R7 touched"
            return pc, A, R[0], iram[ARM_FLAG], f5, cyc
        op = b[pc]
        if op == 0xB4:                       # cjne A,#imm,rel
            pc, cyc = pc + 3 + (sj(b[pc + 2]) if A != b[pc + 1] else 0), cyc + 2
        elif op in (0xB6, 0xB7):             # cjne @Ri,#imm,rel
            v = iram.get(R[op & 1], 0)
            pc, cyc = pc + 3 + (sj(b[pc + 2]) if v != b[pc + 1] else 0), cyc + 2
        elif op == 0x02:                     # ljmp addr16
            pc, cyc = b[pc + 1] << 8 | b[pc + 2], cyc + 2
        elif 0x78 <= op <= 0x7F:             # mov Rn,#imm
            R[op & 7], pc, cyc = b[pc + 1], pc + 2, cyc + 1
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
        elif op == 0xE4:                     # clr A
            A, pc, cyc = 0, pc + 1, cyc + 1
        elif op == 0x74:                     # mov A,#imm
            A, pc, cyc = b[pc + 1], pc + 2, cyc + 1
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
    b = bytearray(src)
    for n, pa in ((DPHYS, data_pa), (MPHYS, SCRATCH_PA)):
        struct.pack_into(">I", b, TABLE + 8 * n + 4, pa)
    b[FIRE:FIRE + 3] = bytes([0x02, STUB >> 8, STUB & 0xFF])     # ljmp STUB
    for a, code, _, _, _ in stub(outer):
        b[a:a + len(code)] = code
    return bytes(b)


def check_input(src):
    assert len(src) == SIZE, hex(len(src))
    assert src[-4:] == b"\0" * 4, "encrypted SMC: give the decrypted blob"
    crc = zlib.crc32(src[4:])
    assert crc in KNOWN, "SMC crc %08x isn't a known JTAG SMC" % crc
    table = b"".join(struct.pack(">II", *e) for e in TABLE_STOCK)
    assert src.count(table) == 1 and src.find(table) == TABLE
    assert src.count(HOOK_STOCK) == 1 and src.find(HOOK_STOCK) == HOOK
    assert src[DISPATCH:DISPATCH + 3] == bytes([0x02, HOOK >> 8, HOOK & 0xFF])
    assert src[ZERO[0] - 1] == 0x22 and src[ZERO[0]:ZERO[1]] == bytes(ZERO[1] - ZERO[0])
    assert src[ZERO[1]:ZERO[1] + 4] != b"\0" * 4
    # No absolute ljmp/lcall/mov DPTR into the zero area (acall/ajmp: ida/w2_smc.py).
    absrefs = [i for i in range(len(src) - 2)
               if src[i] in (0x02, 0x12, 0x90) and ZERO[0] <= (src[i + 1] << 8 | src[i + 2]) < ZERO[1]]
    assert not absrefs, absrefs
    return KNOWN[crc]


def check_output(src, out, data_pa, outer):
    rows = stub(outer)
    end = rows[-1][0] + len(rows[-1][1])
    assert ZERO[0] <= STUB and end <= ZERO[1]
    want = {TABLE + 8 * DPHYS + 4 + i for i in range(4)} | {TABLE + 8 * MPHYS + 4 + i for i in range(4)}
    want |= set(range(FIRE, FIRE + 3)) | set(range(STUB, end))
    diff = {i for i in range(SIZE) if src[i] != out[i]}
    assert diff <= want, sorted(diff - want)
    assert out[-4:] == b"\0" * 4
    for p in XEBUILD_PATTERNS:
        assert out.count(p) == src.count(p) and out.find(p) == src.find(p), p.hex()
    assert out.count(XEBUILD_PATTERNS[0]) == 1 and out.find(XEBUILD_PATTERNS[0]) == 0x2D7C
    assert reset_limit(out) == reset_limit(src)
    assert struct.unpack_from(">I", out, TABLE + 8 * DPHYS + 4)[0] == data_pa
    assert struct.unpack_from(">I", out, TABLE + 8 * MPHYS + 4)[0] == SCRATCH_PA

    # The hook, interpreted: same outcome as the stock hook, with the delay before the reply.
    for b in (src, out):
        assert run(b, 5, ARMED)[:5] == (OTHER, 5, 0x55, ARMED, [])            # other command: untouched
        pc, a, r0, flag, f5, _ = run(b, 4, 0x00)                               # unarmed: no DMA
        assert (pc, a, r0, flag, f5) == (REPLY, 4, ARM_FLAG, 0, [])
    s_pc, s_a, s_r0, s_flag, s_f5, s_cyc = run(src, 4, ARMED)
    o_pc, o_a, o_r0, o_flag, o_f5, o_cyc = run(out, 4, ARMED)
    assert (s_pc, s_a, s_r0, s_flag) == (o_pc, o_a, o_r0, o_flag) == (REPLY, 4, ARM_FLAG, 0)
    assert [v for v, _ in s_f5] == [v for v, _ in o_f5] == [7]               # one DMA start
    wait = o_cyc - o_f5[0][1]
    # mov F5 2, mov R0 1, outer x (clr 1 + 256 x djnz 2 + djnz 2), mov R0 1, mov A 1, ljmp 2, mov @R0 1
    assert wait == 515 * outer + 8, wait
    return wait, s_cyc - s_f5[0][1]


def main(src_path, out_dir):
    src = open(src_path, "rb").read()
    kind = check_input(src)
    os.makedirs(out_dir, exist_ok=True)
    for name, data_pa in (("smc_jtag2.bin", DATA_PA), ("smc_jtag2_dry.bin", SCRATCH_PA)):
        out = patch(src, data_pa)
        assert patch(src, data_pa) == out                       # deterministic
        wait, stock_wait = check_output(src, out, data_pa, DELAY_OUTER)
        path = os.path.join(out_dir, name)
        with open(path, "wb") as f:
            f.write(out)
        print("%s: data PA %08X, spare PA %08X, sha256 %s" % (path, data_pa, SCRATCH_PA, hashlib.sha256(out).hexdigest()))
    full = patch(src, DATA_PA)
    dry = patch(src, SCRATCH_PA)
    d = [i for i in range(SIZE) if full[i] != dry[i]]
    assert d and set(d) <= set(range(TABLE + 8 * DPHYS + 4, TABLE + 8 * DPHYS + 8)), d   # the data PA only
    print("input %s (%s), crc32 %08x" % (src_path, kind, zlib.crc32(src[4:])))
    print("DMA start to the hook's exit: %d machine cycles (stock %d)" % (wait, stock_wait))
    for a, code, mnem, ops, note in stub(DELAY_OUTER):
        print("  %04X  %-10s %-5s %-14s ; %s" % (a, code.hex(" "), mnem, ",".join("%X" % o for o in ops), note))


if __name__ == "__main__":
    a = sys.argv[1:]
    main(a[0] if a else os.path.join(ROOT, "SMC_blobs", "SMCfzj.bin"),
         a[1] if len(a) > 1 else os.path.join(ROOT, "jtag2", "out"))
