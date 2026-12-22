"""W1.9 probe addon `jtag2pa.bin`, for `-a jtag2pa` on today's classic JTAG image.

The addon is one patch-set-4 entry. It replaces the start of the second
chain's (patched 17559) `HalQueryRealTimeClock` with a probe that never
returns. The first call comes from `Phase1Initialization` (0x80061124), after
POST 0x6A and before `XeKeysLockSystemUpdate`. From then on the probe posts
through `HvxPostOutput`, forever:

  A0 A1 A2 A3, each followed by a byte of the Phase1 stack page VA (entry r1 - 0xA0)
  B0 B1 B2 B3, each followed by a byte of its PA (MmGetPhysicalAddress)
  C0 C1 C2 C3, each followed by a byte of the return address

Bytes go high first. Each marker shows for 1 s and each byte for 2 s, so one
cycle takes 36 s. FullChain's values (dma.py stack page 0x3A074000, README
PA 0x00873E00) give A: 3A 07 4E 00, B: 00 87 3E 00. C: 80 06 11 28 means the
caller was `Phase1Initialization`. Measured on hardware 2026-12-22: exactly
these (STATUS.md, hardware log).

Checks: the code is disassembled with capstone and compared with its
listing, then executed by a small interpreter for two cycles. xeBuild's
addon append (`build.c` `appendAddonPatches`, 905-962) is modelled on the
stock `patches_falcon.bin` with every stock addon. The IDB side (addresses,
the original bytes, the callees) is `ida/w1_probe.py`.

usage: python jtag2pa.py [bin_dir] [out.bin]
  bin_dir: an xeBuild 17559 bin folder (default xebuild_folder/17559/bin)
"""

import glob
import hashlib
import os
import struct
import sys

import capstone

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "ida"))
from w1_patchset4 import parse_sets  # noqa: E402

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))

# 17559 kernel, checked against the IDB by ida/w1_probe.py
HQRTC = 0x800695D8      # HalQueryRealTimeClock, 0xC0 bytes (to 0x80069698)
HQRTC_SIZE = 0xC0
RTC_RET = 0x80061128    # return address of Phase1Initialization's bl at 0x80061124
POST = 0x80061000       # HvxPostOutput: li r0,0xD ; sc  -> HvpPostOutput, r3 << 56 to the POST register
STALL = 0x80073484      # KeStallExecutionProcessor(us): spins us * 50 timebase ticks
MMPA = 0x80080048       # MmGetPhysicalAddress(va) -> pa
PAGE_DELTA = 0xA0       # page VA = entry r1 - 0xA0 (W1.2, ida/w1_frames.py)

SET4_VA = 0x80000000    # set-4 offset = kernel VA - 0x80000000 (ida/w1_patchset4.py)
PATCHES_MAX = 0x4000    # xeBuild-reBuild/src/build.c:32
PATCHES_END = 0xFFFFFFFF
SLOT = 0x1000           # freeboot copies sets 2-4 to 0x01000000 + n*0x1000; fuses go to 0x01003000 after
                        # (XeBuild/reboot_core/main.c:51-55, patchEngine 229-262)
NOT_ADDONS = ("nandboot.bin",)  # xedk boot code, not a patch list (build.c:1702)


# PowerPC encodings (Power ISA; each word is also checked by capstone below)
def d_form(op, rt, ra, imm):
    return (op << 26) | (rt << 21) | (ra << 16) | (imm & 0xFFFF)


def addi(rt, ra, simm): return d_form(14, rt, ra, simm)
def li(rt, simm): return d_form(14, rt, 0, simm)
def lis(rt, simm): return d_form(15, rt, 0, simm)
def ori(ra, rs, uimm): return d_form(24, rs, ra, uimm)
def cmplwi(cr, ra, uimm): return (10 << 26) | (cr << 23) | (ra << 16) | uimm
def mr(ra, rs): return (31 << 26) | (rs << 21) | (ra << 16) | (rs << 11) | (444 << 1)
def mflr(rt): return 0x7C0802A6 | (rt << 21)
def rlwinm(ra, rs, sh, mb, me): return (21 << 26) | (rs << 21) | (ra << 16) | (sh << 11) | (mb << 6) | (me << 1)


def b(pc, to, link=False):
    d = to - pc
    assert -0x2000000 <= d < 0x2000000 and d % 4 == 0
    return (18 << 26) | (d & 0x03FFFFFC) | int(link)


def blt(pc, to, cr):
    d = to - pc
    assert -0x8000 <= d < 0x8000 and d % 4 == 0
    return (16 << 26) | (12 << 21) | ((4 * cr) << 16) | (d & 0xFFFC)


def probe():
    """(words, listing): the probe at HQRTC. State lives in r27-r31, which the callees save."""
    lines = []

    def emit(word, text):
        lines.append((word, text))

    def pc():
        return HQRTC + 4 * len(lines)

    emit(mflr(31), "mflr r31")                                  # return address
    emit(addi(29, 1, -PAGE_DELTA), "addi r29, r1, -0xa0")       # page VA
    emit(mr(3, 29), "mr r3, r29")
    emit(b(pc(), MMPA, True), "bl 0x%x" % MMPA)
    emit(mr(30, 3), "mr r30, r3")                               # page PA
    emit(li(28, 0xA0), "li r28, 0xa0")                          # first marker
    group = pc()
    emit(mr(27, 29), "mr r27, r29")                             # this group's value
    post = pc()
    emit(mr(3, 28), "mr r3, r28")
    emit(b(pc(), POST, True), "bl 0x%x" % POST)                 # marker
    emit(lis(3, 1000000 >> 16), "lis r3, 0xf")
    emit(ori(3, 3, 1000000 & 0xFFFF), "ori r3, r3, 0x4240")     # 1 s
    emit(b(pc(), STALL, True), "bl 0x%x" % STALL)
    emit(rlwinm(3, 27, 8, 24, 31), "srwi r3, r27, 0x18")        # top byte
    emit(b(pc(), POST, True), "bl 0x%x" % POST)                 # byte
    emit(lis(3, 2000000 >> 16), "lis r3, 0x1e")
    emit(ori(3, 3, 2000000 & 0xFFFF), "ori r3, r3, 0x8480")     # 2 s
    emit(b(pc(), STALL, True), "bl 0x%x" % STALL)
    emit(rlwinm(27, 27, 8, 0, 31), "rotlwi r27, r27, 8")        # next byte up
    emit(addi(28, 28, 1), "addi r28, r28, 1")
    emit(rlwinm(0, 28, 0, 28, 31), "clrlwi r0, r28, 0x1c")
    emit(cmplwi(6, 0, 4), "cmplwi cr6, r0, 4")
    emit(blt(pc(), post, 6), "blt cr6, 0x%x" % post)
    emit(addi(28, 28, 0x0C), "addi r28, r28, 0xc")              # A4 -> B0, B4 -> C0, C4 -> D0
    emit(mr(0, 29), "mr r0, r29")                               # rotate VA, PA, return address
    emit(mr(29, 30), "mr r29, r30")
    emit(mr(30, 31), "mr r30, r31")
    emit(mr(31, 0), "mr r31, r0")
    emit(cmplwi(6, 28, 0xD0), "cmplwi cr6, r28, 0xd0")
    emit(blt(pc(), group, 6), "blt cr6, 0x%x" % group)
    emit(li(28, 0xA0), "li r28, 0xa0")
    emit(b(pc(), group), "b 0x%x" % group)
    return [w for w, _ in lines], [t for _, t in lines]


def check_listing(words, listing):
    md = capstone.Cs(capstone.CS_ARCH_PPC, capstone.CS_MODE_32 | capstone.CS_MODE_BIG_ENDIAN)
    code = struct.pack(">%dI" % len(words), *words)
    got = ["%s %s" % (i.mnemonic, i.op_str) for i in md.disasm(code, HQRTC)]
    assert len(got) == len(words), "capstone stopped at word %d" % len(got)
    for a, (g, want) in enumerate(zip(got, listing)):
        assert g == want, "%X: %r != %r" % (HQRTC + 4 * a, g, want)


def simulate(words, va, pa, n_posts):
    """Execute the probe's words (only the forms probe() emits), with r1 = va + 0xA0
    and LR = RTC_RET. Calls are modelled; each one scrambles r0 and r3-r12 so
    that nothing volatile survives a call. Returns [(post value, stall after it)]."""
    M = 0xFFFFFFFF
    r = [0x5A5A0000 + i for i in range(32)]
    r[1], lr, cr6, pc = va + PAGE_DELTA, RTC_RET, None, HQRTC
    posts = []

    def call(to):
        if to == MMPA:
            assert r[3] & M == va
            res = pa
        elif to == POST:
            posts.append([r[3] & 0xFF, None])
            res = 0
        else:
            assert to == STALL and posts and posts[-1][1] is None
            posts[-1][1] = r[3] & M
            res = 0
        for i in [0] + list(range(4, 13)):
            r[i] = 0xBAD00000 + i
        r[3] = res

    while len(posts) < n_posts or posts[-1][1] is None:
        w = words[(pc - HQRTC) // 4]
        op, rt, ra = w >> 26, (w >> 21) & 31, (w >> 16) & 31
        simm = (w & 0xFFFF) - ((w & 0x8000) << 1)
        nxt = pc + 4
        if w & ~(31 << 21) == 0x7C0802A6:
            r[rt] = lr
        elif op == 31 and (w >> 1) & 0x3FF == 444:
            r[ra] = r[rt] | r[(w >> 11) & 31]
        elif op == 14:
            r[rt] = ((r[ra] if ra else 0) + simm) & M
        elif op == 15:
            assert ra == 0
            r[rt] = (simm << 16) & M
        elif op == 24:
            r[ra] = r[rt] | (w & 0xFFFF)
        elif op == 21:
            sh, mb, me = (w >> 11) & 31, (w >> 6) & 31, (w >> 1) & 31
            v = r[rt] & M
            v = ((v << sh) | (v >> (32 - sh))) & M if sh else v
            mask = sum(1 << (31 - i) for i in range(mb, me + 1))
            r[ra] = v & mask
        elif op == 10:
            assert rt == 6 << 2
            cr6 = (r[ra] & M) < (w & 0xFFFF)
        elif op == 16:
            assert rt == 12 and ra == 4 * 6 and cr6 is not None
            if cr6:
                nxt = pc + simm
        elif op == 18:
            d = w & 0x03FFFFFC
            to = pc + d - ((d & 0x02000000) << 1)
            if w & 1:
                lr = pc + 4
                call(to)
            else:
                nxt = to
        else:
            raise AssertionError("unmodelled word %08X at %X" % (w, pc))
        assert HQRTC <= nxt < HQRTC + 4 * len(words)
        pc = nxt
    return [tuple(p) for p in posts[:n_posts]]


def expected(va, pa):
    seq = []
    for m, v in ((0xA0, va), (0xB0, pa), (0xC0, RTC_RET)):
        for k in range(4):
            seq += [(m + k, 1000000), ((v >> (24 - 8 * k)) & 0xFF, 2000000)]
    return seq


def addon_entries(data):
    """Entries of an addon file: {offset, count, words} ..., an optional final FFFFFFFF."""
    assert len(data) % 4 == 0
    w = list(struct.unpack(">%dI" % (len(data) // 4), data))
    if w and w[-1] == PATCHES_END:
        w = w[:-1]
    out, i = [], 0
    while i < len(w):
        off, n = w[i], w[i + 1]
        assert n and i + 2 + n <= len(w)
        out.append((off, off + 4 * n))
        i += 2 + n
    return out


def append_addons(stock, addons):
    """build.c appendAddonPatches: drop the last word, append each addon minus one
    trailing FFFFFFFF, then FFFFFFFF and the added byte count."""
    assert struct.unpack(">I", stock[-4:])[0] == PATCHES_END
    buf, added = stock[:-4], 0
    for a in addons:
        assert len(a) % 4 == 0
        if struct.unpack(">I", a[-4:])[0] == PATCHES_END:
            a = a[:-4]
        assert len(buf) + len(a) <= PATCHES_MAX
        buf += a
        added += len(a)
    buf += struct.pack(">II", PATCHES_END, added)
    assert len(buf) <= PATCHES_MAX
    return buf


def main(bin_dir, out_path):
    words, listing = probe()
    assert 4 * len(words) <= HQRTC_SIZE
    assert words[-1] != PATCHES_END
    check_listing(words, listing)
    for va, pa in ((0x3A074E00, 0x00873E00), (0x89ABCDE0, 0x01F2E3D4)):   # measured values; all bytes distinct
        assert simulate(words, va, pa, 48) == expected(va, pa) * 2, (hex(va), hex(pa))   # two cycles: the wrap
    seq = [v for v, _ in expected(0x3A074E00, 0x00873E00)]
    addon = struct.pack(">II", HQRTC - SET4_VA, len(words)) + struct.pack(">%dI" % len(words), *words)
    ours = (HQRTC - SET4_VA, HQRTC - SET4_VA + 4 * len(words))

    # No stock set-4 entry or stock addon touches the probe's words.
    stock = open(os.path.join(bin_dir, "patches_falcon.bin"), "rb").read()
    sets = parse_sets(stock)
    others = {}
    for f in sorted(glob.glob(os.path.join(bin_dir, "*.bin"))):
        name = os.path.basename(f)
        if name.startswith(("patches_", "xl_")) or name in NOT_ADDONS:
            continue
        others[name] = open(f, "rb").read()
    ranges = [(o, o + 4 * len(w), "patches_falcon.bin") for o, w in sets[3]]
    ranges += [(s, e, n) for n, d in others.items() for s, e in addon_entries(d)]
    hits = [n for s, e, n in ranges if s < ours[1] and ours[0] < e]
    assert not hits, hits

    # With every stock addon before it, the probe is still the last entry of set 4.
    built = append_addons(stock, list(others.values()) + [addon])
    sets2 = parse_sets(built[:-4])
    assert sets2[:3] == sets[:3] and sets2[3][-1] == (ours[0], words)
    slots = [sum(8 + 4 * len(w) for _, w in s) + 4 for s in sets2[1:]]   # entries + terminator
    assert max(slots) <= SLOT, slots

    with open(out_path, "wb") as f:
        f.write(addon)
    print("%s: %d bytes, sha256 %s" % (out_path, len(addon), hashlib.sha256(addon).hexdigest()))
    print("set-4 entry %06X, %d words (0x%X of 0x%X); patches with all %d stock addons: 0x%X of 0x%X"
          % (ours[0], len(words), 4 * len(words), HQRTC_SIZE, len(others), len(built), PATCHES_MAX))
    print("freeboot slots for sets 2-4: %s of 0x%X each" % (", ".join("0x%X" % s for s in slots), SLOT))
    print("one cycle: " + " ".join("%02X" % v for v in seq) + "  (measured VA/PA)")


if __name__ == "__main__":
    a = sys.argv[1:]
    main(a[0] if a else os.path.join(ROOT, "xebuild_folder", "17559", "bin"),
         a[1] if len(a) > 1 else os.path.join(ROOT, "jtag2", "out", "jtag2pa.bin"))
