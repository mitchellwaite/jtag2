"""Pre-flash check of an xeBuild classic JTAG image (16 MB Falcon, small block).
First used for the W1.9 probe image; prints offsets, versions, flags and
hashes only, never key, KV or pairing bytes.

- Layout (PLAN.md section 2): the flash header, every bootloader's offset,
  magic, build and size, and freeboot, patches, fuses and XeLL in place.
- Patch area (NAND 0x91000): sets 1-3 equal the stock file, set 4 is the
  stock set 4 plus the addon's entries, ended by xeBuild's FFFFFFFF and the
  added byte count (build.c appendAddonPatches). Sets 2-4 fit freeboot's 0x1000 slots.
- Against a build of the same inputs without the addon (both -norandom, run
  back to back): only the raw pages holding the patch area differ, and their
  ECC is right (FullChain nand.calculate_ecc). -norandom still stamps crl.bin,
  dae.bin, secdata.bin and the FS table with the build time, so builds made
  at different times also differ there.
- Against the known-good image: same payload, SMC and virtual fuses.
- CF slot 0 (the JTAG CF): slot byte 0x21B and word 0x21C are 0, so the
  zero-paired CD 5770 gives 0xD000 (w1_zeropair.cd5770_slot). CF slot 1 (the
  paired CF): the pairing and LDV equal the known-good image's.

usage: python image_check.py <image> <base image> <known-good image> <addon.bin> <1BL key file>
"""

import hashlib
import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "third_party" / "Xbox360FullChain"))
sys.path.insert(0, str(Path(__file__).resolve().parent / "ida"))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import nand  # noqa: E402  (FullChain)
from jtag2pa import SLOT, PATCHES_END, addon_entries  # noqa: E402
from su_extract import hmac16, key1bl, rc4  # noqa: E402
from w1_patchset4 import parse_sets  # noqa: E402
from w1_zeropair import be16, be32, cd5770_slot  # noqa: E402

P = nand.RAW_PAGE_SIZE
SYSTEM_END = 0xE4000          # end of the bootloader area (log: CD 8453 ends at 0xE3B20)
PATCHES = (0x91000, 0x95000)  # FS_PATCHBIN .. FS_FUSESBIN (XeBuild/reboot_core/main.c:381)
LAYOUT = [  # (offset, magic, build, size), from PLAN.md section 2 and the xeBuild log
    (0x8000, b"CB", 5770, 0x8E40), (0x10E40, b"CD", 5770, 0x56C0), (0x16500, b"CE", 1888, None),
    (0x70000, b"CF", 4532, 0x44C0), (0x744C0, b"CG", 4532, None),
    (0x80000, b"CF", 17559, 0x4560), (0x84560, b"CG", 17559, None),
    (0xD5060, b"CB", 5771, 0x9340), (0xDE3A0, b"CD", 8453, 0x5780)]
STOCK = ROOT / "xebuild_folder" / "17559" / "bin" / "patches_falcon.bin"


def load(path):
    raw = Path(path).read_bytes()
    assert len(raw) == 0x1080000 and nand.pages_per_block(raw) == 32, path
    for blk in range(0, SYSTEM_END // 0x4000 + 1):
        assert not nand._block_is_bad(raw, blk * 32, 32), "%s: bad block %#x in the system area" % (path, blk)
    data = b"".join(raw[i:i + 0x200] for i in range(0, len(raw), P))
    return raw, data


def cf_plain(data, off, k):
    """The CF at off, decrypted as cfDecrypt does (su_extract.decrypt)."""
    size = be32(data, off + 0xC)
    cf = bytearray(data[off:off + size])
    cf[0x30:] = rc4(hmac16(k, bytes(cf[0x20:0x30])), cf[0x30:])
    assert not any(cf[496:528]), "CF decrypt check (bootloaders.c:237)"
    return bytes(cf)


def main(image, base, known, addon_path, keyfile):
    raw, data = load(image)
    base_raw, _ = load(base)
    _, kdata = load(known)
    k = key1bl(keyfile)
    assert k is not None, "1BL key missing or bad"
    addon = Path(addon_path).read_bytes()

    # layout
    assert data[0:2] == b"\xff\x4f" and be32(data, 8) == 0x8000 and be32(data, 0xC) == 0x70000
    for off, magic, build, size in LAYOUT:
        assert data[off:off + 2] == magic and be16(data, off + 2) == build, hex(off)
        assert size is None or be32(data, off + 0xC) == size, hex(off)
    for off, magic, build, size in LAYOUT:   # no overlaps; a CG's tail overflows into sysupdate.xexp1/2
        if magic == b"CG":
            continue
        nxt = off + ((be32(data, off + 0xC) + 0xF) & ~0xF)
        later = [o for o, *_ in LAYOUT if o > off]
        assert not later or nxt <= later[0], hex(off)
    print("layout: flash header, CB/CD/CE 5770/5770/1888 at 0x8000, CF/CG 4532 at 0x70000,"
          " CF/CG 17559 at 0x80000, CB/CD 5771/8453 at 0xD5060: OK")

    # patch area
    area = data[PATCHES[0]:PATCHES[1]]
    stock = STOCK.read_bytes()
    w = struct.unpack(">%dI" % (len(area) // 4), area)
    i, t = 0, 0
    while t < 4:
        if w[i] == PATCHES_END:
            t, i = t + 1, i + 1
        else:
            i += 2 + w[i + 1]
    sets, ref = parse_sets(area[:4 * i]), parse_sets(stock)
    assert w[i - 1] == PATCHES_END and w[i] == len(addon), hex(w[i])   # set 4's end is xeBuild's FFFFFFFF, then the count
    ours = []
    a = struct.unpack(">%dI" % (len(addon) // 4), addon)
    j = 0
    while j < len(a):
        ours.append((a[j], list(a[j + 2:j + 2 + a[j + 1]])))
        j += 2 + a[j + 1]
    assert len(ours) == len(addon_entries(addon))
    assert sets[:3] == ref[:3] and sets[3] == ref[3] + ours
    slots = [sum(8 + 4 * len(x) for _, x in s) + 4 for s in sets[1:]]
    assert max(slots) <= SLOT, slots
    assert data.count(addon[8:]) == 1
    print("patches: sets 1-3 stock, set 4 stock + %d addon entr%s, tail FFFFFFFF %#x; slots %s of %#x: OK"
          % (len(ours), "y" if len(ours) == 1 else "ies", w[i], ", ".join("%#x" % s for s in slots), SLOT))

    # only the patch area differs from the no-addon build
    diff = [p for p in range(len(raw) // P) if raw[p * P:(p + 1) * P] != base_raw[p * P:(p + 1) * P]]
    lo, hi = PATCHES[0] // 0x200, (PATCHES[0] + 4 * (i + 1) + 0x1FF) // 0x200
    assert diff and all(lo <= p < hi for p in diff), [hex(p) for p in diff]
    assert all(nand.calculate_ecc(raw[p * P:(p + 1) * P]) == raw[(p + 1) * P - 4:(p + 1) * P] for p in diff)
    print("against the no-addon build: %d raw pages differ, all in the patch area (NAND %#x..%#x), ECC OK"
          % (len(diff), diff[0] * 0x200, (diff[-1] + 1) * 0x200))

    # same payload, SMC and virtual fuses as the known-good image
    same = {n: data[s:e] == kdata[s:e] for n, (s, e) in
            {"payload": (0x200, 0x400), "SMC": (0x1000, 0x4000), "fuses": (0x95000, 0x95060)}.items()}
    assert all(same.values()), same
    print("against the known-good image: payload, SMC and virtual fuses identical")

    # CF slots
    jcf = cf_plain(data, 0x70000, k)
    assert jcf[0x21B] == 0 and be32(jcf, 0x21C) == 0 and be16(jcf, 6) & 0x4000
    assert cd5770_slot(jcf, 0, 0) == 0xD000
    pcf, kcf = cf_plain(data, 0x80000, k), cf_plain(kdata, 0x80000, k)
    assert pcf[0x21C:0x220] == kcf[0x21C:0x220] and any(pcf[0x21C:0x21F])
    print("CF slot 0 (JTAG CF 4532): slot byte 0, pairing/LDV word 0, CD 5770 gives 0xD000")
    print("CF slot 1 (CF 17559): LDV %d, pairing and LDV equal the known-good image's (build %d)"
          % (pcf[0x21F], be16(kdata, 0x80002)))
    print("image sha256 %s" % hashlib.sha256(raw).hexdigest())


if __name__ == "__main__":
    main(*sys.argv[1:6])
