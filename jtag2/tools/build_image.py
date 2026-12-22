"""W4: build a JTAG2 image with xeBuild in `work/xebuild`, using the probe build's recipe.

- Version folder `work/xebuild/17559j2`: a fresh copy of `work/xebuild/17559`
  on each run (`-f` only sets the folder; the version comes from the ini's
  [version], `mode_build.c:426`). Changes:
  - `_jtag.ini` [falconbl] lines 4-5 (the JTAG CF/CG) become lines 8-9's
    `cf_17559.bin`/`cg_17559.bin`, so both CF slots hold 17559;
  - the folder itself gets `jtag2/out/cf_17559.bin` and `cg_17559.bin`. The
    JTAG CF/CG come from files (`build.c:1805-1817`), looked up in the `-f`
    folder and then `common/` (`loadInputFile`, `build.c:745-751, 859`).
  - `bin/` gets the variant's `payload.bin` and `jtag2.bin` from
    `jtag2/out/w3/<variant>/`.
  - A raw variant (`h3kvraw`) has `jtag2raw.bin` instead of `jtag2.bin`. It
    goes in the folder itself (`[rawpatch]` files load from the `-f` folder,
    `loadInputFile`, `build.c:724`), the ini gets
    `[rawpatch]` `jtag2raw.bin,0xF7D000` before `[security]`
    (`filelist_ini.c:676`), and the command has no `-a jtag2`.
- Data folder `work/xebuild/data_j2`: the dump as `nanddump.bin`,
  `cpukey.txt`, `xell-2f.bin`, and the W2 SMC as `smc.bin`.
- `1blkey.txt` in `work/xebuild`.
- Command: `xeBuild.exe -t jtag -c falcon -d data_j2 -f 17559j2 -a jtag2 -norandom -noenter -v <out>`,
  with stdout saved as `build_<out stem>.log`.
- Afterwards, whatever happened: the dump and the key copies are deleted.
  The CPU key is replaced with `<cpukey>` in every `work/xebuild` log, and
  that's asserted. (The 1BL key may stay: it's in every console's CPU,
  AGENTS.md.)

usage: python build_image.py <variant> <full|dry> <out.bin>
"""

import re
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
WORK = ROOT / "work" / "xebuild"
OUT = ROOT / "jtag2" / "out"
VER, DATA = "17559j2", "data_j2"
SMC = {"full": OUT / "smc_jtag2.bin", "dry": OUT / "smc_jtag2_dry.bin"}
sys.path.insert(0, str(Path(__file__).resolve().parent))
import jtag2_chain as J  # noqa: E402
from su_extract import key1bl  # noqa: E402


def cpukey():
    m = re.search(r"\b[0-9A-Fa-f]{32}\b", (ROOT / "nand_data" / "cpukey.txt").read_text(encoding="latin-1"))
    assert m, "no CPU key in nand_data/cpukey.txt"
    return m.group(0)


def redact_logs():
    k = cpukey()
    pat = re.compile(re.escape(k), re.I)
    for log in WORK.glob("*.log"):
        t = log.read_text(encoding="latin-1")
        if pat.search(t):
            log.write_text(pat.sub("<cpukey>", t), encoding="latin-1", newline="")
        assert not pat.search(log.read_text(encoding="latin-1")), log


def edit_ini(text):
    """[falconbl] lines 4-5 := lines 8-9 (CF/CG 17559)."""
    lines = text.splitlines(keepends=True)
    start = next(i for i, l in enumerate(lines) if l.strip().lower() == "[falconbl]")
    body = []
    for i in range(start + 1, len(lines)):
        if lines[i].strip().startswith("["):
            break
        if lines[i].strip():
            body.append(i)
    assert len(body) == 9, body
    names = [lines[i].split(",")[0].strip() for i in body]
    assert names[3:5] == ["cf_4532.bin", "cg_4532.bin"] and names[7:9] == ["cf_17559.bin", "cg_17559.bin"], names
    lines[body[3]], lines[body[4]] = lines[body[7]], lines[body[8]]
    return "".join(lines)


def add_rawpatch(text, name, off):
    """[rawpatch] name,off before [security] (the parser ends a section at the next '[')."""
    assert "[rawpatch]" not in text.lower() and text.count("[security]") == 1
    return text.replace("[security]", "[rawpatch]\n%s,0x%X\n\n[security]" % (name, off))


def main(variant, smc, out):
    w3 = OUT / "w3" / variant
    assert (w3 / "payload.bin").is_file() and SMC[smc].is_file()
    ver = WORK / VER
    if ver.exists():
        shutil.rmtree(ver)
    shutil.copytree(WORK / "17559", ver)
    raw = (w3 / "jtag2raw.bin").is_file()
    assert raw != (w3 / "jtag2.bin").is_file()
    ini = ver / "_jtag.ini"
    text = edit_ini(ini.read_text(encoding="latin-1"))
    if raw:
        text = add_rawpatch(text, "jtag2raw.bin", J.RAW_NAND)
        shutil.copyfile(w3 / "jtag2raw.bin", ver / "jtag2raw.bin")
    ini.write_text(text, encoding="latin-1", newline="")
    for src in (OUT / "cf_17559.bin", OUT / "cg_17559.bin"):
        shutil.copyfile(src, ver / src.name)
    for src in [w3 / "payload.bin"] + ([] if raw else [w3 / "jtag2.bin"]):
        shutil.copyfile(src, ver / "bin" / src.name)

    data = WORK / DATA
    if data.exists():
        shutil.rmtree(data)
    data.mkdir()
    secret = [data / "nanddump.bin", data / "cpukey.txt", WORK / "1blkey.txt"]
    try:
        shutil.copyfile(ROOT / "nand_data" / "updflash.bin", secret[0])
        shutil.copyfile(ROOT / "nand_data" / "cpukey.txt", secret[1])
        k = key1bl(ROOT / "xebuild_folder" / "options.ini")
        assert k is not None
        secret[2].write_text(k.hex().upper(), encoding="ascii")
        shutil.copyfile(ROOT / "xebuild_folder" / "data" / "xell-2f.bin", data / "xell-2f.bin")
        shutil.copyfile(SMC[smc], data / "smc.bin")
        cmd = [str(WORK / "xeBuild.exe"), "-t", "jtag", "-c", "falcon", "-d", DATA, "-f", VER,
               *([] if raw else ["-a", "jtag2"]), "-norandom", "-noenter", "-v", out]
        log = WORK / ("build_%s.log" % Path(out).stem)
        with open(log, "wb") as f:
            rc = subprocess.run(cmd, cwd=WORK, stdout=f, stderr=subprocess.STDOUT).returncode
    finally:
        for s in secret:
            s.unlink(missing_ok=True)
        redact_logs()
    print("%s: xeBuild exit %d, log %s" % (out, rc, log.name))
    assert rc == 0


if __name__ == "__main__":
    main(*sys.argv[1:4])
