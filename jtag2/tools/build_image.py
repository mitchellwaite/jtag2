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
- Variant `native` (PLAN.md §4.7): xebuildBugFix's `-t jtag2`, copied to
  `work/xebuild/xeBuild_jtag2.exe` by hand. The version folder gets only
  `_jtag2.ini` (`_jtag.ini` with the edit above, no `[rawpatch]`): no CF/CG
  files and nothing in `bin/`, so the JTAG CF/CG come from the system update
  and the stage 0 and chain are the exe's built-in ones. The command is
  `xeBuild_jtag2.exe -t jtag2 -c falcon -d data_j2 -f 17559j2 -norandom -noenter -v <out>`.
- Variant `native-split` (PLAN.md §4.8, phase 2): `native` with the first
  chain's CB/CD 5770 swapped for CB_A, CB_B and CD 5774 from `common/`, which
  makes `[falconbl]` 10 lines. Its images aren't for flashing until PLAN.md
  W7.1 to W7.3 pass.

usage: python build_image.py <variant|native|native-split> <full|dry> <out.bin> [-v|-v2] [cfldv]
  cfldv: the console's fused CF LDV, passed as xeBuild's -o cfldv=N instead of the LDV read from
  the NAND's CF. It must be exactly the fused value (AGENTS.md, fuses).

`-v2` is xeBuild's most verbose log (level 2); the default is `-v`.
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
NATIVE_EXE = WORK / "xeBuild_jtag2.exe"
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


SPLIT = ["cba_5774.bin,53e96a15", "cbb_5774.bin,0d13b810", "cd_5774.bin,c677e4d4"]  # the lines and crcs of 17559/_retail.ini [falconbl]


def split_ini(text):
    """[falconbl] lines 1-2 (CB/CD 5770, the first chain) := CB_A, CB_B, CD 5774."""
    lines = text.splitlines(keepends=True)
    start = next(i for i, l in enumerate(lines) if l.strip().lower() == "[falconbl]")
    first = start + 1
    assert [l.split(",")[0].strip() for l in lines[first:first + 3]] == ["cb_5770.bin", "cd_5770.bin", "ce_1888.bin"]
    eol = lines[first][len(lines[first].rstrip("\r\n")):]
    lines[first:first + 2] = [s + eol for s in SPLIT]
    return "".join(lines)


def add_rawpatch(text, name, off):
    """[rawpatch] name,off before [security] (the parser ends a section at the next '[')."""
    assert "[rawpatch]" not in text.lower() and text.count("[security]") == 1
    return text.replace("[security]", "[rawpatch]\n%s,0x%X\n\n[security]" % (name, off))


def main(variant, smc, out, verbose="-v", cfldv=None):
    assert verbose in ("-v", "-v2"), verbose
    assert cfldv is None or 0 <= int(cfldv) <= 80, cfldv     # CF_LDV_MAX (xebuild.h)
    assert cfldv is None or 0 <= int(cfldv) <= 80, cfldv     # CF_LDV_MAX (xebuild.h)
    native = variant in ("native", "native-split")
    w3 = OUT / "w3" / variant
    assert SMC[smc].is_file() and (NATIVE_EXE.is_file() if native else (w3 / "payload.bin").is_file())
    ver = WORK / VER
    if ver.exists():
        shutil.rmtree(ver)
    shutil.copytree(WORK / "17559", ver)
    if native:
        assert not list((ver / "bin").glob("payload*.bin")) and not (ver / "bin" / "jtag2chain.bin").exists()
        assert not list(ver.glob("c[fg]_*.bin"))
        text = edit_ini((ver / "_jtag.ini").read_text(encoding="latin-1"))
        (ver / "_jtag2.ini").write_text(split_ini(text) if variant == "native-split" else text,
                                        encoding="latin-1", newline="")
    raw = not native and (w3 / "jtag2raw.bin").is_file()
    if not native:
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
        cmd = [str(NATIVE_EXE if native else WORK / "xeBuild.exe"), "-t", "jtag2" if native else "jtag",
               "-c", "falcon", "-d", DATA, "-f", VER,
               *([] if raw or native else ["-a", "jtag2"]), *(["-o", "cfldv=%d" % int(cfldv)] if cfldv else []),
               "-norandom", "-noenter", verbose, out]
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
    main(*sys.argv[1:6])
