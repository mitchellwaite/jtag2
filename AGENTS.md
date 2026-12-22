# AGENTS.md

Rules for agents working in this folder.

- **Status** goes in [STATUS.md](STATUS.md): what's done, what's next, the
  hardware log and open questions. Update it at the end of every task. Don't
  put status in this file or in PLAN.md.
- **The technical plan** is [PLAN.md](PLAN.md). Change it only when the plan
  itself changes, and say why in STATUS.md.

## Goal

Add "JTAG2" to xeBuild. On a JTAG-wired console, boot retail 17559 from the
zero-paired single-CB chain. Use the JTAG SMC's DMA to start the 17559 IPTV
hypervisor exploit, then hand off to xeBuild's existing freeboot and its
patched second chain.

The first target is the user's Falcon. The preferred route needs no xeBuild
source changes, only custom input files: `smc.bin`, `payload.bin`,
`jtag2raw.bin` and `_jtag.ini`, whose `[rawpatch]` line places the chain.
The fallback replaces `jtag2raw.bin` with the `jtag2.bin` addon
(`-a jtag2`); see PLAN.md §4.3.

## Layout

| Path | What it is | Rule |
|---|---|---|
| `XeBuild/` | cOz's partial xeBuild source: `reboot_core/` (freeboot, payload), `patches/`, `_build/` (release exe and version folders) | read-only reference |
| `xeBuild-reBuild/` | byte-matching C rebuild of xeBuild 1.21.810 | read-only here. If a source change is ever approved, follow its own `CLAUDE.md` (`XEBUILD_FIXES`, `make check`) |
| `SMC_blobs/` | decrypted JTAG SMCs: `SMCfzj` (ARGON_DATA, F/Z/J), `SMCaud` (AUD_CLAMP, F/Z/J), `SMCx` (Xenon) | read-only; patched copies are generated output |
| `Xbox360FullChain/` | HFS+/IPTV exploit chain and its SMC/SFCX-target generator | read-only; import its modules, don't edit or fork them |
| `bl_blobs/` | J-Runner's plaintext bootloaders (CB, CB_A/CB_B, CD, CE, CF, CG, SB/SC/SD) and a few other J-Runner files | read-only. `SB_priv.bin` is a private key: never read, print or copy it |
| `su17559/` | the 17559 system update container (`su20076000_00000000`) | read-only; `jtag2/tools/su_extract.py` extracts its CF/CG |
| `xebuild_folder/` | the user's xeBuild 1.22 folder (`xeBuild.exe`, `17559/`, `common/`, `data/`, `options.ini`) | read-only. Its `options.ini` files hold the CPU key and may hold other console data: read keys only from a script, and never print the CPU key |
| `ida17559/` | IDA databases: `ce_17559.bin.i64` (17559 HV 0–0x40000 and kernel 0x80040000+), `17559_xam.xex.i64` (17559 xam; names matched from a 17489 debug PDB) | never open in place; copy it first (`jtag2/tools/ida/idb.py`) |
| `jtag2/` | new work: generators, patchers, checks | create it when first needed |

## Hardware safety

- Agents never flash a console and never claim a hardware result they
  didn't get from the user. Record results in STATUS.md as the user's report,
  with the date and the image's SHA-256.
- Before an image is offered for flashing, check all of these:
  - The generators' self-checks pass.
  - The xeBuild log has been read: external payload, "jtag hack found in SMC
    binary", CF/CG versions in both slots, LDV, any patch-slot overflow.
  - Every offset in PLAN.md §2 has been checked in the output image.
  - STATUS.md records the image hash and what changed since the last
    flashed image.
- **Fuses are irreversible.** Never build or recommend anything that can
  raise the fused LDV:
  - The paired (second-chain) CF's LDV must equal the console's fused CF
    LDV (xeBuild's default).
  - The zero-paired first-chain (JTAG) CF must have pairing and LDV 0 (its
    word at 0x21C is 0) and its slot byte 0x21B must be 0. CD 5770 compares
    that word with 0, not with the fused LDV, and a 1 there opens the boot
    fuse path. xeBuild zeroes these bytes when it loads the JTAG CF
    (`checkBl`). Still check them in the decrypted image (PLAN.md W4).
  - The first chain boots an *unpatched* retail 17559. Until PLAN.md W1.6
    (fuse-blow paths) is answered, every test runs with no network and no
    update media.
- Assume the user has two matching NAND dumps and a known-good image to roll
  back to. Ask if that's unclear before a hardware step.

## Secrets

- The CPU key, KV, NAND dumps, fuse dumps and `smc_config` are unique to
  one console.
- The 1BL key isn't: it's the same in every console's CPU. It may appear in
  logs and output (the user's call, 2026-12-22). xeBuild prints it in every
  build log.
- Never commit them, print them in chat, put them in file names or logs, or
  send them anywhere.
- They live only in the user's xeBuild data directory, which stays out of
  version control.

## Evidence

- Every hard-coded address, offset or constant (gadget, function, PA, NAND
  offset, SMC offset) gets a comment naming its source: an IDA name and EA, a
  `file:line`, or a FullChain constant.
- Check addresses against the IDB with a script before using them, not from
  memory. Many IDB names come from automatic matching (see their comments),
  so a name alone isn't proof.
- Label inferences as inferred. For example, that SMC SFR 0xF5 drives the
  SFCX command register is inferred.
- Emulator (neoxe) results aren't hardware results. FullChain's SMC target
  is emulator-only.

## Code

- Make the smallest change that works. Reuse FullChain's builders by import
  and add parameters, rather than copying them.
- Generators are deterministic: the same inputs give the same bytes.
- Every generator or patcher has assert-based self-checks: sizes, window and
  slot bounds, and the original bytes as expected (and found exactly once)
  before patching.
- Use Python 3 (`C:\Python315`). Don't add dependencies without asking.
- An xeBuild source change only happens if the no-change route fails and the
  user agrees. It goes in `xeBuild-reBuild` under `XEBUILD_FIXES`.

## Tools

- **IDA 9.4 via idalib**: copy the `.i64` to a scratch directory and open
  the copy with `idapro.open_database(path, False)`. Close it with
  `close_database(False)`.
  - idalib swallows stdout, so write results to a file.
  - Run `python script.py`, not `python -I`: the `idapro` wheel is in user
    site-packages.
- **8051 SMC code**: on a copy of the blob, run
  `idapro.open_database(copy, True, args="-p8051 -B")`. It writes a full
  `.asm` next to the copy. capstone has no 8051 support.
- **Shell**: Git Bash quirks are listed in `xeBuild-reBuild/CLAUDE.md` under
  "Environment gotchas".

## Process

- Don't commit or push unless asked. The folder isn't a git repository yet.
- **Licences**: Xbox360FullChain has no licence file. Don't publish code
  derived from it without the user's OK. Keep third-party notices intact.
- **Scope**: booting homebrew on the user's own consoles. No Xbox Live,
  anti-ban or piracy work.
