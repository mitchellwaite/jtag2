# JTAG2 status

Last updated: 2026-12-22

## Where things stand

- The plan is written ([PLAN.md](PLAN.md)). The W1 static checks are done
  (answers below). The W1.9 probe ran on hardware on 2026-12-22 (the
  user's report). It measured the Phase1 stack page as VA 0x3A074E00, PA
  0x00873E00 (hardware log).
- W2 is done: `jtag2/tools/smc_jtag2.py` writes the JTAG2 SMC and its
  dry-fire variant (see W2 below).
- W3 is done: `jtag2/tools/jtag2_chain.py` writes stage 0 (`payload.bin`)
  and the chain addon (`jtag2.bin`) for H2, H3 and the H3 fallback (see W3
  below).
- W4 is done: the H1 and H2 images are built (`build_image.py`) and pass
  the offline check (`image_check_j2.py`); see W4 images below.
- H1 passed on hardware on 2026-12-22 (the user's report): retail 17559
  boots zero-paired from the 5770 chain into MFG mode with the dry-fire SMC
  (hardware log).
- H2 failed on hardware on 2026-12-22 (the user's report): stuck at 0x6A,
  no D-codes. The probes (the user's reports, same day) placed the failure
  in stage 0's `memcpy` from the flash window. With stage 0 copying by
  `XeCryptBnDw_Copy` (32-bit loads), the H2 retry passed the same day (the
  user's report): it ends on D3.
- H3 failed on hardware on 2026-12-22 (the user's report): it ends on DF,
  so `HvxIptvSetSessionKey` returned without the overflow. Static cause
  (`jtag2/tools/ida/h3_mfg.py`): the zero-paired chain puts the 17559 HV in
  manufacturing mode, which refuses FullChain's ATTU image mapping, so the
  IPTV keys can't be set. The H3m probe confirmed it on hardware the same
  day (the user's report): the mapping returns 0xC0000156. The user first
  chose a paired first chain, then asked whether the IPTV key could be set
  another way. It can: the HV loads an extended key vault built with the
  CPU key, with no privilege or MFG test. The zero-paired chain stays
  (ex-KV route below).
- **JTAG2 works on the Falcon** (2026-12-22, the user's report): `out_h3kv.bin`
  boots to the dashboard on the power button and to XeLL on eject. That's
  H3 and H4. The route is: zero-paired 5770 chain and retail 17559, the
  SMC's DMA at the RTC query, the kernel ROP, an extended key vault holding
  the crafted IPTV key, the IPTV overflow, the HV stub, then xeBuild's
  freeboot and its patched second chain. xeBuild is unchanged: H3kv's
  inputs were `smc.bin`, `payload.bin`, `jtag2.bin` (`-a jtag2`) and
  `_jtag.ini`. The chain holds 0x20 bytes derived from the CPU key, so each
  console needs its own.
- **The chain also works from the SMC config block** (2026-12-22, the
  user's report): `out_h3kvraw.bin` boots to the dashboard and to XeLL on
  the first try. It's `h3kv` with the chain moved out of the patch area by
  xeBuild's `[rawpatch]` ("Chain in the SMC config block?" below). So
  memory-mapped flash reads at 0xF7D000 work on the Falcon, and the FF
  spare on those pages doesn't stop them.
  - The inputs are `smc.bin`, `payload.bin`, `jtag2raw.bin` and `_jtag.ini`
    with a `[rawpatch]` line. There's no addon and no addon-order rule.
  - **This is the default carrier now** (2026-12-22, the user's call:
    "for now, yes make it the default"). The `jtag2` addon is the
    fallback. Both work on hardware.
- **Native `-t jtag2` is implemented** (2026-12-23, PLAN.md §4.7 and the
  xeBuild side of §4.8) in `xebuildBugFix`, never committed. **Shelved
  2026-12-23 at the user's request:** the 13 changed files are in
  `xebuildBugFix`'s `stash@{0}` ("jtag2: native -t jtag2 and split-CB
  first chain"). The checkout is back on `nand-1g` (d485ce2a). Branch
  `jtag2` is still at master's 5feef3f0, with nothing of its own. Restore:
  `git checkout jtag2` and `git stash pop`. `work/xebuild/xeBuild_jtag2.exe`
  (3e019a95…) was built from that source. The worktree
  `xebuildBugFix-jtag2` named before is gone. Its image matches `out_h3kvraw.bin` (the image that worked on
  hardware) except the build-time FS files. It hasn't been flashed (see
  "Native -t jtag2" below).
- FullChain's `mfg-mode` branch, reviewed 2026-12-22, uses the same sealed
  vault, but as a flash file that Phase1 loads. On 17559 in MFG mode there
  is no way to fill the IPTV slot without a vault sealed with the CPU key
  (review below).
- All evidence is static: the sources, an 8051 disassembly of the JTAG SMCs,
  and IDA queries against the 17559 IDB. The W1 checks are re-runnable
  scripts in `jtag2/tools/ida/`. Each opens a scratch copy of the IDB and
  asserts what it found. `jtag2/tools/w1_zeropair.py` checks the CB/CD 5770
  code in `bl_blobs/` with capstone and the JTAG CF's pairing bytes.
  `jtag2/tools/su_extract.py` reads the 17559 update container in
  `su17559/` the way xeBuild does.
- The folder is a git repository (`master`; first commit 039d0e9, not
  pushed). The input folders, console data and built images are in
  `.gitignore`.

## Test setup (from the user, 2026-12-21)

- Falcon with ARGON_DATA wiring, so the SMC is `SMC_blobs/SMCfzj.bin`.
- A POST code reader is attached.
- No neoxe. The Phase1 stack VA/PA have to be proven on hardware;
  PLAN.md W1.9 measures them before H2.
- The known-good image (added 2026-12-22): `nand_data/updflash.bin`,
  SHA-256 `d6d91d8889bd208943ac116a356516709c7a3494077f2956b4ebb0f3ad69a957`,
  with `nand_data/cpukey.txt`. It's a classic JTAG image: CB/CD 5770, CE
  1888, CF/CG 4532, then CB 5771/CD 8453 and a **13604** second chain (not
  17559), with no addons. `nand_data/` is in `.gitignore`.
- `xebuild_folder/xeBuild.exe` is reBuild v1.21, build `5feef3f0`, not cOz's
  1.22. The local `xeBuild-reBuild` checkout is at `268213cd`.

## Decisions

- 2026-12-21: the stage-1 chain can't live in `payload.bin`. `payload.bin`
  (stage 0) has only 0xC00 spare bytes before the SMC at 0x1000. The chain
  needs about 0x220C, and even a squeezed variant needs about 0x1814
  (PLAN.md §4.3).
- 2026-12-21: the chain ships as an addon, `bin/jtag2.bin` with
  `-a jtag2`, which must be the last addon. Its leading `FFFFFFFF` ends patch
  set 4, so `patches_falcon.bin` stays stock (PLAN.md §4.3). This replaces
  appending the chain to `patches_falcon.bin`.
- 2026-12-21 (plan change, from W1.4/W1.5/W1.7): the IPTV return now lands
  on a small HV stub in the temp page instead of on freeboot. The stub
  copies freeboot from flash in real mode, like the classic payload's
  `ex_code`. This drops the 0x1C000000 allocation and the PCI-window
  freeboot copy, leaving one fixed PA that has to be free and a window used
  only in stage 0 (PLAN.md §3, §4.4).
- 2026-12-22 (plan correction, from the zero-pairing check below): the
  JTAG CF must have pairing and LDV 0, not the fused LDV. PLAN.md §4.5 said
  xeBuild gives the JTAG CF the console's LDV, and AGENTS.md said every CF
  slot's LDV must equal the fused LDV. Both were wrong for the zero-paired
  first chain. Both are corrected, and W4 now checks the pairing bytes too.
- 2026-12-22 (correction to the above, from `checkBl`): xeBuild zeroes CF
  bytes 0x20..0x22F when it loads the JTAG CF (`build.c:1397`). So the image
  always gets word 0 and slot byte 0, whatever `cf_17559.bin` holds. The
  earlier note that xeBuild copies the file's bytes was wrong. W4 still
  checks the decrypted slot, because the reBuild source is 1.21.810 and the
  exe is 1.22. (Later finding: the user's exe is reBuild v1.21 `5feef3f0`;
  see Test setup.)
- 2026-12-22 (plan change, from `w1_mfg.py`): H1 is on hold. A zero-paired
  retail 17559 launches `MfgBootLauncher.xex` instead of the dash, so H1's
  pass criterion was wrong, and the launcher is unchecked.
- 2026-12-22 (plan change, the user's call): H1 passes when the console
  reaches `MfgBootLauncher.xex`. The user says it shows a distinctive
  red/green front-panel pattern (their description, not a result from this
  project). Because H1 runs the launcher on purpose, checking its imports
  for fuse exports is a gate before H1. The same pattern in H2 means the
  trigger missed.
- 2026-12-22 (plan change, W1.9): the console's image has a 13604 second
  chain, so the probe can't be added to it. The probe image is a fresh
  xeBuild 17559 classic JTAG build from the user's dump, with the addon. For
  the test it moves the second chain from 13604 to 17559. The first chain,
  SMC, payload, virtual fuses, LDV and pairing stay as in the known-good
  image.
- 2026-12-22 (correction, from the W1.9 result): the plan's expected VA,
  0x3A073E00, was an arithmetic slip when the plan was written. FullChain's
  values give 0x3A074E00, and the hardware measured that.
- 2026-12-22 (plan change, W2): the SMC stub is entered with `ljmp` and
  returns with `ljmp 0x2D84`, not `lcall`/`ret`. It restores R0 and A to
  the values they must hold on that path (0xBA, 4) instead of saving them.
  It uses no stack, so the SMC's stack depth (SP starts at 0xBA, below the
  arm flag) doesn't matter.
- 2026-12-22 (plan change, W3):
  - H2's chain also runs the kernel-side setup (thread 0, temp page, stub
    copy, key vault, image mapping, both keys), with a marker after each
    stage. It stops before the overflow. Those are ordinary `Hvx` calls, so
    H2 tests all of the chain except the exploit.
  - There's no XeLL landing: freeboot starts XeLL with eject (H3).
  - The HV stub copies freeboot's whole 0x1000-byte slot, not the 0xD40
    bytes of today's freeboot, so it doesn't depend on the freeboot size.
- 2026-12-22 (the user's note): kernel structures sit in the same place on
  every boot of a given kernel. So the W1.9 stack page, measured on the
  second chain, applies to the first chain's retail 17559 too.
- 2026-12-22 (the user's call): the 1BL key isn't a secret. It's in every
  console's CPU, so printing it is fine. AGENTS.md's Secrets section is
  updated. The CPU key, KV, dumps, fuses and `smc_config` stay secret.
- 2026-12-22 (W4): the images are built in `work/xebuild` with the user's
  reBuild v1.21 exe, not `XeBuild/_build` (1.22), using the version folder
  `17559j2`. xeBuild accepts the non-numeric name: `-f` only sets the
  folder, and the version comes from the ini. The JTAG CF/CG files go in
  the version folder itself, not `bin/` (`loadInputFile`).
- 2026-12-22 (the user's report): H3kv boots to the dashboard and to
  XeLL, so the zero-paired chain with the ex-KV route is the JTAG2 method.
  The user: "Looks like pre-loading extended.bin with the key works as a
  method." Open question 1 is closed. No PLAN.md change: §4.6 already
  describes this route.
- 2026-12-22 (plan change, the user's pointer): fallback carrier (a) in
  PLAN.md §4.3 is now xeBuild's `[rawpatch]`, which writes the chain into
  the SMC config block. It replaces the post-build `nand.patch_pages` step:
  `[rawpatch]` needs only xeBuild inputs, and xeBuild computes the ECC. At
  the user's request it is built as `h3kvraw`, and W5 gets row H3kvraw.
- 2026-12-22 (plan change, the user's call after H3kvraw passed: "for now,
  yes make it the default"): `[rawpatch]` is the default carrier and the
  `jtag2` addon is the fallback. The changes:
  - PLAN.md: §1, §3 step 5, §4.2 and §4.3 (the carrier first, then the
    addon), W3, W4, W6, and the §6 risks. §2 gets the SMC config row.
  - AGENTS.md's goal line names the new input files.
  - The tools already build both. `jtag2_chain.py`'s docstring now names
    the default.
- 2026-12-22 (plan change: PLAN.md §4.7 is new, and W6 points to it). The
  user asked for a native `jtag2` type: the JTAG code path and patch sets,
  with the chain after the SMC config.
  - Dropped at the user's suggestion: a first sketch that sealed the whole
    vault at build time on block 0x3DC, with the chain copying it from
    flash. It was never built.
  - The plan instead keeps building the vault on the fly, as `h3kvraw`
    does.
  - A script check showed only the chain's 0x20 vault bytes depend on the
    CPU key, so xeBuild needs only to fill them, with the two
    `XeCryptHmacSha` calls `kvEncrypt` already makes.
  - Then the user's adjustments, made to §4.7:
    - The SMC ships as modified blobs that won't change, so xeBuild
      doesn't patch it (only a check is left).
    - The jtag2 ini has no `[rawpatch]`: xeBuild places the chain.
    - xeBuild has the stage 0 and the chain built in, as classic JTAG's
      payload, and files override them.
  - From this, the JTAG CF/CG now come from the system update in xeBuild,
    so the version folder only needs `_jtag2.ini`. The plan also flags that
    the built-in arrays put FullChain-derived bytes into xeBuild-reBuild,
    so publishing it needs the user's OK.
- 2026-12-22 (plan change: PLAN.md §4.8, W7 and a §6 risk row are new).
  The user's request is an optional phase 2 once JTAG2 is complete: the
  first chain gets a zero-paired split CB (such as 5774), so it boots
  whatever LDV is fused.
  - Checked by script: the 5774 CB_A/CB_B/CD are in `bl_blobs/` with
    pairing 0, and the split first chain fits before the JTAG CF at
    0x70000 (it ends at 0x6E76A).
  - It needs xeBuild-reBuild changes: a CB_B slot in the JTAG layout, and
    glitch2m's zero-paired CB_B encryption.
  - The fuse paths have to be redone for CD 5774 before any build.
- 2026-12-22 (the user): Xbox360FullChain is by a friend of the user's,
  and they'll sort out attribution before publishing. AGENTS.md's rule
  stands until then: nothing derived from FullChain is published without
  the user's OK (PLAN.md §4.7, Licence).
- 2026-12-22 (plan change, after the user asked "There's no other way to
  set the IPTV keys that you can investigate?"): the chain sets IPTV slot
  0x103 by loading an extended key vault built with the CPU key, not by
  FullChain's ATTU mapping and `HvxKeysExSetKey`. The zero-paired chain
  stays, and the paired chain is on hold. Why: the IPTV handler reads the
  slot from the vault with no privilege test, and the vault load has no
  privilege or MFG test (PLAN.md §4.6). Consequence: `jtag2.bin` carries
  0x20 bytes derived from the CPU key, so it's console-unique (in
  `jtag2/out/`, ignored by git).
- 2026-12-22 (the user's decision, after H3m showed 56): the first chain
  will be paired, not zero-paired. "looks like we ended up at 0x56 and will
  need to use a paired chain". PLAN.md changes once the design is checked
  (open question 1).
- 2026-12-22 (plan addition, after H3 ended on DF): probe H3m, the image
  mapping's status byte (PLAN.md H3m). Whether to change the first chain
  is open question 1.
- 2026-12-22 (plan change, after s0copy failed): stage 0 copies the chain
  with `XeCryptBnDw_Copy` (32-bit `lwz`/`stw`), not FullChain's `memcpy`
  (8-byte `ld`, `dcbt`). The kernel and the HV read flash only with 32-bit
  loads. Same records and layout; only the function and its three argument
  words change. PLAN.md §4.2 and H2c.
- 2026-12-22 (plan change, after H2 failed): bisect stage 0 on hardware
  with two probe images before changing the design. Every stage-0 step
  checks out statically, and FullChain only ran it in the emulator, so
  only hardware can say which step fails. PLAN.md H2a/H2b.
- 2026-12-22 (the user's call): no launcher gate. The user says
  `MfgBootLauncher.xex` does nothing unless it detects an internal
  manufacturing environment. Not checked statically.
- 2026-12-22 (plan change, W1.9): the probe also posts its return address
  (C0..C3). The IDB shows no earlier direct call of
  `HalQueryRealTimeClock`, but it can't rule out an indirect one, and a
  measurement taken from another caller's stack would be wrong.
- 2026-12-23 (the user's correction): §4.7 and §4.8 go in `xebuildBugFix`,
  not the `jtag2/xeBuild-reBuild` copy. Nothing had been changed in the
  copy. The work is in a worktree on branch `jtag2`, because the main
  checkout holds the user's uncommitted work. PLAN.md §4.7 and §4.8 now
  say where it's implemented.
- 2026-12-23 (plan deviation, PLAN.md §4.8): one split-CB image,
  `out_split_noflash.bin`, was built offline before W7.1 to W7.3, only to
  test the new xeBuild code. It isn't for flashing.
- 2026-12-23 (plan change, PLAN.md §4.8 and §6): in a split first chain,
  the JTAG CF is paired (pairing 0, fused CF LDV, CPU-key HMAC) instead of
  zeroed. Why: H5 didn't boot, and W7.2 shows CD 5774 has no zero-pairing
  path for the CF. The user agreed to the fix. The single-CB chain is
  unchanged.
- 2026-12-23 (plan change, PLAN.md §4.8, the user's request): the split
  first chain is paired to the console (CB_B pairing and SMC HMAC; JTAG CF
  pairing, fused LDV, HMAC), not zero-paired. Why: H5b panicked in
  `XeKeysInitialize`, because the 17559 HV checks a split CB_B with the zero
  key in MFG mode, and CB_A 5774 uses the CPU key. The first chain now
  boots 17559 in retail mode.
- 2026-12-23 (plan change, PLAN.md §4.8, the user's decision after H5c):
  JTAG2 has two first-chain paths. One is the single CB 5770 chain,
  zero-paired with LDV 0, the default. The other is the split CB 5774
  chain, paired to the console, which needs the exact fused CF LDV. The
  user: "unless someone finds the proper MFG CB_A/CB_B pairs". The
  xebuildBugFix `jtag2` branch already builds both: it picks the split
  path when the ini names a CB_B.
- 2026-12-23 (plan change, PLAN.md W6 and §4.8, the user's request): the
  zero-paired single-CB path covers any single-CB phat: Falcons on CB
  5771, Zephyrs on CB 4578, Xenons on CB 1923 and Jaspers on CB 6750. W6
  lists each board's `_jtag.ini` chains, and what's still to check before
  a first image for that board: its JTAG CD's CF check, its NAND (native
  builds are 16 MiB small block only) and, for Xenon, the `SMCx` hook.
- 2026-12-23 (plan change, PLAN.md W6, the user's request): the
  zero-paired first chain is to be each board's newest single CB (5771,
  6750, 1923, 4578), so it boots on all single-CB phats. Static checks
  found a blocker: those CBs zero the SFCX DMA registers the SMC arms at
  power-on ("Newest single CBs and SMCx"). `smc_jtag2.py` now also
  patches `SMCx` (the user's request).
- 2026-12-23 (plan change, PLAN.md W6 and §4.8, after the user's
  statement that the GPU closes its JTAG port in hwinit): no re-arm. The
  first chain stays a classic JTAG CB (sequence 5 or lower), so JTAG2
  covers the consoles classic JTAG covers. Both split paths are blocked,
  because every CB_B has the same reset.
- 2026-12-23 (the user's request): `README.md` for publishing the repo as
  a proof of concept. It gives the stock-xeBuild steps for the h3kvraw image.
  Checked before writing it:
  - **A fresh clone** with only public inputs (FullChain `jtag2` 2d8feb2,
    cOz's XeBuild repo, `SMCfzj.bin`, the xeBuild folder, the CPU key)
    regenerates all of `jtag2/out`'s h3kvraw inputs byte for byte.
    `su_extract.py` needs `XeBuild/_build/17559/_jtag.ini`.
  - **The README's manual steps**, done by hand in a scratch xeBuild copy:
    the image equals `out_h3kvraw.bin` except the 67 build-time FS pages.
    The ini edit must stay inside `[falconbl]`, because every board's
    section has the `cf_4532` lines. The scratch copy and its dump and key
    copies are deleted.
  - **cOz's xeBuild 1.22.669** (`XeBuild/_build`, copied to
    `work/xebuild/xeBuild_122.exe`) gives `out_h3kvraw_122.bin`, sha256
    `f4caba1a81fbb509cfcd9fb4a0f06baa7b6086e3cdaf233db83e8991ba4bb008`. It
    differs from `out_h3kvraw.bin` only in the same FS pages and header
    word 0x70: patch-slot size 0, where reBuild's `XEBUILD_FIXES` writes
    0x10000. Its log says "Writing CG zeropair patch slot overflow data",
    so `image_check_j2.py` rejects it on that line and on the header. Not
    flashed.
  - `image_check_j2.py` is tied to this console (known-good image, probe
    image, LDV 1), as the README says.
- 2026-12-25 (the user's request): the files the tools need from other
  repos are copied into `third_party/`, unmodified, with
  `third_party/NOTICE.md`. The README credits them and links to them. The
  copies:
  - FullChain `dma.py`, `gadgets.py`, `iptv.py`, `rsa.py`, `nand.py` and
    its `README.md` (`jtag2` 2d8feb2; byte-identical to the commit);
  - XeBuild's `_build/17559/_jtag.ini` and `LICENSE` (MIT, d5a4a94).

  The tools now import from `third_party/`:
  - `jtag2_chain.py` (its branch check dropped), `image_check.py`,
    `image_check_j2.py` and the IDA scripts `w1_frames.py` and
    `w1_gadgets.py`;
  - `w1_zeropair.py` reads the `_jtag.ini` copy;
  - `su_extract.py` no longer tries XeBuild's dummy key files, so without
    `--key` it stops.

  The local `Xbox360FullChain/` and `XeBuild/` clones stay as read-only
  references (still in `.gitignore`).

  Checks:
  - In a copy of the repo with neither clone, the generators give all five
    h3kvraw inputs byte for byte.
  - `image_check_j2.py h3kvraw` still passes on `out_h3kvraw.bin`.
  - FullChain still has no licence file. Publishing these copies is the
    user's call; the NOTICE says all rights stay with its authors.

## W1 answers (2026-12-21, static)

| # | Answer | Script |
|---|---|---|
| 1 | **Pass.** All 15 FullChain gadgets match instruction for instruction (stack-variable names and simplified mnemonics normalised to numbers). All 12 functions start at FullChain's addresses under the same IDB names. | `w1_gadgets.py` |
| 2 | **Pass.** `HalQueryRealTimeClock` has a 0x90 frame, reply at r1+0x50 and command 0x04 at r1+0x60. `HalSendSMCMessage` calls `__savegprlr_27` before its 0x90 `stwu`, so with page = r1 − 0x10: page+0x00 saved r31, +0x08 saved LR, +0x10 stage 0, +0x60..0x6F the reply. `HalpDpcForSMCRequest` copies exactly 0x10 bytes. `HalSendSMCMessage`'s wait event is below the page. PLAN.md W1.2's "+0x50" was relative to r1 and is now corrected. | `w1_frames.py` |
| 3 | **Pass, for direct addressing.** No HV code builds an SFCX address, and no HV instruction uses 0xC00C/0xC01C/0xC020 as an immediate. Kernel SFCX writes are only in the flash driver (`Sfcx*`, `MmcxInitializeDeviceExtension`), reached from `SfcxDriverEntry`/`MmcxDriverEntry` at 0x80061174/0x80061170, after the RTC call at 0x80061124 with no branch back, or from its dispatch table. Phase0 only reads 0x7FEAC0FC (`HalpDetectFlashControllerType`, newer boards only). CB/CD 5770 are the classic chain's, so they're proven on hardware. Not covered: SFCX pointers kept in data. | `w1_sfcx.py` |
| 4 | **Runtime state, can't be checked statically.** The chain ignores what `MmAllocatePhysicalMemoryEx` returns and writes through VA = 0xA0000000 + PA (`iptv.py:12-16`), so a failed allocation faults at the first memcpy. The only evidence that 0x04010000 is free at this trigger is FullChain's emulator run on the same 17559 kernel. The HV-stub change removes the need for 0x1C000000. H2 should post a marker right after the temp allocation and its memcpy. | — |
| 5 | **Pass, with one inference.** Syscall 0x6B goes through the table at HV 0x15FD0 to the stub at 0xB2D0 (`li r11,0x110`), then `jt1_jumper` and table 0xAE80+0x110 to `HvpIptvSetSessionKey` 0x30B70, whose epilogue is as expected. The HV contains no `mtmsr`/`mtmsrd` and no HRMOR write, so the MSR at the return is the one the `sc` interrupt set (real mode, HV, EE off), the same kind of entry `ex_code` had. freeboot sets its own stack, TOC and EE, and hooks the vectors relative to HRMOR. Inferred: kernel processor 0 (`KeSetAffinityThread(…,1)`) is PIR 0. | `w1_hvstate.py` |
| 6 | **Boot path found and gated.** See the H1 caveat below. HV: `HvpBlowFuses` is syscall 0x24 only, and its blow helpers are called only from it. Kernel: the one 0x24 stub `HvxBlowFuses` ← `KiQuiesceDpc` (request type 1) ← `KeBlowFuses` ← `XeKeysLockSystemUpdate` (or `XeKeysInitializeFuses`, which has no code callers). `XeKeysLockSystemUpdate` is called once, at `Phase1Initialization` 0x800611B8, after the trigger. It blows (`KeBlowFuses(0x40)`, then maybe 0x10000000) only if BldrFlags (`XboxHardwareInfo+0xE`, r3 at kernel entry) has 0x4000 set and 0x8000 clear. BldrFlags come from CB/CD 5770 through the HV header (see Zero-paired boot flags below). `KeBlowFuses` (ordinal 80), `XeKeysInitializeFuses` (572) and `XeKeysLockSystemUpdate` (606) are exports, so titles can call them. | `w1_fuses.py` |
| 7 | **Pass.** `MmMapPCISpace` rewrites the one PTE behind 0x7FED0000 and flushes only the current CPU's TLB. None of the chain's functions (`KeSetAffinityThread`, `MmAllocatePhysicalMemoryEx`, `XeKeysExCreateKeyVault`, the `Hvx*` calls, `memcpy`, `HvxPostOutput`) reaches it through direct calls. All its other callers are HAL/video setup (`HalpInitialize*`, `HalConfigureVeDevice`, `VdDetectSystemType`). With the HV stub, the window is used only inside stage 0. | `w1_pci.py` |
| 8 | **Open; H4 settles it.** A static scan of the HV's SoC accesses was too thin to support a conclusion, so it was dropped. H3 (XeLL) doesn't need the ROM; H4 (the 1BL reboot) does. | — |
| 9 | **Measured on hardware (2026-12-22): VA 0x3A074E00, PA 0x00873E00, caller `Phase1Initialization`** (hardware log). The addon: `jtag2/out/jtag2pa.bin`, 132 bytes, SHA-256 `a313bb94d229d87a212c8af1832490e949bedd91ba9472a916041148dff637f7`. One set-4 entry at 0x695D8 (31 words) replaces the start of `HalQueryRealTimeClock`. It posts the page VA, PA and return address as A0..A3, B0..B3 and C0..C3, each marker followed by a byte, forever (36 s a cycle), and the boot hangs before `XeKeysLockSystemUpdate`. Generator checks: capstone listing, an interpreter that runs two cycles, no overlap with stock set 4 or any stock addon, and it stays set 4's last entry with all 8 stock addons (0xC90 of 0x4000). IDB checks: target bytes (SHA-256), the callees, no stock set-4 patch on them, and the first direct call at boot is `Phase1Initialization` 0x80061124. xeBuild's set-4 kernel patches don't touch Phase0 or Phase1 before the RTC call. | `jtag2pa.py`, `w1_probe.py`, `w1_patchset4.py` |

**Zero-paired boot flags (2026-12-22, static, from `bl_blobs/` and the
IDB).** The 17559 kernel gets BldrFlags from the HV header's flags word,
which CB and CD 5770 build up by OR. The bits that matter here:

| Bit | Set by | Meaning |
|---|---|---|
| 0x0001 | CB 0x6924, when its four pairing qwords are all zero | zero-paired ("MFG mode") |
| 0x0002, 0x0004, 0x0008, 0x0010 | CB 0x6668 | fuse-state checks (inferred: retail fuse line 0, fuse line 1 well-formed, CB LDV equals fused, CPU key weight 53) |
| 0x1000 / 0x2000 | CD 0x7F0 | CF patch slot 0 / 1 applied |
| 0x4000 | CD 0x7FC | the CF header has flag 0x4000 (`cf_4532.bin` has it) |
| 0x8000 | CD 0x808 | that CF's pairing/LDV word matches the expected one |

- With 0x0001 set, CD 5770 skips the CF's CPU-key HMAC and expects the
  CF's pairing/LDV word (0x21C..0x21F) to be **0**, not the console's
  pairing and fused LDV (CD 0xC10).
- For a CF with flag 0x4000:
  - word 0: accepted with 0x4000|0x8000, so the boot fuse path stays
    closed. This is `cf_4532.bin` in slot 0, giving 0xD000.
  - word 1 (pairing 0, LDV 1): accepted as an update not yet applied, 0x4000
    without 0x8000. The kernel's `XeKeysLockSystemUpdate` then calls
    `KeBlowFuses(0x40)`, and the HV's `sub_3100` has set its target to
    fused + 1, so **one LDV fuse blows**.
  - anything else: the slot is rejected.
- Bit 0x0001 isn't part of either gate. The kernel tests it in
  `AnipShouldPlayAnimation` and `XeKeysSaveSystemUpdate`; the HV in
  `HvpKeysSaveSystemUpdate`, `sub_7310` and `TheBigAnnoyingHvKeyFunction`.
  None of these reach a blow path (W1.6). The HV's only direct store to its
  LDV target is in `sub_3100`, under 0x4000 set and 0x8000 clear
  (`w1_fuses.py`).
- xeBuild zeroes the JTAG CF's 0x20..0x22F when it loads it (`checkBl`,
  `build.c:1397`). Then `cfEncrypt` fills back the nonce (0x20-0x2F) and
  its `-norandom` filler (0x30-0x67, 0x220-0x22F). The slot byte and the
  pairing/LDV word (0x21B-0x21F) stay 0 (W4 images, `image_check_j2.py`). CF 17559 has flag 0x4000
  (plaintext header in `su17559/`), so as built it gets 0xD000 in slot 0
  and is rejected in slot 1, the same as `cf_4532.bin`.
- Slot 1 holds the paired second-chain CF. Its slot byte is 1 and its word
  is pairing|fused LDV. With equal versions CD 5770 tries slot 0 first
  (inferred from CD 0xCF8..0xD04; today's 4532/17559 images try slot 1
  first). Slot 1 is accepted only if the console's pairing bytes are all
  zero, and opens the fuse path if, in addition, the fused LDV is 1.
  Today's classic images have the same exposure. W4 now checks the log's
  pairing line.

**A zero-paired boot runs the manufacturing launcher (2026-12-22, static,
`jtag2/tools/ida/w1_mfg.py` on both IDBs).** Past the kernel, retail 17559
doesn't boot to the dash in zero-paired mode:
1. HV: at every boot, `HvpKeysInitialize` → `sub_73C0` → `sub_7310`.
   `sub_7310` returns early only when BldrFlags has 0x1 clear and 0x2 and
   0x8 set (the normal retail boot), or when key status 0x2000 is set
   (nothing sets it). Otherwise both its exits set key status 0x8. The
   status word is HV header `dword_30`, written only by `sub_3830`.
2. Kernel: `XeKeysGetStatus` returns that word (`HvxKeysGetStatus`, syscall
   0x32, `HvpKeysGetStatus`).
3. xam: `XamIsSystemInManufacturingMode` is status & 0x8. In
   `XamSystemStartupTaskProc`, MFG mode (unless booting for recovery) gives
   launch reason 6. MFG mode also skips XStudio, Curl and power-down setup.
4. xam: `DetermineTitleParamsFromReason` maps reason 6 to
   `\SystemRoot\MfgBootLauncher.xex` (the flash's `mfgbootlauncher.xex`).
   That the startup reason is the one this switch reads is inferred from
   matching numbers (5 = recovery → `xbupdate.xex`, 7/9 = crash dump →
   `ProcessDump.xex`). The path through `XamLoaderLaunchTitleForReason` isn't
   traced.

What this rules out and what it doesn't:
- xam imports none of `KeBlowFuses` (80), `XeKeysInitializeFuses` (572),
  `XeKeysLockSystemUpdate` (606) or `XeKeysSaveSystemUpdate`.
- xam does use `XexGetProcedureAddress`, but its users (codec packs, update
  extender, driver loader, security expansion, UI automation) look like
  module lookups. They aren't followed.
- `MfgBootLauncher.xex` itself (0x8000 bytes in the update) isn't checked.
  It could be the factory path that blows fuses. Its imports would settle
  that; it needs an IDB like xam's.

**H1 caveat (revised again 2026-12-22).** Any boot that gets past the
trigger point runs `XeKeysLockSystemUpdate` on an unpatched 17559, then xam
in MFG mode, then `MfgBootLauncher.xex`. That includes H1's dry fire and any
H2 that misses. The kernel's fuse path stays closed if the image's JTAG CF
has word 0 (xeBuild zeroes it; W4 checks the decrypted slot) and the pairing
bytes aren't all zero. H1 now passes on reaching the launcher (its
red/green front-panel pattern). The launcher isn't checked; the user's call
is that it does nothing without a manufacturing environment. Classic JTAG
never gets this far: freeboot takes over at the RTC query.

## Next

1. Your review of the W1 answers, the HV-stub plan change, the
   zero-pairing correction and the ex-KV route.
2. Reliability, your call: cold-boot `out_h3kvraw.bin` about ten times on the
   power button and a few times on eject, from full power-off. Report any
   boot that doesn't reach the dashboard or XeLL, with its POST codes, and
   whether DashLaunch loads (H4's pass condition). A late DMA would show as
   an occasional miss (PLAN.md §6).
3. Make the build usable without this folder's layout: read the CPU key
   from the xeBuild data folder the build uses, not `nand_data/`, and
   write the steps down for a user (not started).
4. Native `-t jtag2` (implemented, "Native -t jtag2" below):
   - Your review of branch `jtag2` in `xebuildBugFix`, then a commit if you
     want one. Don't push it anywhere public until FullChain's attribution
     is settled: the built-in arrays come from it.
   - H6, optional, your call: flash `out_native2.bin` (sha256 below). It
     matches the flashed `out_h3kvraw.bin` except the FS files, so it
     should behave the same. Same rules as every first-chain test: no
     network and no update media.
   - Later: update mode (`-u`) for jtag2.
5. W6: Zephyr, Jasper, Xenon. Also whether `xebuild update` keeps the
   `[rawpatch]` line, and the `[rawpatch]` offset for each other NAND type
   (PLAN.md).
6. Optional phase 2 (PLAN.md §4.8, W7). The first chain is a zero-paired
   split CB (CB_A/CB_B 5774), so it boots whatever CB LDV is fused (the
   user's statement; W7.1 checks it).
   - Done: the xeBuild code (W7.5), the image check (W7.6) and the static
     checks W7.1, W7.3 and W7.4. They pass.
   - W7.2 found H5's failure (2026-12-23): CD 5774 needs a paired JTAG CF.
     Fixed in xebuildBugFix, and `out_split5774b.bin` is built and checked.
   - The user gave the test machine's fused CF LDV, 8. H5b
     (`out_split5774_ldv8.bin`) panics in `XeKeysInitialize`: the HV checks
     a zero-paired split CB_B with the zero key.
   - `out_split5774_paired.bin` (H5c) pairs the whole first chain as a
     retail split CB is. It dies before the HV. The user: a retail-paired
     image doesn't boot if the LDV is wrong; only zero-paired images boot.
   - So a split first chain has to be zero-paired, and that needs a signed
     MFG CB_A that keys its CB_B with the zero key, plus the CB_B it pins
     at 0x39C. CB_A 5774 is retail and can't be changed (its flags are
     signed). `bl_blobs/cba_9188_mfg.bin` (flags 0x0801, CB sequence 0,
     allow mask 0) is the only MFG CB_A here. Not yet checked: which CB_B
     its 0x39C pins, and whether it accepts this Falcon's CB fuses.
   - The user's decision: two paths, the single CB zero-paired with LDV 0
     and the split CB paired to the console (PLAN.md §4.8). xebuildBugFix
     `jtag2` already builds both (H5c's source). The split path is unbooted.
   - H5c's cause (the user): this Falcon's fused CB LDV is 4, and a paired
     5774 chain needs 12. So the split path can't boot on this Falcon. It
     needs a console whose fused CB LDV equals the split CB's sequence.
   - `image_check_j2.py native-split` now also checks the fused CB LDV
     (fuse line 2 in `fuses.txt`, or `JTAG2_FUSED_CB_LDV`) against CB_B
     0x3B1. With 4 it rejects H5c's image; without a value it prints NOT
     FOR FLASHING. The single-CB check (`out_native3.bin`) is unchanged.
   - W6: the newest single CBs can't be the first chain. They (and every
     CB_B) zero the SFCX DMA registers the SMC arms at power-on, and the
     GPU's JTAG is closed after hwinit (the user). The first chains stay
     the classic CBs (sequence 5 or lower). The split path (§4.8) is
     blocked for the same reason. `smc_jtag2.py` patches `SMCx` now.
     AGENTS.md's fuse rule still needs a CD 5774 line (the user's file).
   - AGENTS.md's fuse rule names CD 5770, so it needs a CD 5774 line first
     (your file).

## Milestones

- [x] Survey the materials; write the plan, AGENTS.md and this file
- [x] W1 static checks (1–9): 1, 2, 3, 5, 6, 7 pass; 4 and 8 need hardware;
  9 designed
- [x] W1.9 probe addon built (`jtag2pa.bin`)
- [x] W1.9 probe image built and checked (`work/xebuild/out_probe.bin`)
- [x] W1.9 probe run: VA 0x3A074E00, PA 0x00873E00 (second chain)
- [x] W2 SMC patcher (`smc_jtag2.bin`, `smc_jtag2_dry.bin`)
- [x] W3 chain generator (`payload.bin`, `jtag2.bin`; variants h2, h3, h3post)
- [x] W4 xeBuild build and offline image check (H1 and H2 images)
- [x] H0 backups confirmed (the user's report, 2026-12-22: many NAND dumps of this console)
- [x] H1 17559 boots from the 5770 chain (dry-fire SMC; passes at the MFG
  launcher's red/green pattern): passed 2026-12-22, the user's report
- [x] H2 trigger, stage 0 and kernel ROP (POST markers): failed 2026-12-22
  (stuck at 0x6A); after the bisection, the retry passed the same day (D3)
  - [x] s0entry: `HalSendSMCMessage` returns into stage 0 (2026-12-22)
  - [x] s0copy run (2026-12-22): **fails** before the memcpy returns
  - [x] H2 retry (`out_h2dw.bin`): stage 0 copies with `XeCryptBnDw_Copy`;
    ends on D3 (2026-12-22)
- [x] H3 HV execution to freeboot to XeLL: first run 2026-12-22 ended on DF
  (the overflow didn't take; MFG mode, static); passed by the ex-KV route
  the same day (the user's report)
  - [x] H3m (`out_h3map.bin`): the mapping returns 0xC0000156, MFG mode
    (2026-12-22)
  - [x] H3kv (`out_h3kv.bin`): the key through the extended key vault;
    XeLL on eject (2026-12-22)
- [x] H4 full boot into patched 17559: the dashboard on the power button,
  `out_h3kv.bin` (2026-12-22, the user's report; DashLaunch not reported)
- [x] H3kvraw (`out_h3kvraw.bin`): the chain by `[rawpatch]` in the SMC
  config block, with no addon. The dashboard and XeLL on the first try
  (2026-12-22, the user's report)
- [ ] Reliability over repeated cold boots

**17559 update container (2026-12-22).** `su17559/su20076000_00000000`
(SHA-256 `8119312192ad3ac41345336c6302a97bc471af2ab6689f04ffe92e9e07bc7c45`,
byte-identical to `xebuild_folder/17559/`'s) passes xeBuild's header and
content hash checks. Its `xboxupd.bin` holds:
- CF 17559: flags 0x4000, size 0x4560, base 1888.0, target 17559.0.
- CG 17559: size 0x77A76.

`su_extract.py --key xebuild_folder/options.ini` decrypted both into
`jtag2/out/`. Their xeBuild CRCs match `_jtag.ini` (`0883e155`, `10fbc84d`),
so they are the bytes xeBuild uses:

| File | Size | SHA-256 |
|---|---|---|
| `cf_17559.bin` | 0x4560 | `c098fdf3c473ca5c5e121c6e5cfa150417508f2bb70b943daa0877ccba07a412` |
| `cg_17559.bin` | 0x77A80 | `a469f770ef9d363c7f85004eefd9ed225ec99983ba316c85e715e1192896afc4` |

`w1_zeropair.py jtag2/out/cf_17559.bin` passes. As shipped, the CF already
has slot byte 0 and word 0 (before xeBuild zeroes them). As built it gets
0xD000 in slot 0 and is rejected in slot 1.

The container also has `$flash_mfgbootlauncher.xex` next to `$flash_xam.xex`.
The kernel names only `xam.xex` and has no "mfgboot" string. So whether a
zero-paired boot launches the dash or the MFG launcher is decided in xam
(inferred, not checked).

`xebuild_folder/17559/_jtag.ini` differs from `XeBuild/_build/17559/_jtag.ini`
only in `[zephyrbl]` (CB/CD 4580 instead of 4558). The Falcon lines are the
same.

## Native -t jtag2 (2026-12-23)

**Where.** The user's instruction: "you should do it in the actual
repository we have for xebuild", meaning `xebuildBugFix`, not the
`jtag2/xeBuild-reBuild` copy.
- The work is on a new branch, `jtag2`, from master 5feef3f0, in its own
  worktree (`xebuildBugFix-jtag2`). The main checkout has your
  uncommitted work (12 files and `tools/bb_check.py`). That stays
  untouched.
- The worktree uses the main checkout's pinned toolchain
  (`TC_BIN=../xebuildBugFix/tools/toolchain-4745/mingw32/bin`).
- All changes are under `XEBUILD_FIXES`. README.md lists them under
  "JTAG2".

**What changed in xeBuild** (13 files):
- **`-t jtag2`:** builds with the JTAG type plus `jtag2On`, and reads
  `_jtag2.ini`.
- **Built-in files:** `defJtag2Payload` (0x200 bytes) and `defJtag2Chain`
  (0x2804 bytes, the template with its `JTG2` trailer).
  `payload_jtag2.bin` and `jtag2chain.bin` in `bin/` replace them, but
  only both together.
- **The vault fill and placement:** `placeJtag2Chain` makes the two
  `XeCryptHmacSha` calls of `kvEncrypt`, then copies the chain to 0xF7D000
  in `buildFlash`.
- **CF/CG:** the JTAG slot's CF/CG are copied from the system update when
  there are no files (`suCopyBl`). It refuses any version but 17559.
- **SMC:** the two jtag2 SMCs are now known by CRC (`smc.c`).
  `smcHasJtag2Dma` refuses a classic JTAG SMC.
- **Phase 2:** `FILE_JTAG_CB_B` and `locJtag2Split` (20 files, so
  `XB_ADDONS` is 20 with fixes on).
  - A 10-line `[<console>bl]` selects it.
  - The CB_B is checked by `checkBl` like the other CBs.
  - It's encrypted by `cbbEncrypt` with zero pairing. The console's
    pairing is saved and restored around that call, for the paired CB.
  - The JTAG CD is keyed from the CB_B.
  - The first chain must end before 0x70000.

**The generator side:**
- `jtag2/tools/native_blobs.py` writes `jtag2/out/native/`:
  - `payload_jtag2.bin`, sha256 227035270878e24c…, the same as h3kvraw's
    `payload.bin`;
  - `jtag2chain.bin`, f4a271c3c330c2c6…;
  - `jtag2_builtin.c`, 11196bdeab2998e6…, the C arrays.
- Its asserts check three things:
  - The template is the same under two fake CPU keys.
  - Filling it with the real key gives `h3kvraw`'s `jtag2raw.bin`.
  - Its 0x20 key bytes are zero.
- `build_image.py` gained `native` and `native-split`.
  `image_check_j2.py` gained the same two modes.

**Checks** (offline):
- `make check` with fixes off still gives 10dac648….
- The win32fixes build compiles with no warnings: `xeBuild_jtag2.exe`,
  sha256 a74ca21527e933b9….
- **`out_native2.bin`** (sha256
  35da0e163c0208d75dfb9a6eba52e0b5df770fff46aa6576675d0f80e0f72e47) passes
  `image_check_j2.py native`. The log shows:
  - the built-in stage 0 and chain;
  - the JTAG CF/CG copied from the SU;
  - "ARGON_DATA JTAG2" and "jtag hack found in SMC binary";
  - CF/CG 17559 in both slots, LDV 1;
  - the chain at 0xF7D000;
  - both CG overflow files, and no `[rawpatch]`, addon or error.
- `out_native2.bin` gets all of h3kvraw's image checks:
  - ECC;
  - the PLAN.md §2 layout;
  - the stage 0, the SMC and the patches;
  - the SMC config block pages and their ECC;
  - CF slot 0: slot byte 0, word 0x21C = 0, CD 5770 gives 0xD000;
  - CF slot 1: the fused LDV and pairing.
- **Against `out_h3kvraw.bin`**, the flashed image: the two differ only in
  67 pages, all of them FS files (crl, dae, secdata, the FS table). An
  earlier native build matches both outside those pages too.
- **Guards and overrides:**
  - Both files in `bin/`: they're read, and the image doesn't change.
  - Only one file: refused.
  - A classic JTAG SMC: refused.
  - A template with nonzero vault bytes: refused.
- **Classic `-t jtag`** (h3kvraw's `[rawpatch]` build) with the new exe
  still passes `image_check_j2.py h3kvraw`, and equals `out_h3kvraw.bin`
  outside the FS files.
- **`out_split_noflash.bin`** (sha256 68ae128d2c877e43…) is phase 2, **not
  for flashing**. Its first chain is CB_A 5774, CB_B 5774, CD 5774 and CE
  1888, ending at 0x6E770.
  - Each decrypts with xeBuild's key derivation to `common/`'s plaintext,
    with CB_A and CB_B pairing/LDV zero.
  - The CB_B key is HMAC(CB_A key, nonce ‖ CPU key ‖ CB_A header without
    its flags). CB_A 5774's flags are 0x1800, the 15572+ method.
  - Everything outside 0x8000-0x70000 and the FS equals `out_native2.bin`.
  - CD 5774's CF slot choice isn't modelled (W7.2).
- **Secrets:** 136 files were scanned for the CPU key and the vault digest
  and RC4 key (raw, hex, C-array forms). None was found. The new source
  and arrays are free of them.

**`out_split5774.bin`** (2026-12-23, the user's request): built with the
jtag2 exe from the main `xebuildBugFix` checkout (now on branch `jtag2`;
sha256 d30b13fb35ad6b51…, the same code as a74ca215… apart from its link
timestamp).
- Command: `build_image.py native-split full out_split5774.bin -v2`.
  `-v2` is xeBuild's most verbose log, a new option.
- sha256 5f9fdfeaf822b32ba6d98de7c3bc4a6b4d660c69f883f3604096d948faf27ffa.
- It passes `image_check_j2.py native-split`. It equals
  `out_split_noflash.bin` outside the FS files.
- **Not for flashing:** W7.1 to W7.3 were open. The user flashed it anyway
  (H5): it doesn't boot. W7.2 explains why (W7 static checks, below).
- The log was sent to the user as `build_out_split5774_shared.log`, with
  these masked: the CPU key and fuse lines 3-6, the pairing, MAC, serial,
  console ID, motherboard serial, DVD key, reset key and manufacturing
  date. The unmasked log stays in `work/xebuild`.
- **W7.1 lead** (inferred from xeBuild's reading of the CB headers,
  `showExpectedFuses`; not checked against the CB code):
  - CB 5770: seq 0x01050018, cseq 5, accepts fused CB sequences 4 and 5.
  - CB_A 5774: seq 0x010c0ad8, cseq 12, accepts 4, 5, 7, 8, 10 and 12.
  - This fits the user's statement that 5774 boots on more fused CB LDVs.

**Not checked:**
- the room guard's error path (no input big enough);
- update mode.

## W7 static checks (2026-12-23)

H5 (`out_split5774.bin`) didn't boot, not even to MFG mode (the user's
report). These checks are static: capstone disassembly of `common/`'s
plaintexts, in scratch, not hardware results. Addresses are offsets in each
bootloader.

**Result: H5 stops in CD 5774, before the HV runs.** CD 5774 has no
zero-pairing path for the CF, and both CF slots fail its checks. The CB_A,
CB_B and CD crypto is right.

- **W7.4, CB_A 5774 to CB_B: OK.**
  - The CB_B key is HMAC-SHA(CB_A key, CB_B nonce ‖ CPU key ‖ CB_A header
    0-0xF with its flags zeroed), at CB_A 0x898-0x924. This is xeBuild's
    `cbbEncrypt` 15572+ path.
  - Then RC4 from CB_B+0x20, and a RotSumSha check against CB_A+0x39C (it
    traps at 0x9B0 on failure).
- **CB_B 5774, zero-paired: OK.**
  - Entry 0x410 sets flag 0x20 and clears 0x600.
  - In its fuse routine (0x6798), four zero pairing qwords set flag 0x1 and
    skip the per-box HMAC (0x6A30-0x6A4C).
  - The CD key is HMAC(CB_B key, CD nonce), with no CPU key and no flag
    test (0x70BC-0x70E8). CB 5770 adds the CPU key when paired
    (0x6E14-0x6EC8). This matches the user's point: zero pairing changes
    the CD crypto only for a single CB.
  - CB_B writes pairing qwords 0 and 1 to CD+0x20 and CD+0x28 (0x71DC,
    0x71E0), so CD+0x20 is 0.
- **W7.1, fused CB LDV: passes on this Falcon zero-paired only (inferred).**
  The user (2026-12-23, after H5c): this Falcon's fused CB LDV is 4, and
  a retail-paired 5774 chain needs exactly 12. Only equality with 0x3B1
  sets CB_B flag 8 (0x6944-0x6958). Where a paired chain then stops
  without flag 8 isn't found statically: flag 8 isn't tested in CB_B's
  paired path, it goes into BldrFlags at 0x6B10.
  - CB_A 0x718-0x748 and CB_B 0x6944-0x6980 pass if no CB fuse is blown,
    if the fused sequence equals the header's byte 0x3B1, or if its bit is
    set in the mask at 0x3B2. Otherwise they panic.
  - CB_A and CB_B 5774: cseq 12, mask 0x0AD8 (4, 5, 7, 8, 10, 12). CB
    5770: 5 and 0x0018 (4, 5); CB 5771: 7 and 0x0058.
  - The Falcon boots CB 5770 and CB 5771, so its fused sequence is 0, 4 or
    5. That's inferred from which CBs boot; fuse line 2 wasn't read. Both
    5774 CBs accept any of those.
  - New in CB_B 5774 (0x6984-0x69B8): if flag 0x20 is clear, the type byte
    is 1 and sequence 4, 5, 7 or 8 is fused, it traps. The entry sets 0x20,
    so this is skipped (inferred from register flow: r29 is CB_B's own
    header).
- **W7.2, CD 5774: fails with xeBuild's JTAG CF.**
  - **HMAC.** The CF loader (0x690, called at 0xE44 for each slot) runs the
    RSA check (0x81C), then a two-entry CF revocation list (0x638, digests
    at CD+0x5040). Then it always checks HMAC-SHA(CPU key, CF 0-0x21F)
    against CF+0x220 (0x830-0x868). CD 5770 skips that check when flag
    0x1 is set (0x780).
  - **Expected word.** It's always (CD+0x20 word & ~0xFF) | the fused CF
    LDV (0xD04-0xD24; the fuse read is at 0x948, which also traps unless
    flag 0x10 is set). CD 5770 uses 0 when flag 0x1 is set (0xC10-0xC34).
    With CB_B zero-paired, CD 5774 expects 0x000000LL, where LL is the fused
    CF LDV.
  - **Slot gate** (0x86C-0x8E0), the same as CD 5770's:
    - the slot byte must equal the slot index;
    - with CF flag 0x4000 (CF 17559 has it): the word equal to the expected
      value gives 0x4000|0x8000; expected + 1 gives 0x4000 alone, which is
      the fuse path, as with CD 5770; anything else is rejected.
  - **No slot accepted.** 0xE60 compares the raw CD+0x20 word with the
    expected word and traps if they differ (here 0 against LL).
  - **H5** (scratch `cf_hmac.py`; it prints booleans and the LDV only):
    - slot 0 (JTAG CF): word 0, no valid HMAC (`cfEncrypt` with keep=1
      leaves xeBuild's filler at 0x220);
    - slot 1: valid HMAC, but the console's pairing in its word;
    - both are rejected, and 0xE6C traps, since LL is 1, not 0.
    - So nothing after CD ran, and no fuse path could be reached.
  - **Fuse writes.** CB_A, CB_B and CD 5774 have none, other than CB_B's
    fuse-block setup stores at 0x6718/0x671C. CB 5770 has the same at
    0x6628/0x6630 (a scan of direct stores to the fuse block).
  - The revocation list is CF 4532 and CF 4548 (the user, 2026-12-23), so
    CF 17559 isn't on it.
  - The CF's RSA digest (RotSumSha, 0x7E0-0x7FC) covers CF 0-0x1F and
    0x330 to the end. So 0x20-0x32F (nonce, slot byte, pairing/LDV word,
    HMAC, signature) can change without breaking the signature.
- **W7.3, SFCX: passes for direct addressing.** No SFCX address
  (0xEA00C000) is built in CB_A, CB_B or CD 5774 (a scan of immediates),
  the same as CB/CD 5770. Same limit as W1.3: pointers kept in data.

**What a fix needs (not done; the user's decision).** For a split first
chain, the JTAG CF must be paired the way CD 5774 checks it:
- slot byte 0;
- word 0x000000LL, where LL is the fused CF LDV;
- the CPU-key HMAC at 0x220.

CD 5774 then gives 0xD000, the flags CD 5770 gives today, so the boot fuse
path stays closed. LL = fused + 1 would open it. So the image check must
compare LL with the LDV computed from fuse lines 7-11, not only with
xeBuild's value. AGENTS.md's fuse rule (word 0 at 0x21C) is written for CD
5770 and would need a CD 5774 line.

**HV header word 0x14.** CD 5774 stores its expected word there (0xEB4):
0x000000LL instead of the 0 that CD 5770 stores when zero-paired. In the
17559 HV, the boot path `sub_3100` calls `sub_A120` first (0x3114).
`sub_A120` reads the fuses and rewrites the word's LDV byte from them
(0xA3AC-0xA3B4). So the HV sees 0x000000LL after either CD. The only other
readers are `HvpKeysSaveBootLoader` and `HvpKeysSaveSystemUpdate` (update
only, no code callers). `HvpGetVersions` reads word 0x10, not 0x14 (scratch
IDB scan, 8 sites).

## Split chain's JTAG CF paired for CD 5774 (2026-12-23)

The user said yes to the fix ("Yes, implement it").
- **xebuildBugFix** (branch `jtag2`, uncommitted, under `XEBUILD_FIXES`):
  - `keys.c` `cfEncrypt`: keep 2 keeps the slot byte and the pairing (0,
    as `checkBl` left them), writes `xb.cfLdv` at 0x21F, and adds the
    CPU-key HMAC at 0x220, as keep 0 does.
  - `build.c` `encodeBls`: the JTAG CF uses keep 2 when there's a JTAG
    CB_B, and logs "jtag2: pairing the JTAG CF for the split chain's CD,
    LDV n". The single-CB chain still uses keep 1.
  - README's split-CB line says so.
  - `make check` still matches 10dac648…; the fixes build has no warnings.
    It's now `work/xebuild/xeBuild_jtag2.exe` (sha256 326e54ca573ba87c…).
    The previous one is kept as `xeBuild_jtag2_d30b13fb.exe`.
- **`image_check_j2.py native-split`** now models CD 5774:
  - `cd5774_slot`: the HMAC check, then CD 5770's slot gate. Slot 0 must
    give 0xD000, and slot 1 must be rejected.
  - The JTAG CF's word must equal the log's LDV and slot 1's.
  - `fused_cf_ldv` reads lines 0 and 7-11 of `nand_data/fuses.txt` (XeLL's
    print) the way CD 5774's 0x948 does, with a self-test. Without that
    file, the check prints NOT FOR FLASHING.
- **`out_split5774b.bin`** (`build_image.py native-split full
  out_split5774b.bin -v2`): sha256
  dea3c345ca9ee2a3d2931cf39c58d72b56f3afc9355f7543f3d09f5a65cb098b.
  - It passes `image_check_j2.py native-split`. The JTAG CF has slot byte
    0, pairing 0, LDV 1 and a valid CPU-key HMAC, and CD 5774 gives 0xD000.
  - Against H5 (`out_split5774.bin`), only 0x7021F-0x7022F (the CF's LDV
    byte and HMAC) differ, plus the FS area, which differs between any two
    builds.
  - **Not for flashing yet:**
    - LDV 1 is xeBuild's, read from the NAND's CF ("setting LDV from image
      to 1"). It hasn't been checked against the console's fuse lines 7-11.
      If the fused LDV were 0, LDV 1 would open the boot fuse path.
    - AGENTS.md's fuse rule still says word 0 at 0x21C (CD 5770). It needs
      a CD 5774 line (the user's file).
- **Regression:** the single-CB native build (`out_native3.bin`) passes
  `image_check_j2.py native`, and equals `out_native2.bin` below the FS.

## Newest single CBs and SMCx (2026-12-23)

**The user's goal:** "i want the zero paired first chain to be
5771/6750/1923/4578 so we can boot it on *all* single CB phats" (PLAN.md
W6). Static checks only (capstone on `bl_blobs/`, scratch disassembly):
- **Headers** (sequence; allow mask): 5771 7; 4, 5, 7. 6750 7; 5, 7. 1923
  7; 1, 2, 4-7. 4578 7; 3-7. Each covers every sequence its board's CBs in
  `bl_blobs/` use.
- **Zero pairing:** all four have CB 5770's site (flag 0x1 when the four
  pairing qwords are zero): 0x69C0, 0x70C8, 0x7380, 0x55A8.
- **0xB0 check**, new in 5771 (0x6900-0x6930): it panics if header byte
  0x3B0 is 1, flag 0x20 is clear and fuse line 2 nibble 4 or 5 is set.
  Every CB sets 0x20 at entry (0x40C-0x41C), so it's skipped (inferred).
- **CD 8453** has CD 5770's zero-paired CF path (0xC80-0xCA4). Its slot
  gate isn't checked.
- **Blocker:** these CBs (and 1940, 4579, CB_B 5774) reset the
  southbridge just before the CD, in 5771's routine 0x6DA8 (called at
  0x71F8). It rewrites the PCI BARs from a table at CB+0x90C0. It zeroes
  21 registers, among them SFCX_DPHYSADDR 0xEA00C01C and SFCX_MPHYSADDR
  0xEA00C020: the DMA targets the JTAG SMC arms at power-on. It also writes
  and clears a device at 0xE4000000. CB 1921, 4580, 5770 and 6723 don't
  have it, which is why today's first chain keeps the SMC's arming. With
  the newer CBs, the trigger's DMA would go to PA 0 (inferred).
- **Re-arming is out** (the user): "the GPU closes off its JTAG port as
  part of hwinit, so i don't think the re-arm is going to work".
- **All CBs in `bl_blobs/`, by script:** every single CB with sequence 6
  or higher has the reset (1922, 1923, 1940, 4571, 4572, 4578, 4579, 5771,
  6750, 6751, 7373, 7375). Every one with 5 or lower doesn't (1888-1921,
  4540, 4558, 4580, 5761-5770, 6712, 6723, 8192). Every CB_B has it (31
  files, 1925 to 16128). So JTAG2 needs a single CB with sequence 5 or
  lower. It covers the consoles classic JTAG covers (inferred from the
  masks), and no split chain can trigger.
- Not built; no hardware result.

**SMCx support in `smc_jtag2.py`:** per-SMC profiles. The F/Z/J outputs
are unchanged: `smc_jtag2.bin` 182fc055…, `smc_jtag2_dry.bin` 0ab0afa9….
- The Xenon hook (IDA 8051 on a scratch copy): dispatch 0x0851 →
  0x2DC0. It fires `mov 0xF5,#7` at 0x2DD3 if iRAM 0xB4-0xBB holds the
  signature 00..07 (code 0x2EEB) and IRCON.2 is set. Then `clr IRCON.2`,
  `code_2E35` and the reply at 0x08AC. Table at 0x2EF3; zero area
  0x2F5C-0x2FF8.
- The patch: DMA PAs at 0x2F2F/0x2F37, `ljmp 0x2F60` at 0x2DD3, and the
  delay stub at 0x2F60, which returns to 0x2DD6 with R0 = 0xBC and A = 0.
- Checks: the interpreter now models the Xenon path (acall/ret, movc,
  bits, carry). Stock and patched end in the same state on four runs
  (another command, IRCON.2 clear, no signature, armed); only the armed
  run starts the DMA, and it disarms. `ida/w2_smc.py` (now profile-aware)
  decodes the Xenon stub as built, and finds no other reference into the
  zero area.
- Output (from `SMC_blobs/SMCx.bin`, crc32 c69f53a0): `smc_jtag2_x.bin`
  sha256 bc515698743f9e9ecc4824c1a332d7679a58ec3360b08b056cdc2ee16be3d788
  (crc32 of [4:] 2d0e93c5), `smc_jtag2_x_dry.bin` 860e44f3…. Built to the
  scratchpad only, not to `jtag2/out/`. Not flashed.
- xebuildBugFix accepts it unchanged (`smcHasJtag2Dma` is a byte search;
  `pat2` detects the hack). Its known-modified list would only add a log
  label.

## H5b diagnosis and a retail-paired first chain (2026-12-23)

**H5b** (`out_split5774_ldv8.bin`, the user's report): POST `10 11 12 15
18 19 1B 1C 1D 1E 5A 5B 64 68 69 FF`.
- The 5774 bootloaders post nothing (no POST writes found in them). So
  after the 1BL codes come the HV's 5A 5B, the kernel's 64 68 69, and FF.
- Phase1Initialization posts 0x69 at 0x80061108 and 0x6A at 0x80061114.
  The one call between them is `XeKeysInitialize` (0x80061110), which
  calls `HvxKeysInitialize`. So it dies before the RTC trigger, and the
  chain never ran. H1 (CB/CD 5770) gets past this to 0x6A.

**Cause (static, scratch IDB copy, `hvkeys.py`/`bigkey.py`).**
`HvpKeysInitialize` calls `TheBigAnnoyingHvKeyFunction`, which re-verifies
the CB from flash and machine-checks on any failure.
- It checks the CB_A: 1BL-key HMAC, RotSumSha and the RSA signature.
- If the CB_A's flags have 0x800 (split CB), it re-derives the CB_B key as
  HMAC(CB_A key, CB_B nonce ‖ K ‖ the CB_A header without flags) and
  compares the CB_B's RotSumSha with CB_A+0x39C.
- K is chosen at 0x71CC-0x71F0: if BldrFlags has 0x1 (zero-paired, MFG
  mode), K is a zero key; otherwise it's the 16 bytes at HV 0x20 (the CPU
  key, inferred).
- CB_A 5774 is retail (flags 0x1800, bit 0 clear), so it keys the CB_B
  with the fused CPU key (0x8C0), and so does xeBuild. CB_A decrypts its
  CB_B, then the HV's check with the zero key fails: POST FF.
- CB 5770 has no 0x800 flag, so H1 never reached this branch. A zero-paired
  split chain needs an MFG CB_A (flags bit 0, which keys the CB_B with the
  zero key; glitch2m's `cba_9188_mfg.bin`).

**Retail-paired first chain (the user's request: "properly paired like it
would be on a retail 17559 machine").** xebuildBugFix, branch `jtag2`,
uncommitted, under `XEBUILD_FIXES`:
- `build.c` `FILE_JTAG_CB_B`: `cbbEncrypt(..., 0)`, as a retail split-CB
  image does. The CB_B gets the console's pairing at 0x20, CB_LDV 0
  (xeBuild's default), and HMAC(CPU key; CB_B key ‖ 0x20-0x2F ‖ SMC
  checksum) at 0x30. CB_B 5774's paired path (0x6A50-0x6B0C) checks exactly
  that HMAC, needs flag 0x10 and an SMC of 0x3000/0x3800, and doesn't use
  the CB_LDV byte.
- `keys.c` `cfEncrypt` keep 2: the console's pairing, the CF LDV and the
  CPU-key HMAC, with slot byte 0. CD 5774 then expects (CB_B pairing word
  & ~0xFF) | the fused LDV, which is that word.
- README: the split-CB line says the first chain is paired.
- `make check` still matches 10dac648…; the fixes build has no warnings.
  `work/xebuild/xeBuild_jtag2.exe` is now sha256 3e019a955d9d8a1f…. The
  326e54ca… exe (H5b's build) was overwritten; it's this source minus the
  pairing change.

**`out_split5774_paired.bin`** (`build_image.py native-split full
out_split5774_paired.bin -v2 8`): sha256
5ea86915db7356eabb48a35ad1450f7955bc1b709af22053000387a242ddca67.
- It passes `JTAG2_FUSED_CF_LDV=8 image_check_j2.py native-split`. The
  check now expects the paired chain:
  - CB_B: the known-good image's pairing, and its SMC HMAC recomputed;
  - JTAG CF: the same pairing, LDV 8, valid HMAC; CD 5774 gives 0xD000;
  - slot 1 is now valid too (0xE000) and has the same CF and in-slot CG.
    Both slots have 0x8000, so neither is the fuse path.
- Against H5b, only CB_B 0x20-0x3F (0xA020-0xA03F) and the JTAG CF
  0x21C-0x22F differ below the FS.
- **What changes on the console:** BldrFlags 0x1 is now clear, so 17559
  boots in retail mode, not MFG. If the trigger misses, it would reach the
  retail dashboard, not the MFG launcher. Same rules: no network, no update
  media.
  - W1.6's boot-time blow path is `XeKeysLockSystemUpdate`, gated by 0x4000
    set and 0x8000 clear. 0xD000 keeps it closed, as in every other image.
  - The flag-0x1 tests W1.6 listed take their retail branches. W1.6 found
    none of them reaches a blow path.
- **New for the chain, untested:** retail mode, and BldrFlags 0x20 (set
  by CB_B 5774). The HV tests 0x20 in `HvpKeysInitialize`, `sub_75B8` and
  `HvpKeysSetKey`. The ex-KV route's `HvpKeysExLoadKeyVault` tests no
  BldrFlags.

**`out_split5774_ldv8.bin`** (2026-12-23, the user's request). The user
says the test machine has **fused CF LDV 8** (their statement, not a fuse
dump). Every earlier image took LDV 1 from the NAND's CF ("setting LDV from
image to 1"). So both CFs in them carried LDV 1, not the fused 8.
- Command: `build_image.py native-split full out_split5774_ldv8.bin -v2 8`.
  The new last argument passes xeBuild's `-o cfldv=8`; the log says "LDV
  was already set to 8".
- sha256 8964b81271edc907f6915110867d24fd3f2bda80614a3a62d63fcd11dfadc1eb.
- It passes `JTAG2_FUSED_CF_LDV=8 image_check_j2.py native-split`:
  - JTAG CF: slot byte 0, pairing 0, LDV 8, valid CPU-key HMAC. CD 5774
    gives 0xD000 and rejects slot 1.
  - Slot-1 CF: the console's pairing, LDV 8 (the AGENTS.md rule for the
    paired CF). The CD can't take it for the fuse path, because its
    pairing isn't zero.
  - Virtual fuses: lines 0-6 as the known-good image's, lines 7-11 decode
    to 8.
  - Log: built-in stage 0 and chain, "jtag hack found in SMC binary",
    CF/CG 17559 in both slots, LDV 8, both CG overflow files, no errors.
- Against `out_split5774b.bin`, only these differ below the FS: 0x7021F-0x7022F
  and 0x8021F-0x8022F (each CF's LDV byte and HMAC), and 0x95038-0x9503B
  (virtual fuse line 7).
- **AGENTS.md:** its fuse rule still says the JTAG CF's word at 0x21C is 0
  (CD 5770). Here it's 8, as CD 5774 needs. A CD 5774 line is the user's
  to add.
- Tool changes:
  - `build_image.py`'s optional `cfldv` argument (0-80).
  - `image_check_j2.py` reads the LDV from either log line.
  - The check compares only virtual fuse lines 0-6 with the known-good
    image's, and checks that lines 7-11 decode to that LDV. The slot-1 CF's
    LDV must equal it, with the pairing as the known-good image's.
  - The fused LDV comes from `nand_data/fuses.txt` or from
    `JTAG2_FUSED_CF_LDV` (the user's statement). The LDV 1 images still
    pass as before.

## Chain in the SMC config block? (2026-12-22, static)

The user asked about moving the chain out of the patch area into the SMC
config block, whose spare pages are unused. Nothing was changed.

- **The room**: block 0x3DF (NAND 0xF7C000). xeBuild writes the 0x400-byte
  config padded with FF to 0x1000 (pages 0–7, `addSmcConfig`,
  `xeBuild-reBuild/src/image_write.c:984`). In `out_h3kv.bin`, pages 8–31
  (0xF7D000–0xF7FFFF, 0x3000 bytes) are fully erased. The h3kv chain is
  0x27F4, so it fits with about 0x800 to spare. The patch area has the same
  headroom today (0x37FC of 0x4000 used). Using pages 2–7 as well, which
  hold FF data with xeBuild-written spare, would give 0x3C00.
- **Not through `smc_config.bin`**: `extractSmcConfig` cuts the input to
  0x400 bytes (`SMCCFG_SIZE`, `build.c:1207`), and `addSmcConfig` copies
  only those 0x400 bytes.
- **Through `[rawpatch]` instead** (the user's pointer). It needs no source
  change and no post-build step.
  - Each entry is `name,offset`. It goes in the version folder's ini
    (`filelist_ini.c:676`) or on the command line as
    `-8 name,offset[;…]` (`mode_build.c:313`). There are up to 16 entries,
    and the offset takes `0x` hex (`myatou32`).
  - The file is read from the version folder (`xb.dataDir`, the `-f`
    folder; `loadInputFile`, `build.c:724`). A path with a `:` is used as
    it is.
  - `buildFlash` copies the file into the user image after the SMC config
    and the FS table (`build.c:4033`). The only check is
    `off + size <= userSize`.
  - `finalizeImage` then computes the ECD for every page that isn't fully
    erased (`image_write.c:1255`, `pageErased`), so the new pages get
    valid ECC.
  - Their other spare bytes stay FF: no block number or type. That memory-mapped reads
    don't care is inferred.
  - `buildImage` → `buildFlash` is also the update-mode path
    (`mode_update.c:670`). So a `[rawpatch]` in the version folder's ini
    should survive `xebuild update` (inferred; W6).
  - `-a jtag2` survives only if update mode rebuilds the addon list with it.
  - The H3kv log has "[rawpatch] label not found in ini" and no bad blocks.
- **The neighbours** (`image_write.c` offset helpers):
  - 0x3DD is the manufacturing data (0xF74000);
  - 0x3DE is the statistics settings (0xF78000), which the kernel rewrites
    at run time;
  - 0x3E0+ is the bad-block spare area. Small-block NANDs erase one 16 KB
    block at a time, so rewriting 0x3DE doesn't touch 0x3DF.
- **Who reads or writes 0x3DF**:
  - The SMC reads its config from there itself. Its address table is at
    `SMCfzj` 0x24DF, with 3-byte entries such as `00F7C0`, matching xeBuild's
    `SMCCFG_OFFSET_*` (that it's one entry per NAND type is inferred).
  - No 17559 kernel or xam code builds an address from 0xF6–0xF8 with
    `lis`/`addis`/`oris`, and none uses block number 0x3DC–0x3DF (scratch
    scan).
  - Not ruled out: a writer that computes the address from the flash
    geometry (for example through the flash pass-through IOCTL), and the
    SMC itself writing its config.
- **Against FullChain's 0xF80000**: that's the first spare block (0x3E0).
  `SfcxAllocateSpareBlockReplacement` can hand spare blocks out at run time
  (inferred from the name, not disassembled). 0x3DF is reserved, not a
  spare, so it is the safer of the two.
- **What would change**:
  - `CHAIN_NAND` 0x92000 → 0xF7D000;
  - `WINDOW_NAND` 0x90000 → 0xF70000, so stage 0 maps 0xC8F70000;
  - `jtag2.bin` and `-a jtag2` go away, and the patch area is back to stock.
    The "jtag2 is the last addon" rule goes with them;
  - the chain becomes a `[rawpatch]` file at 0xF7D000 in the version
    folder. It holds the CPU-key-derived vault bytes, so that folder is
    console-specific and stays untracked;
  - the image check looks for the chain at 0xF7D000;
  - the HV stub stays as it is: it reads freeboot in real mode at
    `0x80000200_C8090000`.

  Stage 0 has never read flash that high through the memory map on
  hardware (FullChain's 0xC8F90000 is emulator-only). An `h3kv` build with
  the moved chain tests that by itself: D0 is posted only after the copy
  and the pivot, and `out_h3kv.bin` is the known-good fallback.
- **Assessment**: with `[rawpatch]`, the move needs only xeBuild inputs, as
  now. It frees the patch area and drops the addon-order rule. It doesn't
  gain room: about 0x800 is left either way, or 0xC00 more if the chain
  starts at 0xF7C400.

**Built: `out_h3kvraw.bin`** (2026-12-22, at the user's request). It
passed on hardware: the dashboard and XeLL on the first try (the user's
report, hardware log).
SHA-256 `6f3affadf8ab4aeed70b8112cf667b8e148a7f1e473a5c20d6269a40b9ec281a`.

- **Generator** (`jtag2_chain.py`, variant `h3kvraw`): `h3kv`'s chain,
  written as `jtag2raw.bin` (0x27F4 bytes, sha256 `85de5a5f…`), with a new
  stage 0 (`payload.bin` sha256 `22703527…`).
  - Stage 0 differs from `h3kv`'s in exactly two words, asserted: the map
    address (0xC8090000 → 0xC8F70000) and the copy source
    (0x7FED2000 → 0x7FEDD000). `walk` replays it: the map, a 32-bit copy of
    0x9FD words to 0x3A06F9E0, then the pivot.
  - Every earlier variant's hashes are unchanged.
- **Build** (`build_image.py h3kvraw full out_h3kvraw.bin`): the version
  folder's `_jtag.ini` gets `[rawpatch]` `jtag2raw.bin,0xF7D000` before
  `[security]`, the file goes in `17559j2/`, and there's no `-a jtag2`.
  - The log: "found (1) 'jtag2raw.bin' offset: 0x00f7d000", the copy to
    0xf7d000 with length 0x27f4, and no addon.
  - Otherwise as H3kv: the external payload, an unknown SMC with the JTAG
    hack found, CF/CG 17559 in both slots, LDV 1, both CG overflow files,
    and no errors.
  - The CPU key isn't in the logs.
- **Check** (`image_check_j2.py … h3kvraw full …`): passes.
  - The patch area is the stock file, FFFFFFFF and count 0.
  - Block 0x3DF: the config page equals the known-good image's, and the
    chain is at 0xF7D000, then erased to 0xF80000.
  - All 28 written pages have the right ECC, and the block isn't bad.
- **ECC rule** (17559 `SfcxEncodeECC`, 0x800969F0, scratch disassembly):
  - The ECD covers the data and the spare's first 102 bits as stored,
    including byte 12's low 6 bits (the block type), and keeps those bits.
    xeBuild's `calcEcd` does the same.
  - FullChain's `nand.calculate_ecc` zeroes the block type first, so it
    is right only for type 0. The 20 chain pages have an FF spare (block
    type 0x3F, block number FFFF), so the check now uses the kernel's rule
    (`image_check_j2.ecd`).
  - Every written page of `out_h3kv.bin` (47 of them typed) and of this
    image matches it.
  - Stage 0 reads the chain through the memory map, and H3kvraw's boot
    shows those reads succeed with the FF spare. Not checked: whether
    anything else, for example the kernel's flash driver, looks at those
    spare fields later.
- **Against `out_h3kv.bin`** (the last flashed image), the only page
  differences are:
  - stage 0 (0x200);
  - the patch area (0x92000–0x95000, where the addon was);
  - the chain (0xF7D000–0xF7F800);
  - `crl.bin`, `dae.bin`, `secdata.bin` and FS-table pages. Those carry the
    build time (`crlEncrypt`, `daeEncryptOne` and `secdataPrepare` take a
    date), and `out_h3` and `out_h3post` differ in the same pages.
- **Risk before flashing**: the first memory-mapped flash read this high on
  hardware. A failure would have shown as 0x6A with no D-code. The boot
  passed, so it didn't happen.

## FullChain `mfg-mode` branch review (2026-12-22, static)

The user asked for a review of FullChain's `mfg-mode` branch (948a749), to
see whether it boots MFG mode without a pre-filled `extended.bin`.

**What the branch does.** It uses the same mechanism as H3kv, with the
vault coming from flash instead of RAM:
- `make_extended.py --cpu-key …` writes `extended.bin`: a 0x4000-byte
  vault sealed with the CPU key, holding the crafted AV key at 0xA18. It
  writes only that slot's 0x390 bytes, and adds a random 8-byte confounder
  at 0x10.
- The user installs that file on the console's flash filesystem. Phase1's
  `XeKeysExLoadKeyVault` loads it.
- `--mfg-mode` then drops the image mapping, both `HvxKeysExSetKey` calls
  and the boot-animation suspend.

For JTAG2 the flash file can't work: the trigger (0x80061124) comes before
Phase1 loads the vault (0x800611D4). H3kv already does the branch's job
without the file: it builds the vault in RAM and loads it itself. Our
chain already skips the animation suspend too (`xell_flash`). So the
branch brings nothing new to apply.

**No route without a sealed vault** on a zero-paired (MFG-mode) 17559 boot.
All of this is asserted by `jtag2/tools/ida/h3_exkv.py` (part 6):
- `HvpKeysExSetKey` needs HV flag 0x100, so a vault must already be
  created or loaded. Keys 0x103–0x108 also need privilege 8 (IPTV
  signup).
- Only `HvpCreateImageMapping` fills the privilege table (a displacement
  scan for r2+0x16940 finds only the mapping and the two unmaps). The
  mapping checks a signature over the image info (`sub_29A68` at
  0x2CB08), so the image's flags can't be edited.
- In MFG mode the mapping takes only images with flag 0x2 or 0x4 (the
  manufacturing bits; `ida/h3_mfg.py`). ATTU (0x10010000) has privilege 8
  but no manufacturing bit. 17559 `xam.xex` (0x20000106) has both
  manufacturing bits but only privilege 0. No xex in this folder has both
  a manufacturing bit and privilege 8. I can't check every signed xex
  there is.
- The key slots are packed end to end: key 0x102 ends exactly where 0x103
  starts (0xA00). No other key's write can reach 0x103.
- The vault lives at HV address 0x76_01EE4000 (`sub_270` + 0x4000), which
  is RAM PA 0x01EE4000 behind the HV's protection address bits. A device
  DMA, like the SMC's, can't plant plaintext key bytes there (inferred).

So on 17559, in MFG mode, slot 0x103 can only be filled by a vault sealed
with the CPU key. That vault either comes from flash (the branch) or is
built at run time (H3kv). A boot that doesn't need the CPU key would need
a different HV bug, or a paired first chain (open question 1's reasoning).

**Checkout note.** On 2026-12-22 at 10:23, after the H3kv build (10:09),
the `Xbox360FullChain` checkout was switched from `jtag2` to `mfg-mode`.
`mfg-mode` has no `dma.py`, so `jtag2_chain.py` now stops with a message
naming the branch. The user switched it back to `jtag2` (2d8feb2) the same
day. The generator's self-checks pass again, every variant's hashes match
the earlier builds, and `out_h3kv.bin` still passes `image_check_j2.py`.

## Ex-KV route (2026-12-22, static)

**Why it works** (`jtag2/tools/ida/h3_exkv.py`, all asserted):
- `HvpIptvSetSessionKey` takes slot 0x103 at [r2+0x16398] + 0xA18, the
  extended key vault, and reads its first word as the key size. It makes
  no privilege or flag test. The HV's slot tables (0x10FA4, 0x10FC0) put
  0x103 at 0xA00 + 0x18 and 0x104 at 0xD90 + 0x18, both fixed 0x390.
- `HvpKeysExLoadKeyVault` (syscall 0x4F; kernel stub 0x80108550) gates on
  HV flags 0x2 and 0x1 set and 0x100 clear. It needs a 4 KB-aligned buffer
  of exactly 0x4000 bytes. `sub_3280` also wants it in PA
  0x40000–0x20000000 and 128-byte aligned. It copies the buffer into the
  vault and keeps it if `sub_3760` accepts it. It sets 0x100 either way.
- `sub_3760` is the KV check, keyed by the 16 bytes at HV 0x20. `sub_75B8`
  checks the flash KV with it, so that key is the CPU key (inferred).
  `exkv.verify`, a model of it, **accepts the console's real KV with the
  CPU key** and rejects a flipped bit or a wrong key. The script prints
  only pass/fail.
- At the trigger: 0x2 is set (`XeKeysInitialize`, before the trigger). 0x1
  is set because fuse line 0's low 56 bits are nonzero: the image's
  virtual fuses hold the retail value (pass/fail printed only), and
  `sub_A120` fills its array from the SoC fuses at HV init. That index 0
  is line 0 is inferred. 0x100 is clear, because only the vault
  create/load set it, and the kernel calls those after the trigger
  (0x800611C8, 0x800611D4).

**The chain** (`jtag2_chain.py` route `exkv`, `exkv.py`): D0, affinity,
temp page, stub copy, D1, then:
- `memset(temp, 0, 0x4000)`;
- copy the crafted key (0x720) to temp+0xA18 and the digest to temp+0;
- `XeCryptRc4(rc4 key, 0x10, temp+0x10, 0x3FF0)`;
- D2, `HvxKeysExLoadKeyVault(0x04010000, 0x4000)`, then **POST its status
  byte**, `KeStallExecutionProcessor(1.5 s)`;
- D3, then the controlled input and `HvxIptvSetSessionKey` as before, DF,
  `DbgBreakPoint`.

Self-checks: every block decoded against the intended calls and arguments.
`check_vault` replays the vault steps on the chain's own bytes and requires
the KV model to accept the result, with slot 0x103 holding the key (cqw 36,
input 0x120). Negative tests catch a swapped digest and RC4 key, one
changed key byte, and a status record with the wrong LR. FullChain's route
(`h2`, `h3`, `h3post`, `h3map`) is byte-identical to before.

| Image | SHA-256 | Chain |
|---|---|---|
| `work/xebuild/out_h3kv.bin` | `17b35fb1f9986717a9f6c8db26c152da9694bbbf218cad29eb1e24e9974ac8c9` | `h3kv`: ex-KV route, HV lands on the freeboot stub |
| `work/xebuild/out_h3kvpost.bin` | `7332697a8c19ea79da8be701fc614ae6727c7d2b08dade8febd6f3a4e872d54c` | `h3kvpost`: ex-KV route, HV lands on the POST stub (DE, spin) |

Both pass `image_check_j2.py`. In the system area each differs from H3
(`out_h3.bin`) at NAND 0x200 (stage 0's copy length) and the chain pages
0x92200–0x94A00. No CPU key in any log. Each `jtag2.bin` holds 0x20 bytes
derived from the CPU key.

**Reading H3kv** (eject power-on):

| POST after 6A | Meaning |
|---|---|
| D2, **00**, D3, 10, 11, then XeLL | the vault loaded, the overflow took, freeboot ran. H4 is next |
| D2, 0A, … DF | the HV refused the vault (my model or the run-time RC4 is wrong) |
| D2, 02, … DF | a flag gate (0x2 or 0x1 clear, or 0x100 set) |
| 00, D3, DF | the key loaded but the IPTV call still returned: an earlier exit (6003–6006) |
| 00, D3, then nothing | the HV didn't come back. Flash `out_h3kvpost.bin`: DE means it ran our stub |

The status byte is held 1.5 s. D0, D1 and the stub's 10/11 may be too
short for the reader.

## H3 diagnosis (2026-12-22, static)

DF is posted only when `HvxIptvSetSessionKey` returns. `HvpIptvSetSessionKey`
(HV 0x30B70) has five error exits before its RSA call. Each returns through
the intact saved LR: 0xC8006003 (session index), 6004 (key slot), 6005 (input
length isn't the slot's key size), 6006 (page crossing), 6007 (crypt
failed). An empty slot 0x103 gives 6005. The chain that leads there, each
step asserted in `jtag2/tools/ida/h3_mfg.py`:

1. **The zero-paired boot sets HV manufacturing mode.** HV flag word
   `dword_30` has one writer, `sub_3830` (or/andc), and no caller ever
   clears bit 0x8. `sub_7310` (from `HvpKeysInitialize`, before the
   trigger) leaves 0x8 clear only when the header flags (`word_6`, the
   BldrFlags) have 0x0001 clear and 0x0002 and 0x0008 set. Its other paths
   set 0x8 (with or without 0x200). CB 5770 sets 0x0001 when its pairing is
   zero. H1's MFG launcher is the kernel-side sign of the same flag. Also
   in that test: KV+0x18, the KV's ManufacturingMode byte (inferred).
2. **MFG mode refuses ATTU.** `HvpCreateImageMapping` 0x2CC98: with 0x8
   set, an image whose flags & 6 (the XEX manufacturing bits) are 0 gets
   0xC0000156. FullChain's ATTU image info has flags 0x10010000.
3. **No mapping, no keys.** `HvpKeysExSetKey` needs `sub_B100(8)` for key
   IDs 0x103..0x108. That's jt1[0x28] = 0x2AFB8, which tests entry 8 of the
   privilege table at r2+0x16940. `HvpCreateImageMapping` fills the table
   from image flag bits 8+n, and ATTU's 0x10000 is n = 8. Without it,
   0xC8000002, and slot 0x103 stays as `XeKeysExCreateKeyVault` zeroed it.
4. Then `HvpIptvSetSessionKey` returns 0xC8006005 and the chain posts DF.

Ruled out: HV flags 0x1 (fuse line 0's low 56 bits, retail-fused) and 0x2
(`HvpKeysInitialize`, called by `XeKeysInitialize` at `Phase1Initialization`
0x80061110, before the trigger at 0x80061124, with no branch). FullChain's
SMC target passed in neoxe, which suggests its emulated boot was retail-mode
(inferred).

**H3m probe.** Chain variant `h3map`: `h2`'s chain up to
`HvxCreateImageMapping`, then a 0x60-byte `cf_dispatch` record that calls
`HvxPostOutput` with the mapping's r3 still live (POST shows the low byte),
then `DbgBreakPoint`, so the code stays up. The generator decodes every
block, checks the record's words, and rejects a record with the wrong LR or
function (negative tests). Status bytes the mapping can return
(`h3_mfg.py` lists every 0xC… constant in the function and its callees):

| POST | Status | Meaning |
|---|---|---|
| **56** | 0xC0000156 | MFG mode refused the image (or HV bit 0x2 clear, ruled out above) |
| 00 | success | the mapping worked: the diagnosis is wrong; probe the key calls next |
| 02 | 0xC0050002 | media-ID check (`HvpCompareXGD2MediaID`) |
| 01, 03, 04, 05, 0D, 18, 21, 25, 2B, 41, 61, 7B | others | see `h3_mfg.py`'s table |

| Image | SHA-256 | What |
|---|---|---|
| `work/xebuild/out_h3map.bin` | `3fc56415d67f35246e50025f8161853d4332ed23fa540796e4ca9313a258baf4` | H3m: chain `h3map` |

It passes `image_check_j2.py`. In the system area it differs from the H2
retry at NAND 0x200 (stage 0's word count) and in the chain pages. xeBuild
zero-fills the patch area to the next 0x1000 boundary, so pages
0x94600–0x94E00 are FF here and 00 in H2. The FS area differs as before.
`payload.bin` `870407eed88650433c857eaa56969949e37da3599786c8d37cedecfe3e876ac6`,
`jtag2.bin` `9789a675823379863f0409ca67841fc84559865a86afbcbe9cdb5d95adc803b0`.
The other variants' hashes are unchanged.

## H3 images (2026-12-22)

Built with the fixed stage 0 (32-bit copy) and the full W2 SMC. Both pass
`image_check_j2.py`. In the system area each differs from the H2 retry
(`out_h2dw.bin`) only in stage 0 (the copy's word count) and in the chain
pages at NAND 0x92200–0x94A00. In the FS area they differ in the
build-dated security files and the FS timestamps.

| Image | SHA-256 | Chain |
|---|---|---|
| `work/xebuild/out_h3.bin` | `b1a54bcda28320681b790810060ee946c4814714ba8bd14da56e23b8a3074a0b` | `h3`: the full chain; the HV returns into the freeboot stub (copy NAND 0x90000's 0x1000 bytes to 0x1C000000, POST 10/11, jump) |
| `work/xebuild/out_h3post.bin` | `0631d9d605cb6f7e03241d9b4471a0909327adea5b32ea04462c9cb14899a6e4` | `h3post`: the full chain; the HV returns into the POST stub (POST DE, then spin) |

**What to expect** (PLAN.md H3):
- **`out_h3.bin` with eject**: up to 0x6A, maybe D3, then 10 11 from the
  HV stub, then XeLL on screen. A slow reader may miss short codes, as in
  the H2 retry.
  - **DF** means `HvxIptvSetSessionKey` returned: the overflow didn't
    take, and the chain stops at `DbgBreakPoint`.
  - **A stop on D3** means the HV call never returned and never reached
    the stub (a crash in the HV, inferred).
  - **10 or 11, then a stop** means the stub ran but freeboot didn't get
    going. Next would be `h3post` and freeboot's entry state (PLAN.md §6).
- **`out_h3post.bin`**: DE means the HV ran our code. It's only needed if
  `out_h3.bin` fails after D3.
- Neither chain reaches `XeKeysLockSystemUpdate`. From the stub on, it's
  classic JTAG: freeboot, then XeLL (eject) or the 1BL reboot into the
  second chain (power button, H4), the path the known-good image boots.

## Stage-0 copy fix (2026-12-22)

s0entry passed and s0copy didn't, so stage 0 fails between its entry and
the end of `memcpy`: in `MmMapPCISpace`, in the reads from the flash
window, or in the writes to 0x3A06F9E0. Static findings
(`jtag2/tools/ida/h2_probe.py` and the IDB):
- **The map is proven.** `HalpFlagsInitialization`, called from
  `HalInitializeSystemPhase0` on every boot, calls `MmMapPCISpace(0xC8000000)`
  and reads the flash header through the window. Its gate is
  `XboxHardwareInfo` bit 0x20000, assumed clear on this Falcon (inferred).
- **The destination is mapped.** `KiInitializeKernel2` creates the Phase1
  thread with `ExCreateThread(…, 0x8000, …)`: a 32 KB stack.
  `MmCreateKernelStack` puts an unmapped guard page below each stack
  (`MiAllocateMappedMemory` flag 4). With the frames measured near
  0x3A075000, the stack is 0x3A06D000–0x3A075000, which is FullChain's
  chain base. The chain's copy at 0x3A06F9E0–0x3A071F94 is inside it
  (inferred).
- **The reads differ.** Both flash readers that run on hardware use 32-bit
  loads only: `HalpFlagsInitialization` (a `lwz` loop) and the HV's
  `CopyBy64` (two `lwz` per 8 bytes, despite its name). Every `memcpy` path
  does `dcbt` on the source, and the aligned path reads with 8-byte `ld`.
  So `memcpy` stalling on the flash MMIO is the likely cause (inferred).
- `KeStartupProcessors` (before the trigger) gives processors 1–5 two
  16 KB stacks each. They're separate allocations, each with its own
  guard, so they don't touch the Phase1 stack.

**Fix**: `XeCryptBnDw_Copy` (0x80111720, `lwz`/`stwx`, r3 src, r4 dst, r5
words) in `memcpy`'s place. `cf_preload_r5_r4_r3_exit_r11` passes r31, r29
and r30, so those three words become src 0x7FED2000, dst 0x3A06F9E0 and
0x96D words. The function word changes too. Nothing else moves. The walker
now gives map(0xC8090000), dwcopy(0x7FED2000 → 0x3A06F9E0, 0x96D), pivot.
A stage 0 with src and dst swapped back walks differently, and the check
catches it. The s0 probes are rebuilt from the `memcpy` stage 0, so their
hashes are unchanged.

New `payload.bin` hashes: `h2` `73cf6479b30d7618fa860872bd6c2527e055209d5144b2f50d1c05b99cb95ac7`,
`h3` `0e2ba945e733b81bc2ae575a50acf3c993f20bc830a00eee93ea4db7563914e9`,
`h3post` `47ccf3badc6c15dc9ccbb05c8e4a229cfa937361967ee58d3a52a87315120d0d`.
`jtag2.bin` is unchanged.

| Image | SHA-256 | What |
|---|---|---|
| `work/xebuild/out_h2dw.bin` | `45bcfef57fa1ee4cca7b974b5a7aca5b60e0b6b5e9755eeab1ea570a2036437d` | H2 retry: `h2` with the fixed stage 0 |
| `work/xebuild/out_s1copy.bin` | `0edd60362c7d400154e757dc631b7fced886d6b1ea658a4d01eddc9c198390b9` | backup probe: the fixed copy, then the post loop (B4, then 00 while powered) |

Both pass `image_check_j2.py`. In the system area each differs from H2 only
at NAND 0x200. In the FS area they differ in the build-dated security files
and the FS timestamps.

**Reading the results**:
- H2 retry:
  - **6A D0 D1 D2 D3, then a stop**: stage 0 and the kernel-side chain work.
    H3 is next.
  - **A stop between markers** names the failing call.
  - **6A, then nothing**: flash s1copy.
- s1copy:
  - **00 while still powered**: the 32-bit copy works, so the pivot or the
    chain's start fails.
  - **6A while powered**: the reads still fail. Test the map and a single
    word read on their own next.

## H2 bisection probes (2026-12-22)

H2 stopped at 0x6A. H1 went on past it, and the two differ only in the
DMA's data address, so the write at 0x00873E00 reaches something live. Not
known: which step after the DMA fails. Stage 0's steps are the return into
it, `MmMapPCISpace`, the `memcpy` from the flash window, `pivot_r31`, then
the chain's D0.

**Static findings** (`jtag2/tools/ida/h2_probe.py`, IDB):
- `MmMapPCISpace` uses only r3. It writes one PTE (r3's 64 KB | 0x351) and
  returns 0x7FED0000 + (r3 & 0xFFFF), as stage 0 assumes.
- `memcpy` reads its source with `ld` (8-byte loads), with `dcbt` hints. It
  uses no VMX and no `dcbz`.
- The HV reads flash at boot through 0x80000200_C8000000 with `CopyBy64`
  (`sub_1F60`, `sub_1B10`, `TheBigAnnoyingHvKeyFunction`). (Correction,
  2026-12-22: `CopyBy64` builds each 8 bytes from two 32-bit `lwz` reads,
  so it is *not* evidence that 8-byte flash reads work. See Stage-0 copy
  fix.)
- The kernel's flash driver DMAs into locked, cached buffers with no cache
  flush or invalidate (`SfcxStartFlashPassThrough`). So inbound DMA is
  likely coherent with the CPU caches (inferred).
- `HvpPostOutput` (syscall 0xD, HV 0x2540) posts r3 << 56 and returns 0.
- `b .` at 0x80071670 (`KiBugCheckDebugBreak`) is the probes' spin.

**The probes** (`jtag2_chain.py` `PROBES`; same full SMC, `h2` chain and
addon as H2). Both park the boot at the trigger, before
`XeKeysLockSystemUpdate`, so neither reaches the fuse path:

| Image | SHA-256 | Stage 0 |
|---|---|---|
| `work/xebuild/out_s0entry.bin` | `4d6103ef69c85bec5a2abc4a56ed58981490e55221e8ed2f58172f0599a7f418` | `rest29`, `HvxPostOutput(D8)`, `HvxPostOutput(D9)`, spin. Its first 0x80 bytes (the entry and the `rest29` record) are H2's. |
| `work/xebuild/out_s0copy.bin` | `9aeacd8e4493d2740130ac963ddcc45d7c5da722cb1b6c868b8a715d8575d3c9` | H2's stage 0 with one word changed: after the `memcpy` the last record returns into `HvxPostOutput` instead of `pivot_r31`, posting `memcpy`'s return (DEST 0x3A06F9E0): E0, then 00 forever. |

**Checks**:
- `jtag2_chain.py` `walk` runs each stage 0 through the gadgets (listings
  in `h2_probe.py`, `w1_gadgets.py`). It models the RTC reply as unknown
  bytes at page+0x60..0x6F:
  - H2: map(0xC8090000), memcpy(DEST, 0x7FED2000, 0x25B4), pivot;
  - s0entry: post D8, post D9, spin;
  - s0copy: map, the same memcpy, post E0, then post 00 forever.
- Negative test: a stage 0 that enters `call_stack_rest28` straight from
  the return reads the reply window, and the walker fails.
- `image_check_j2.py` passes on both. Each differs from H2 in the payload
  page and in what changes every build: `crl.bin`, `dae.bin` and
  `secdata.bin`, which hold the build date encrypted (`keys.c`
  `secdataPrepare`, `daeEncryptOne`), and the FS table timestamps. Nothing
  reads those before the trigger. H1 and H2 matched there only because
  they shared a build timestamp (inferred).

**Reading the results**:
- s0entry:
  - **6A D8 D9, then stop**: `HalSendSMCMessage` returned into stage 0. The
    first chain's stack PA and frame layout, the DMA timing and coherence
    are all right. Flash s0copy next.
  - **6A, then nothing**: stage 0 never ran. Either the first chain's stack
    isn't at 0x00873E00 with this layout, or the CPU doesn't see the DMA in
    time. That needs a design change.
  - **H1's 6C 6D …**: the DMA didn't take on this boot.
- s0copy:
  - **6A E0 00**: the map and the flash read work, so H2 fails in
    `pivot_r31` or at the chain's start.
  - **6A, then nothing**: the map or the 8-byte reads through the kernel's
    flash window fail. The chain has to reach RAM another way.

## W4 images (2026-12-22)

Built by `python jtag2/tools/build_image.py <variant> <full|dry> <out>` in
`work/xebuild`. Checked by `python jtag2/tools/image_check_j2.py <image>
<variant> <full|dry> <log>`; both pass.

| Image | SHA-256 | SMC | Chain | For |
|---|---|---|---|---|
| `work/xebuild/out_h1.bin` | `178fc4cd98fb3c9c70eea95af9692eae533962798921cadddd3321d426c9b2d8` | `smc_jtag2_dry.bin` (data to 0x04018000) | `h2` (never runs) | H1 |
| `work/xebuild/out_h2.bin` | `06393037a13e3b9a500b9a2fbc1d3d6419d926da009a69e97f0a94f509b2b7b8` | `smc_jtag2.bin` (data to 0x00873E00) | `h2` | H2 |

H1 and H2 differ in two raw pages only: the SMC, and the first page of
CB 5771, which holds the SMC HMAC.

**Log** (`build_out_h1.log`, `build_out_h2.log`; the two differ only in the
SMC checksum and the file names):
- external payload, read verbatim (no size patch);
- `data_j2/smc.bin`: "unknown SMC found", "jtag hack found in SMC binary!";
- CF/CG 17559 as ini lines 4-5 (0x70000) and 8-9 (0x80000);
- LDV 1, the dump's pairing (not all zero);
- `jtag2.bin` 0x2B7C bytes, "added 0x2b78 bytes to patches via 1 external
  patch files", 0x35BC in total;
- both CG overflow files (`sysupdate.xexp1` for slot 0, `xexp2` for slot 1).
  Both are logged at raw offset 0xE4000, as in the probe build, whose two
  chains both booted. So it's the FS base, not an overlap (inferred).
- built-in freeboot (0xD40, version string 17559);
- no errors; the only warning is the missing user ini.

**Image** (`image_check_j2.py`):
- ECC right on all 1824 pages of NAND 0..0xE4000; no bad blocks.
- PLAN.md §2 layout with CF/CG 17559 in both slots.
- Same as the known-good image: the flash header, KV, CB/CD/CE
  5770/5770/1888, virtual fuses and XeLL.
- Same as the probe image (booted on hardware):
  - freeboot;
  - the slot-1 CG;
  - the slot-1 CF, apart from xeBuild's `-norandom` filler;
  - CB 5771/CD 8453, apart from CB 0x30-0x3F. That field is the SMC
    HMAC, HMAC-SHA(CPU key, CB key | CB 0x20-0x2F | smcChecksum), and it's
    recomputed for this image's SMC.
- NAND 0x200 is `h2`'s stage 0, and the SMC decrypts to the W2 SMC.
- The patch area is the stock file, then `jtag2.bin`, then xeBuild's
  FFFFFFFF and count. The chain is at NAND 0x92000.
- CF slot 0: slot byte 0, word 0, so CD 5770 gives 0xD000. Its code equals
  slot 1's and the extracted CF's.
- CF slot 1: slot byte 1, LDV 1, pairing and LDV equal the known-good
  image's.
- Negative tests: the H1 image checked as `full` fails at the SMC; a chain
  byte flipped (with its ECC fixed) fails at the patch area.

**Changes since the last flashed image** (the probe, `df2327ec…14df3fb`):
- The JTAG CF/CG go from 4532 to 17559, so the first chain boots retail
  17559 zero-paired.
- The SMC is the W2 SMC: dry in H1, full in H2.
- `payload.bin` is `h2`'s stage 0.
- Patches: `jtag2.bin` (`h2`) instead of `jtag2pa`.
- CB 5771's SMC HMAC follows the new SMC.
- The FS gets the 17559 overflow as `sysupdate.xexp1`, and new timestamps.
- Unchanged: the first-chain CB/CD/CE, KV, virtual fuses, LDV, pairing,
  freeboot, XeLL and the second chain.

**What to expect.**
- **H1**: the first chain's POST codes, then 17559's up to 0x6A and on past
  it (the DMA goes to scratch, the reply comes late). Then the MFG launcher's
  red/green front-panel pattern. If it stops at 0x6A, the late reply or the
  DMA itself is the problem. Retry with a clean SMC (`smcnocheck`) to
  separate the two (PLAN.md H1).
- **H2**: up to 0x6A, then D0 D1 D2 D3, then a stop (`DbgBreakPoint`; what
  happens after it isn't known).
  - The red/green pattern, or H1's codes after 0x6A (6C 6D 6E 6F 70 77 78
    79), instead means the trigger missed.
  - A stop at 0x6A with no D0 means stage 0 or the pivot failed, or the
    DMA landed too late.
  - A stop between markers names the failing call.
- Both: no network, no update media. Going back needs the NAND programmer
  and `nand_data/updflash.bin`.

## W3 chain (2026-12-22)

`python jtag2/tools/jtag2_chain.py [bin_dir] [out_dir] [addons before
jtag2 ...]` reads the stock `xebuild_folder/17559/bin/patches_falcon.bin`.
It writes to `jtag2/out/w3/<variant>/`:

| Variant | What runs | Chain (ROP + data) | Patches total | `payload.bin` SHA-256 | `jtag2.bin` SHA-256 |
|---|---|---|---|---|---|
| `h2` | up to D3, then `DbgBreakPoint` | 0x25B4 (0x1B50 + 0xA4C) | 0x35BC | `127da9106b08f43cb9312188605d2778ebfbeb3d18b33843f25e3b70664c62ea` | `ad47f80a34a9781c7371b155aa8df2870c72860beb80cf3ad744239aa2b5e6fa` |
| `h3` | full; HV lands on the freeboot stub | 0x2AF4 (0x2090 + 0xA4C) | 0x3AFC | `39b847471f9df7d291a9bba4646e7272af9897467dbd56e0f60589b6ef4da5ce` | `3ef9c75ab0a06a565dd2a83bf62222c5ee4f531b9471ef7a8ef33ff2fe64ffad` |
| `h3post` | full; HV lands on the POST stub | 0x2A9C (0x2090 + 0x9F4) | 0x3AA4 | `d871efc60aa1fcc18415afe434c4d515525e78c86e3c0c3d96284b3a46cafc9f` | `f76231f08c50b25c9b368f8fb1d97df6a14c2c111a301fa00397dfb5962272b8` |

(The `payload.bin` hashes above are the `memcpy` stage 0 that H2 flashed.
Since the stage-0 copy fix they're different; see that section.)

The patches limit is 0x4000. Each chain sits at NAND 0x92000 and is copied
to VA 0x3A06F9E0, ending at 0x3A0724D4 at most, below the live page
0x3A074000.

- **Stage 0** is FullChain's, with four words changed:
  - map 0xC8F90000 → 0xC8090000;
  - memcpy source 0x7FED0000 → 0x7FED2000;
  - destination 0x3A06D000 → 0x3A06F9E0;
  - the chain length.

  The pivot target (r1 = 0x3A06F9F8) is unchanged.
- **Chain**: landing record, then the ROP, then the data. The ROP's call
  blocks are, in order:
  1. POST D0
  2. FullChain's affinity prologue
  3. temp alloc
  4. stub memcpy to PA 0x04018000
  5. POST D1
  6. key vault, game region memcpy, `HvxKeysSetKey`
  7. POST D2
  8. image info memcpy, image mapping, key memcpy, `HvxKeysExSetKey` ×2
  9. POST D3
  10. (`h3`/`h3post` only) controlled input memcpy, `HvxIptvSetSessionKey`,
      POST DF
  11. `DbgBreakPoint`

  The data is FullChain's segment with an empty XeLL path, then the HV
  stub. The private key's q top qword is 0x80000000_04018000; only it and n
  differ from FullChain's key.
- **HV stub** (`h3`): `ex_code` with its own constants: POST 0x10, copy
  0x1000 bytes from 0x80000200_C8090000 to 0x80000000_1C000000 with
  `dcbst`/`icbi`/`sync`/`isync` per word, POST 0x11, `blr` to freeboot.
  `h3post`: POST DE, then a spin.
- **Checks** (`jtag2_chain.py`):
  - FullChain's chain is decoded block by block against its known call
    sequence before it's sliced.
  - The finished ROP is decoded and compared with the intended calls and
    arguments.
  - Every kernel-text word in the ROP is a W1-checked gadget or function,
    or `HvxPostOutput`.
  - Stage 0 differs from FullChain's in exactly the four words above.
  - The key differs only in q's top and n, and n = p·q for both keys.
  - The stub's words match capstone (PPC64), and an interpreter runs it:
    posts, the 0x400 copied words with a flush after each, and the jump.
  - xeBuild's addon append is modelled. The leading FFFFFFFF ends set 4,
    the four sets equal the stock ones, the freeboot slots fit, and the
    chain is in the 64 KB window and in the stage-0 copy range.
  - The output is deterministic. With all 8 stock addons before `jtag2`,
    `payload.bin` doesn't change.
  - Negative tests are caught: two swapped slices, a broken stub branch
    (by both capstone and the interpreter), and a wrong stage-0 source.
- **IDB**: no new kernel address. `w1_gadgets.py` (all gadgets and
  functions) and `w1_probe.py` (`HvxPostOutput` and its callees) were rerun
  and pass.
- **Inferred, not proven**:
  - that 17559 posts no D-codes of its own;
  - that the temp page PA 0x04010000–0x0401FFFF is free at the trigger
    (FullChain, emulator only; W1.4);
  - that the unused Phase1 stack below 0x3A074000 is mapped and free
    (FullChain's emulator run);
  - that the L1 data cache writes through, so the HV fetches the stub that
    memcpy wrote. FullChain's HFS+ chain relies on the same for XeLL on
    hardware.
  - What `DbgBreakPoint` does on a retail kernel isn't known (a bugcheck,
    probably). H2 reads only the markers before it.

## W2 SMC (2026-12-22)

`python jtag2/tools/smc_jtag2.py` reads `SMC_blobs/SMCfzj.bin` (CRC
`c507f5ba`, the same as the dump's SMC and reBuild's "ARGON_DATA JTAG") and
writes to `jtag2/out/`:

| File | Data PA | Spare PA | SHA-256 | For |
|---|---|---|---|---|
| `smc_jtag2.bin` | 0x00873E00 | 0x04018000 | `182fc055fc591745e7724237fbf674767d8cf71a0d822ba0539bed58347d1b2c` | H2 onwards |
| `smc_jtag2_dry.bin` | 0x04018000 | 0x04018000 | `0ab0afa9f744111e1d94e15693154f0d50a351e1f1e6671de906d2c06fa657b8` | H1 |

- **What changes**:
  - the two DMA PAs (table values at 0x2EF5 and 0x2EFD);
  - 0x2D81 becomes `ljmp 0x2F10`;
  - an 18-byte stub at 0x2F10–0x2F21 that starts the DMA, waits 131,848
    machine cycles (DMA start to the hook's exit, against 3 in the stock
    hook), restores R0/A and jumps back to 0x2D84.
- **Checks** (`smc_jtag2.py`):
  - plaintext input with a known CRC;
  - the table, hook and zero-area bytes, found exactly once;
  - no absolute ljmp/lcall/`mov DPTR` into the zero area;
  - only the expected bytes change;
  - xeBuild's `pat1`/`pat2`, reset-limit, no-eject and no-blink patterns
    are unchanged.
  - An 8051 interpreter runs the hook in the stock and the patched blob:
    armed, unarmed and for another command. The patched blob ends the same
    way (A = 4, R0 = 0xBA, flag cleared, one write of 7 to 0xF5), with the
    delay before the reply.
  - Negative test: a wrong outer branch offset, a wrong restore of A or R0,
    or a wrong resume address each fail the checks.
  - It also passes on `SMCaud.bin` (output to scratch only).
- **IDA check** (`ida/w2_smc.py`, IDA's 8051 decoder on fresh copies):
  - the stub and the patched hook decode to the listing's mnemonics,
    lengths and operands;
  - no code reference into the zero area 0x2F0B–0x2FF7 comes from outside
    it in the stock blob, and only 0x2D81 → 0x2F10 in the patched one.
  - Passed for both files.
- **xeBuild** should log "unknown SMC found" (the CRC changes) and then
  "jtag hack found in SMC binary!" (`pat1` at 0x2D7C), from
  `xeBuild-reBuild/src/smc.c` `smcCheck`. Not built yet: that's W4.
- **Inferred, not proven**:
  - that SFR 0xF5 is the SFCX command register;
  - that the scratch page 0x04018000 is free at the RTC query (FullChain,
    neoxe only);
  - the delay's real length (the SMC clock is unknown).
  - H1 exercises all three without the exploit: the DMA goes to scratch
    and the boot should continue to the MFG launcher.

## Probe image (W1.9, 2026-12-22)

`work/xebuild/out_probe.bin`, SHA-256
`df2327ec001d2c9adc9b89b421db6e71344e83966439a2e302f405ef414df3fb`. Flashed
and run by the user on 2026-12-22 (hardware log).

**Build.** It's built in `work/xebuild`, an untracked copy of
`xebuild_folder` whose data folder holds only the dump (as
`nanddump.bin`), `cpukey.txt` and `xell-2f.bin`. The other files in
`xebuild_folder/data` (`secdata.bin`, `crl.bin` and so on) would have
overridden the dump's own. The 1BL key comes from `1blkey.txt`. (Correction,
2026-12-22: xeBuild prints both keys in its log anyway. The CPU key has since
been redacted from every log in `work/xebuild` (`build_image.py`). The 1BL key
may stay; it isn't console-unique, the user's call.) The command:

    xeBuild.exe -t jtag -c falcon -d data_probe -f 17559 -a jtag2pa -norandom -noenter -v out_probe.bin

`out_base.bin` (SHA-256 `fca28bf5…98af`) is the same build without
`-a jtag2pa`, made right before it. The copies of the keys and the dump were
deleted afterwards; the logs stay in `work/xebuild/` (they hold the
pairing and the console's network data).

**Log (AGENTS.md checklist).**
- Built-in payload and freeboot, no external payload.
- The SMC is the dump's: "known modified SMC found, type: ARGON_DATA JTAG
  v4.1(2.03)", "jtag hack found in SMC binary!".
- CF slot 0 has CF/CG 4532 and slot 1 has CF/CG 17559. LDV 1 and the
  pairing come from the dump's CF.
- Patches: 0xA40 plus 0x84 from `jtag2pa.bin`, 0xAC8 in total.
- The CG overflow goes to `sysupdate.xexp1`/`xexp2` as normal. No errors.
- Against `build_base.log`, only the addon lines differ.

**Image** (`jtag2/tools/image_check.py`, passes):
- Every PLAN.md §2 offset has the expected magic, build and size.
- The patch area is stock plus the addon entry, and fits freeboot's 0x1000
  slots (set 4: 0x6D4).
- Only one raw page (NAND 0x91A00) differs from `out_base.bin`, and its ECC
  is right.
- The payload, SMC and virtual fuses are identical to the known-good
  image's.
- CF slot 0: slot byte 0 and word 0, so CD 5770 gives 0xD000.
- CF slot 1: pairing and LDV equal the known-good image's.

**Changes since the known-good image.**
- The second chain moves from 13604 to 17559: CF/CG 17559, the 17559 patch
  sets and the 17559 flash files.
- `launch.xex`/`lhelper.xex` and `xell-2f.bin` come from `xebuild_folder`.
- The probe addon.
- The first chain, SMC, payload, KV source, LDV and pairing are the same.
- `-norandom` still stamps `crl.bin`, `dae.bin`, `secdata.bin` and the
  filesystem table with the build time, so rebuilds differ there.

**What to expect.**
- The boot runs as today up to the second chain, then 17559's own POST
  codes up to 0x6A.
- Then it cycles A0 xx A1 xx A2 xx A3 xx B0 … C3 xx, 36 s a cycle.
- If it stops anywhere before A0, the 17559 second chain itself didn't
  boot. `out_base.bin` (no probe) would separate that.
- The probe never returns, so going back needs the NAND programmer and the
  known-good image.

## Open questions

1. **The first chain (2026-12-22, from H3). Closed: zero-paired, by the
   ex-KV route.** H3kv booted (the user's report), so the paired first
   chain isn't needed. The reasoning, as written before the ex-KV route,
   in case a later console needs it: the
   zero-paired chain can't run the IPTV exploit: its MFG flag (header bit
   0x0001) makes the HV refuse the ATTU mapping, and nothing clears HV bit
   0x8 later in the boot. The fix that keeps the exploit is to boot the
   first chain paired, the way a retail Falcon boots. That would be the
   console's own CB 5771/CD 8453 with the paired CF/CG 17559, whose LDV
   equals the fused LDV. This is FullChain's own SMC-target setting. It
   changes PLAN.md's goal, xeBuild's JTAG layout (the 0x8000 chain) and the
   fuse-safety argument (CD 8453's slot logic, not CD 5770's), so it needs
   your decision. Not yet checked: CD 8453's slot and LDV rules, how to
   place the chain without an xeBuild source change, and the Phase1 stack PA
   on a retail-mode boot.

## Hardware log

| Date | Image SHA-256 | Change since last | Result (user's report) |
|---|---|---|---|
| 2026-12-22 | `df2327ec001d2c9adc9b89b421db6e71344e83966439a2e302f405ef414df3fb` (`work/xebuild/out_probe.bin`) | from the known-good `d6d91d88…a957`: second chain 13604 → 17559 (xeBuild 17559 classic JTAG from the dump), plus the `jtag2pa` probe | The first chain boots, then the payload (10 11), then the 17559 second chain to POST 6A, then the probe cycles. The user powered off after about 4 cycles. Raw sequence below. |
| 2026-12-22 | `178fc4cd98fb3c9c70eea95af9692eae533962798921cadddd3321d426c9b2d8` (`work/xebuild/out_h1.bin`, H1) | from the probe `df2327ec…14df3fb`: JTAG CF/CG 4532 → 17559, the W2 dry-fire SMC, `h2` stage 0 and `jtag2.bin` (W4 images above) | **H1 passed.** "We made it to mfg mode, i saw the classic light pattern." Raw POST sequence below. The user didn't say whether network and update media were disconnected. |
| 2026-12-22 | `06393037a13e3b9a500b9a2fbc1d3d6419d926da009a69e97f0a94f509b2b7b8` (`work/xebuild/out_h2.bin`, H2) | from H1: the full W2 SMC (data to PA 0x00873E00 instead of 0x04018000), and CB 5771's SMC HMAC | **H2 failed: stuck at 0x6A**, no D-codes. Raw POST sequence below. |
| 2026-12-22 | `4d6103ef69c85bec5a2abc4a56ed58981490e55221e8ed2f58172f0599a7f418` (`work/xebuild/out_s0entry.bin`, H2a) | from H2: stage 0 only (the probe), plus the build-dated security files and FS timestamps | **Passed**: 6A, then DA D9 and a stop. Raw POST sequence below. |
| 2026-12-22 | `9aeacd8e4493d2740130ac963ddcc45d7c5da722cb1b6c868b8a715d8575d3c9` (`work/xebuild/out_s0copy.bin`, H2b) | from H2: one stage-0 word (the probe), plus the build-dated security files and FS timestamps | **Failed: stuck at 0x6A.** The final 00 is the user powering off (the user's note). Raw POST sequence below. |
| 2026-12-22 | `45bcfef57fa1ee4cca7b974b5a7aca5b60e0b6b5e9755eeab1ea570a2036437d` (`work/xebuild/out_h2dw.bin`, H2 retry) | from H2: stage 0 copies with `XeCryptBnDw_Copy` instead of `memcpy` (4 words at NAND 0x200), plus the build-dated security files and FS timestamps | **Passed: ends on D3.** "My POST code reader is slow, so if D0 through D2 are quick it might not catch them." Raw POST sequence below. |
| 2026-12-22 | `b1a54bcda28320681b790810060ee946c4814714ba8bd14da56e23b8a3074a0b` (`work/xebuild/out_h3.bin`, H3, eject) | from the H2 retry: chain `h3` (the full chain and the freeboot stub), stage 0's copy length | **Failed: ends on DF.** `HvxIptvSetSessionKey` returned; the overflow didn't take. Raw POST sequence below. |
| 2026-12-22 | `3fc56415d67f35246e50025f8161853d4332ed23fa540796e4ca9313a258baf4` (`work/xebuild/out_h3map.bin`, H3m) | from the H2 retry: chain `h3map` (stops after the image mapping and posts its status byte), stage 0's copy length | **Ends on 56: `HvxCreateImageMapping` returned 0xC0000156**, the MFG-mode refusal (STATUS.md, H3 diagnosis). "looks like we ended up at 0x56 and will need to use a paired chain". Raw POST sequence below. |
| 2026-12-22 | `17b35fb1f9986717a9f6c8db26c152da9694bbbf218cad29eb1e24e9974ac8c9` (`work/xebuild/out_h3kv.bin`, H3kv) | from H3: chain `h3kv`, which sets the IPTV key by loading an extended key vault instead of the ATTU mapping (ex-KV route), stage 0's copy length | **Passed (H3 and H4).** Power button: boots to the dashboard. Eject: XeLL. "I flashed H3kv, pressed the power button, and it booted to dash. forgot to test with XeLL first, but that works too." No POST sequence was sent. The user didn't say whether DashLaunch loaded, or whether network and update media were connected. |
| 2026-12-22 | `6f3affadf8ab4aeed70b8112cf667b8e148a7f1e473a5c20d6269a40b9ec281a` (`work/xebuild/out_h3kvraw.bin`, H3kvraw) | from H3kv: the same chain, moved from the `jtag2` addon to xeBuild's `[rawpatch]` at NAND 0xF7D000 (SMC config block). Stage 0 maps 0xC8F70000 and copies from 0x7FEDD000 (two words). The patch area is back to stock | **Passed.** "it worked first try on both XeLL and dashboard". No POST sequence was sent. DashLaunch, network and update media weren't mentioned. |
| 2026-12-23 | `5f9fdfeaf822b32ba6d98de7c3bc4a6b4d660c69f883f3604096d948faf27ffa` (`work/xebuild/out_split5774.bin`, H5) | from H3kvraw: built by xebuildBugFix `-t jtag2` (native) with a split first chain, CB_A/CB_B/CD 5774 instead of CB/CD 5770; CB_B zero-paired. Flashed before W7.1-W7.3 | **Failed: doesn't boot, not even to MFG mode.** "That image didn't boot, even to mfg mode, so i think you may have encrypted something incorrectly". No POST sequence yet. Static diagnosis (agent's, not a hardware result): CD 5774 rejects both CF slots and traps at 0xE6C, before the HV (W7 static checks). |
| 2026-12-23 | `8964b81271edc907f6915110867d24fd3f2bda80614a3a62d63fcd11dfadc1eb` (`work/xebuild/out_split5774_ldv8.bin`, H5b) | from H5: the JTAG CF paired for CD 5774 (pairing 0, LDV 8, CPU-key HMAC), and both CFs and the virtual fuses at LDV 8 (`-o cfldv=8`, the user's fused CF LDV); CB_B still zero-paired | **Failed: POST `10 11 12 15 18 19 1B 1C 1D 1E 5A 5B 64 68 69 FF`.** "Looks like we're hitting a hypervisor panic after the initialization." Static diagnosis (agent's, not a hardware result): the HV's CB_B re-check in `XeKeysInitialize` uses the zero key in MFG mode (H5b diagnosis). |
| 2026-12-23 | `5ea86915db7356eabb48a35ad1450f7955bc1b709af22053000387a242ddca67` (`work/xebuild/out_split5774_paired.bin`, H5c) | from H5b: the whole first chain paired to the console as a retail split CB is (CB_B pairing and SMC HMAC; JTAG CF pairing, LDV 8, HMAC) | **Failed: dies before the HV.** POST, five boots: `20 00 10 11 12 15 18 19 1A 1B 1C 1D 1E DE FF 00 10 11 12 16 15 18 19 1A 1B 1D 1C 1D 1E FF 00 10 11 12 15 1D 18 19 1A 1B 1C 1D 1E FF 00 10 11 12 15 18 19 1B 1C 1D 1F 1E FF 07 00 10 11 12 15 18 19 1A 1B 1C 1D 1E DE FF`. The user: "it's expected that a retail paired image won't boot if the LDV is wrong. only zero paired images will boot". Agent's notes (static, not a hardware result): 1E is the 1BL's branch to CB_A, and the HV's 5A never comes. CB_A, CB_B and CD 5774 write no POST code but CB_B's trap handler's 0xAE (CB_B 0x870), so `DE` may be a misread 0xAE (inferred; the reader drops and flips bits elsewhere in this log). The chain's own 0xDE is only in the `post` landing, not h3kvraw's. **Cause, the user's:** "the CPU has fused CB LDV 4, and 5774 requires fused CB LDV 12 when retail paired". |

**W1.9 result (2026-12-22, decoded from the user's POST log).** Page VA
**0x3A074E00**, PA **0x00873E00**, called from **0x80061128**
(`Phase1Initialization`).
- These match FullChain's values (`dma.py` stack page 0x3A074000, README PA
  0x873E00). The plan's expected VA, 0x3A073E00, was an arithmetic slip
  when the plan was written.
- The decode script aligns the log against the expected cycle. All 4.3
  cycles fit, and each of the 36 extra values is a bitwise mix of its two
  neighbours: the reader catching the bus mid-change. FullChain's VA as the
  plan had it leaves 58 values unexplained.
- Measured on the second chain (CB 5771/CD 8453, patched 17559, after
  freeboot), not on the zero-paired first chain JTAG2 uses. FullChain's
  emulator boot gave the same values. The user's note (2026-12-22): kernel
  structures sit in the same place on every boot of a given kernel, so the
  first chain's retail 17559 should match. H2 confirms it anyway.

The user's raw log (probe):

```
20 00 10 11 12 15 18 19 1A 1B 1C 1D 1E 21 22 2F 2E 33 37 44 47 48 4B 51 50 58 68 64 68 69 6A 2A 10 11 10 11 18 1B 1C 1D 2E 21 22 2F 33 36 37 3B 4B 44 47 48 4B 51 53 52 5A 5B 61 64 69 6A A0 38 3A A1 01 07 A3 A2 22 4E AE A3 00 80 B0 00 B1 87 B2 3E B3 03 00 C0 80 C0 C1 06 C6 C2 11 91 C3 28 A0 3A A1 01 07 A2 42 4E A2 A3 23 00 B0 00 80 B1 87 B2 3E B3 01 00 C0 80 C1 01 06 C6 C2 11 D1 C3 28 A0 3A A1 07 A2 4A 4E A3 03 00 B0 00 B0 B1 87 B2 3E B3 00 C0 80 C1 01 06 C2 42 11 C1 C3 28 A8 A0 3A A1 07 A2 4E A3 03 00 B0 30 00 B0 B1 87 A7 B2 3E BE B3 00 C0 80 C1 01 06 C2 02 11 C3 28 A8 A0 3A BA A1 07 A2 4E A3 03 00
```

**H1 result (2026-12-22, the user's report).** The MFG launcher's red/green
front-panel pattern. The user's raw log:

```
20 00 10 11 12 15 18 19 1A 1B 1C 1D 1E 21 22 2F 2E 33 36 47 44 47 48 4B 51 50 52 5B 61 64 6C 69 6A 6C 6D 6E 6F 70 77 78 79 00
```

- Up to 0x6A: CB 5770 (10–1E) and CD 5770 (21 22 2F 2E) as in the probe's
  first chain. Then the 17559 pattern of the probe's second chain (33 …
  51 … 5B 61 64 69 6A), give or take single values. 6C between 64 and 69
  is a bitwise mix of the two, the reader catching the bus mid-change as
  in W1.9 (inferred).
- After 0x6A: 6C 6D 6E 6F 70 77 78 79 00. No earlier log goes past 0x6A,
  because classic JTAG takes over there (both chains in the probe log). So
  these are 17559's codes after the RTC query, and H2 can use them: they
  mean the trigger missed. The final 00 is probably the power-off (see
  H2a/H2b results).
- **Shown**:
  - retail 17559, zero-paired, boots from the CB/CD 5770 chain into MFG
    mode (W1's static result: CD 5770 gives 0xD000 in slot 0; xam's MFG
    path);
  - the W2 SMC hook and its late RTC reply (about 131,848 machine cycles
    instead of 3) don't stop the boot.
- **Not shown**: that the dry-fire DMA ran, or where it landed. Nothing
  at PA 0x04018000 shows in POST codes. H2 is the first test of the
  JTAG2 DMA.

**H2 result (2026-12-22, the user's report).** "system is stuck at 0x6A".
The user's raw log:

```
20 00 10 11 12 15 18 19 1A 1B 1C 1D 1E 21 22 2E 2F 2E 33 37 44 47 48 4B 50 52 5A 5B 7B 64 69 6A
```

- Up to 0x6A it's H1's boot (7B between 5B and 64 is a bitwise mix of 5B
  and 61, inferred). Then nothing: no D0, and none of H1's 6C 6D … codes.
- H1 and H2 differ only in the DMA's data address. H1's DMA (to scratch)
  let the boot go on, and H2's DMA (to 0x00873E00) stopped it at the
  trigger. So the write at 0x00873E00 reached something the kernel uses
  right after the RTC query (inferred), most likely the Phase1 stack as
  planned.
- Not known: whether `HalSendSMCMessage` returned into stage 0. The first
  POST after the trigger is the chain's D0, after stage 0's map, copy and
  pivot.

**H2a/H2b results (2026-12-22, the user's report).** s0entry:

```
20 00 10 11 12 16 15 18 19 1A 1B 1C 1D 1E 22 2F 2E 33 37 44 47 48 4B 50 52 59 5B 62 64 69 6A DA D9
```

s0copy:

```
20 00 10 11 12 15 18 19 1A 1B 1C 1D 1E 3E 22 2E 2F 2E 32 33 36 40 44 47 49 48 4A 4B 50 52 5B 64 68 69 6A 00
```

- s0entry ends on D9, which only the probe's second post writes, after
  its first (D8). So `HalSendSMCMessage` returned into stage 0 on the first
  chain, and the stack PA, the frame layout, the DMA timing and coherence
  are right. DA has D9's top six bits and 6A's bottom two: the reader
  caught the change mid-way (inferred). D8 lasted about a microsecond.
- s0copy stayed on 6A while powered. The final 00 is the user switching
  off (the user's note, 2026-12-22). The probe's post loop never ran, so
  stage 0 fails after its entry and before the memcpy returns: in
  `MmMapPCISpace`, in the reads through the 0x7FED0000 flash window, or in
  the writes to the chain's destination 0x3A06F9E0.
- H1's final 00 is probably the power-off too (inferred from the user's
  note on s0copy).

**H2 retry result (2026-12-22, the user's report).** The run ends on D3.
The user's raw log:

```
10 11 12 15 1D 18 19 1A 1B 1C 1D 1E 21 22 2F 2E 33 36 77 44 47 48 4B 57 50 52 5A 5B 61 64 69 6A D3
```

- Up to 0x6A it's the same boot as before. 1D, 77 and 57 are reader
  artifacts. 77 has 44's bit 6 and 37's low bits, where earlier logs show 37
  (inferred).
- D3 is the chain's last marker. The ROP has no branches, so every call
  before it returned: the stage-0 map, the 32-bit copy and the pivot,
  thread-0 affinity, the temp page and the HV-stub copy (D1), the key vault
  and the game-region key (D2), the image mapping and both IPTV keys (D3).
  D0–D2 were too short for the reader (the user's note). Then
  `DbgBreakPoint` held the console there.
- So stage 0's failure in H2 was the `memcpy` from the flash window. The
  retry changes nothing else (inferred, from the one difference).
- Not shown: that each call *succeeded*. The chain ignores return values,
  so D3 only shows they returned. H3 is the first test that depends on the
  allocation, key vault and keys being right.

**H3 result (2026-12-22, the user's report).** Ends on DF. The user's raw
log:

```
10 11 12 15 18 19 1A 1B 1C 1D 1E 21 22 2E 2F 2E 33 36 37 44 47 48 4B 5B 50 52 59 5B 61 64 69 6A DA DF
```

- DA is a reader mix on the way from 6A (inferred). DF is posted only after
  `HvxIptvSetSessionKey` returns, so the chain ran to the IPTV call. The HV
  returned through its own saved LR, not the overwritten one.
- Not known: the HV's return status, or whether the earlier key and
  mapping calls succeeded. The chain ignores every return value.

**H3m result (2026-12-22, the user's report).** Ends on 56. The user's raw
log:

```
10 11 12 15 18 19 1A 1B 1F 1C 1D 1E 22 2F 2E 33 37 44 47 48 4B 50 52 5A 5B 64 69 6A 56
```

56 is the low byte of 0xC0000156, which `HvpCreateImageMapping` returns
only from loc_2CB64: the MFG-mode image check, or HV bit 0x2 clear (ruled
out statically). So on this boot the HV is in manufacturing mode and
refuses ATTU, as the H3 diagnosis predicted. 1F is a reader mix (inferred).
