# JTAG2 plan: the 17559 IPTV exploit through the JTAG SMC

Plan only: nothing here has been built or tested. Progress is tracked in
[STATUS.md](STATUS.md); rules for agents are in [AGENTS.md](AGENTS.md).

## 1. Summary

The first test can be built with stock xeBuild. Only xeBuild's input files
change, not its source:

| xeBuild input | Change |
|---|---|
| `_jtag.ini`, `[falconbl]` lines 4–5 | `cf_4532`/`cg_4532` become `cf_17559`/`cg_17559` (`0883e155`/`10fbc84d`), so the first chain boots retail 17559 |
| `smc.bin` (data dir) | the existing JTAG SMC with two DMA table words changed, plus a small delay patch (recommended) |
| `bin/payload.bin` | new 0x200-byte stage 0: the Xbox360FullChain SMC-target stage 0, retargeted |
| `jtag2raw.bin` (version folder), placed by `_jtag.ini` `[rawpatch]` `jtag2raw.bin,0xF7D000` | new: the stage-1 ROP chain, written by xeBuild into the SMC config block's free pages (§4.3). The patch area stays stock. Changed 2026-12-22. Fallback: the `bin/jtag2.bin` addon, passed with `-a jtag2` (last addon) |
| `freeboot.bin` | **unchanged**: xeBuild's built-in one, patched as usual |
| second chain (`cb_5771`, `cd_8453`, 17559 CF/CG, HV/kernel patches) | **unchanged** |

The old `payload.bin` can't be reused. It's a fake 4532 thread context that
triggers the King Kong syscall bug, which 17559 doesn't have, and its target
address is kernel code on 17559 (§4.1). Its slot is reused: NAND 0x200 is
still the page the SMC DMAs.

This works because the JTAG SMC and Xbox360FullChain's "SMC/SFCX target" use
**the same trigger and the same primitive**. Both fire one SFCX
`DMA_PHY_TO_RAM` (0x07) on the CPU's first SMC command 0x04 (the RTC query).
FullChain has already built the 17559 stage 0 and IPTV chain for that moment.
The JTAG SMC supplies the DMA that FullChain only models in its emulator.

## 2. How today's JTAG image works (from the sources)

### NAND layout (small block; `xeBuild-reBuild/src/filelist_ini.c:51`, `locJtag`)

| NAND | Contents | Read by |
|---|---|---|
| 0x0 | flash header (`cfOffset` = 0x70000) | 1BL, CB, CD |
| 0x200 | `payload.bin` (0x200) | the SMC's DMA |
| 0x1000 | SMC | |
| 0x4000 | KV | |
| 0x8000 | ini lines 1–3: JTAG CB, CD, CE (5770, 5770, 1888) | first boot |
| 0x70000 | ini lines 4–5: JTAG CF, CG (4532 today) | first boot |
| 0x80000 | ini lines 8–9: CF, CG (17559) | second boot |
| 0x90000 | `freeboot.bin` (built-in 0xD40) | payload, then copied to 0x1C000000 |
| 0x91000 | `patches_<console>.bin`: 4 sets, ≤ 0x4000 | freeboot |
| 0x95000 | virtual fuses (0x60) | freeboot, copied to 0x01003000 |
| 0x95060 | XeLL (0x40000) | freeboot |
| 0xD5060 | ini lines 6–7: CB 5771, CD 8453 (paired) | second boot |
| 0xF7C000 | SMC config (0x400, padded with FF to 0x1000; `addSmcConfig`, `image_write.c:984`), block 0x3DF | the SMC |

### The SMC JTAG hack (`SMC_blobs/SMCaud.bin`, `SMCfzj.bin`)

Decrypted 8051 code. The two blobs differ in only five bytes, all in the
JTAG bit-bang code: the pin bit addresses at 0x2DC3 and 0x2DCB, and an
instruction order at 0x2E9E–0x2EA0. Every offset below applies to both.

- **Arming**: 0x1287 jumps to 0x2D8F. When RAM 0x3D == 0x82 (a power-up
  state), the SMC bit-bangs nine GPU-JTAG bus writes from the table at 0x2EB9
  (loop at 0x2F01), then sets RAM 0xBA = 0xAA. Init also moves SP to 0xBA
  (0x2D89).
- **Table** (address with low bits `|3`, then the value):

  | # | Write | Meaning |
  |---|---|---|
  | 0–1 | `[D0000018] = 00020100` | host bridge bus numbers |
  | 2–3 | `[D0140010] = EA00C000`, `[D0140004] = 6` | SFCX BAR, memory + bus master |
  | 4–5 | `[D0150010] = EA001000`, `[D0150004] = 6` | SMC block BAR, memory + bus master |
  | 6 | `[EA00C00C] = 00000200` | SFCX_ADDRESS: NAND 0x200 |
  | 7 | `[EA00C01C] = 00130360` | SFCX_DPHYSADDR: data to PA 0x130360 |
  | 8 | `[EA00C020] = 00002080` | SFCX_MPHYSADDR: spare to PA 0x2080 |

- **Trigger**: the command dispatcher (0x859) jumps to 0x2D73. On command
  0x04 with the flag armed, the SMC runs `mov 0xF5,#7` (0x2D81), clears the
  flag and continues the stock handler at 0x08C5, which sends the RTC reply
  straight away. 7 is `DMA_PHY_TO_RAM`. *Inferred, not proven*: SFR 0xF5
  writes the SFCX command register.
- xeBuild detects the hack by the bytes `78 BA B6` at 0x2D7C
  (`xeBuild-reBuild/src/smc.c`, `pat1`).
- `SMCx.bin` (Xenon) has the same table at 0x2EF3 (written by
  `code_2F3B`), and a different hook (SMCx.bin.asm, IDA 8051):
  - The dispatch at 0x0851 jumps to 0x2DC0.
  - On command 0x04 it fires `mov 0xF5,#7` at 0x2DD3. It does that only
    if iRAM 0xB4-0xBB holds the signature 00..07 from code 0x2EEB and
    IRCON.2 is set; the arming code at 0x2DE3 sets both.
  - Then it clears IRCON.2, zeroes the signature (`code_2E35`) and
    continues the stock reply at 0x08AC.
  - There's no `78 BA B6`, so xeBuild finds it by `pat2`, the table's
    first address.

### Payload, freeboot and the second chain

- `XeBuild/reboot_core/payload.S` lands at PA 0x130360 as a fake 4532 thread
  context. The context restore runs `sc` with r0 = 0x2000000000000048, which
  hits the King Kong bug. `ex_code` then runs in HV real mode: it posts 0x10,
  copies freeboot from NAND 0x90000 to 0x1C000000 (xeBuild patches the copy
  size, `build.c` `patchPayloadSize`), posts 0x11 and jumps there.
- `reboot_core/startup2.S` and `main.c` (freeboot):
  1. Hooks the HV vectors.
  2. Sends an IPI to threads 1–5 (`0x8000020000052010 = 0x3E0078`) and waits
     until all six are caught.
  3. Either copies XeLL (NAND 0x95060 to 0x1C040000) and runs it, or reboots
     into the second chain: it copies the 1BL from SoC ROM to PA 0, applies
     patch set 1, moves sets 2–4 to 0x01000000/0x01001000/0x01002000, copies
     the vfuses to 0x01003000, sets HRMOR = 0 and jumps to 0x100. That runs
     CB 5771 and CD 8453 from 0xD5060, then 17559 from 0x80000 with xeBuild's
     patches.

  None of this depends on which HV was exploited.

### 17559 facts (IDA, `ida17559/ce_17559.bin.i64`)

- `Phase1Initialization` (0x800610E8) runs, in order: POST 0x68,
  `KeStartupProcessors`, POST 0x69, `XeKeysInitialize`, POST 0x6A,
  `HalInitializeSystemPhase1` (SMC 0x12, 0x9C), then `HalQueryRealTimeClock`
  (0x80069610, SMC **0x04**, the first one). `SfcxDriverEntry` and
  `XeKeysExCreateKeyVault` come later.
  - **All six threads are running when the DMA fires**, which is what
    freeboot's IPI-and-catch needs.
  - POST 0x6A is the last code before the trigger.
- `HalSendSMCMessage` (0x80067F48) waits for the reply with
  `KeWaitForSingleObject` and no timeout, so a delayed reply can't time out.
- At the classic targets: VA 0x80130360 is kernel `.text`
  (`?ReadDeviceId@ChipCorderDevice`), and PA 0x2080 is HV code (`sub_1F60`).
- `HvxIptvSetSessionKey` (0x8006FC88) calls `HvpIptvSetSessionKey` (HV
  0x30B70, 0x190 frame), which returns through the saved LR that the
  overflow replaces.
- `HvxPostOutput` (0x80061000) can be called from ROP to post progress codes.

### Xbox360FullChain's SMC target (`dma.py`, `iptv.py`, `rsa.py`)

The SMC holds the first RTC query for 1 ms, DMAs NAND 0xF80000 to **PA
0x00873E00** with the spare going to **0x04018000**, and replies 1 ms later.
PA 0x873E00 is the Phase1 stack: page +0x0/+0x8 are `HalSendSMCMessage`'s
saved r31/LR, and the caller frames are above them. The RTC reply lands at
+0x50..0x5F.

- **Stage 0**: `rest29`, then `MmMapPCISpace(0xC8F90000)` (the kernel's one
  64 KB window at 0x7FED0000), then `memcpy` of the chain to 0x3A06D000, then
  `pivot_r31`.
- **Chain**:
  1. Affinity to thread 0.
  2. Allocates PA 0x04010000 (temp) and 0x1C040000.
  3. Copies XeLL (4× map + memcpy).
  4. `XeKeysExCreateKeyVault` and the game-region key (0x1003).
  5. `HvxCreateImageMapping` (ATTU image info), then `HvxKeysExSetKey` ×2.
  6. `HvxIptvSetSessionKey`. The HV returns to `0x80000000_1C040000`, which
     is XeLL.
- Only validated in the neoxe emulator (README). The HFS+ USB build of the
  same IPTV chain is the one that runs on real hardware.

## 3. JTAG2 boot flow

1. At power-on the patched JTAG SMC arms itself: the same nine JTAG writes,
   but the DMA destination is now PA 0x00873E00 and the spare goes to
   0x04018000.
2. 1BL, then CB 5770, CD 5770, CE 1888 + CF/CG 17559 from 0x70000. Retail
   17559 HV and kernel start.
3. `Phase1Initialization` starts the processors, then calls
   `HalQueryRealTimeClock`, which sends SMC 0x04.
4. The SMC DMAs NAND 0x200 (stage 0) to PA 0x873E00, waits, then replies.
5. `HalSendSMCMessage` returns into stage 0. Stage 0 maps the NAND
   0xF70000–0xF7FFFF window and copies the stage-1 chain onto the Phase1
   stack: `[rawpatch]` put it at 0xF7D000, in the SMC config block (§4.3).
   Then stage 0 pivots to it. With the addon fallback, the window is
   0x90000 and the chain is at 0x92000.
6. The chain sets thread-0 affinity, allocates the temp page (PA
   0x04010000) and copies a small HV stub into it. It then builds an
   extended key vault holding the crafted IPTV key in the temp page, loads
   it with `HvxKeysExLoadKeyVault`, and runs the IPTV overflow. (Changed
   2026-12-22: FullChain sets the key through the ATTU image mapping, which
   the zero-paired chain's MFG mode refuses. See §4.6.) The HV returns to
   the stub at `0x80000000_0401xxxx`.
7. The stub runs in HV real mode. Like the classic payload's `ex_code`, it
   copies freeboot from NAND 0x90000 to 0x1C000000 (POST 0x10 and 0x11
   around the copy) and jumps to it.
8. From here it's today's built-in freeboot: XeLL on the button, otherwise
   the 1BL reboot into CB 5771, CD 8453 and patched 17559.

## 4. The changes in detail

### 4.1 SMC: move the DMA, delay the reply

- On 17559 the classic DMA would overwrite kernel code at 0x80130360 and HV
  code at PA 0x2080. Both published chains use a data target instead: the
  classic chain a thread context, FullChain a stack. So point the DMA where
  FullChain does.
  - `SMCaud`/`SMCfzj`: the value bytes at 0x2EF5 change from `00130360` to
    `00873E00`, and those at 0x2EFD from `00002080` to `04018000`.
  - `SMCx`: the table is at 0x2EF3, so the bytes are at 0x2F2F and 0x2F37.
    `smc_jtag2.py` patches it (Xenon profile, 2026-12-23).
- **Reply race**: the stock hook starts the DMA and then answers right away.
  The DMA has to land before `HalSendSMCMessage` returns, because its LR comes
  from the DMA'd page. Patch 0x2D81 (`75 F5 07`) to `ljmp 0x2F10`, and put a
  stub in the zero area at 0x2F10: `mov 0xF5,#7`, a delay loop on R0 and A,
  then `mov R0,#0xBA`, `mov A,#4` and `ljmp 0x2D84`.
  - R0 and A are the only registers the stub touches. On this path they
    must hold 0xBA (`mov R0,#0xBA` at 0x2D7C, needed by `mov @R0,#0`) and 4
    (`cjne A,#4` at 0x2D73), so the stub sets them back to those values. It
    uses no stack and leaves the carry flag alone.
  - Xenon (`SMCx`): `ljmp 0x2F60` at 0x2DD3. The stub is the same, then
    `mov R0,#0xBC`, `mov A,#0` (their values at 0x2DD6) and `ljmp 0x2DD6`.
    `code_2E35` resets both anyway, before the reply.
  - The SMC clock is unknown, so calibrate. Erring long is safe on the kernel
    side (no timeout). The default is about 132k machine cycles: about
    2.7 ms on a single-cycle core at 48 MHz, about 132 ms on a 12-clock
    8051 at 12 MHz.
  - FullChain also holds 1 ms *before* the DMA. That shouldn't be needed
    (the thread is already waiting when the SMC sees the command), but it is
    a cheap addition if tests are flaky.
- Keep `78 BA B6` at 0x2D7C so xeBuild still sees a JTAG SMC. The blob has no
  code checksum: `SMCaud` and `SMCfzj` differ in code but share the same tail.

### 4.2 Stage 0 (`payload.bin`, 0x200)

This is FullChain's `dma.build_stack_payload` with two parameters changed:
- The map address (FullChain's is `0xC8F90000`) becomes `0xC8000000` plus the
  chain's 64 KB window: `0xC8F70000` for the `[rawpatch]` carrier,
  `0xC8090000` for the addon.
- The memcpy source becomes `0x7FED0000 + (chain NAND offset − window)`.

FullChain's page
already fits (it uses 0x1DC of the 0x200 bytes). Because it isn't the built-in
payload, xeBuild copies it verbatim.

Changed 2026-12-22, after H2 and the s0copy probe stalled in the copy:
`memcpy` becomes `XeCryptBnDw_Copy` (0x80111720), with its arguments in the
same three record words (src, dst, word count). The kernel and the HV read
flash with 32-bit loads only; `memcpy` uses 8-byte `ld` and `dcbt`.

### 4.3 Stage-1 chain and where it lives

- **Size** (measured with FullChain's builder): their SMC chain is 0x4FC8
  bytes: data 0x9E0, zero scratch 0x2000, landing 0x18 and ROP 0x25D0. One
  `m_call_func` costs 0x1C0. For JTAG2:
  - ROP: about 0x25D0 − 8×0x1C0 (the XeLL map/copy pairs) − 0x1C0 (the
    XeLL page allocation) + 0x1C0 (the stub memcpy, §4.4) ≈ **0x17D0**.
  - Data: about 0x9C4 (no XeLL path) + the HV stub (about 0x60) ≈ 0xA24.
  - Total with the 0x18 landing: about **0x220C**.
  - Each `HvxPostOutput` marker adds 0x1C0.
- **Layout change**: put the ROP first and the data after it, and don't store
  the scratch. Callee frames grow below r1, which only moves up through the
  ROP, so data above the ROP is never overwritten. The memory below the copy
  is the same unused Phase1 stack FullChain already uses as scratch. Keep
  r1's start (0x3A06D000 + 0x29F8) and check that `base + len < 0x3A074000`.
- **Carrier: xeBuild's `[rawpatch]`** (the default since 2026-12-22, the
  user's call after H3kvraw passed). The version folder's `_jtag.ini` gets a
  `[rawpatch]` section with `jtag2raw.bin,0xF7D000`. `jtag2raw.bin` is the
  chain itself and goes in that folder. Variant `h3kvraw`.
  - **How xeBuild places it**:
    - It reads the file from the `-f` folder (`loadInputFile`,
      `build.c:724`).
    - It copies the file into the image after the SMC config and the FS
      table (`build.c:4033`). The only check is that it ends within the user
      area.
    - `finalizeImage` computes the ECD for every page that isn't blank.
    - The section must come before another `[` section: the parser ends a
      section at the next `[` (`filelist_ini.c:676`). A `-8 name,offset`
      command-line option also exists.
  - **The room**:
    - 0xF7D000 is in the SMC config block (0x3DF, `SMCCFG_OFFSET_16M`
      0xF7C000), just past xeBuild's 0x1000-byte config page.
    - From there to 0xF80000, where the bad-block spare area starts, is
      0x3000 bytes. The chain is 0x27F4.
    - Nothing in the 17559 kernel or xam builds an address there (scan,
      STATUS.md).
  - **The pages' spare**: FF except for the ECD, so the block type is 0x3F.
    The ECD follows the kernel's rule, which includes the block type
    (`SfcxEncodeECC`). H3kvraw reads them fine.
  - **Stage 0** maps the 0xF70000 window. The HV stub reads freeboot in real
    mode, so it doesn't use the window.
  - **No addon**: the patch area is stock, and there's no addon-order rule.
  - **Limits**:
    - 16 MB small-block NAND only (the Falcon). Other NAND types keep the
      config elsewhere (W6).
    - Update mode builds through the same `buildFlash`, so a `[rawpatch]` in
      the version ini should survive `xebuild update` (inferred; W6).
- **Fallback carrier: the `jtag2` addon** (the carrier until H3kvraw; H3kv
  proved it on hardware). An addon patch, `bin/jtag2.bin`, passed with
  `-a jtag2`. The stock `patches_falcon.bin` is left untouched.
- **How xeBuild places the addon** (`build.c` `appendAddonPatches`,
  `mode_build.c:339`):
  1. It copies the patches file minus its last word (set 4's `FFFFFFFF`).
  2. It appends each `<name>.bin` from the bin dir, in order: command-line
     `-a` first, then options.ini addons. It strips one trailing `FFFFFFFF`
     from each, and only checks that the size is a multiple of 4 and that it
     fits.
  3. It writes `FFFFFFFF` and the added byte count at the end.
- **Why this is safe**: `jtag2.bin` = `FFFFFFFF`, padding, the chain, then an
  explicit `FFFFFFFF` (the one xeBuild strips, so the chain's own last word
  survives).
  - The leading `FFFFFFFF` ends set 4 exactly where the stock file did.
  - freeboot's `patchEngine` stops at that fourth terminator, so neither
    freeboot nor the CD's patch applier ever sees the chain.
  - The chain is in the same 64 KB window as freeboot (0x90000), so one
    `MmMapPCISpace` serves both.
- **Addon rules**:
  - `-a jtag2` must be the **last** addon. Anything after it lands past set
    4's terminator and is silently not applied. Put every addon on the
    command line with `jtag2` last, and none in options.ini (ini addons come
    after the command line's).
  - The chain's NAND offset depends on the stock file size (0xA6C − 4 for
    17559 `patches_falcon.bin`) and on the addons before `jtag2`. The
    generator takes those files as inputs, pads the chain to a fixed NAND
    offset (for example 0x92000) and asserts that the padding isn't negative.
    W4 checks the bytes are there in the image.
  - Total size: (patches − 4) + addons + 8 ≤ 0x4000. xeBuild checks only
    `size + addon ≤ 0x4000` and then writes 8 more bytes, so keep a margin.
    The room after stock patches is about 0x3590, against about 0x220C needed
    (plus markers and padding).
  - xeBuild allows up to 16 addons.
  - `xebuild update` rebuilds the addon list from the console. Check whether
    it keeps `jtag2` (W6).
- **Why not `payload.bin` as the carrier**: it can grow past one page, but
  only to 0xE00 bytes. The SMC is at 0x1000, and xeBuild writes it after the
  payload, so anything past that is overwritten. The SMC DMAs only the first
  page, so stage 0 would map and copy the rest itself, leaving 0xC00 bytes for
  the chain. Measured with FullChain's builder:
  - This plan's chain: about 0x220C.
  - A squeezed variant: about 0x1814. It drops affinity, reads the data in
    place with one combined memcpy to TEMP, and lands the HV on a small stub
    in TEMP that copies freeboot.
  - The data alone is 0x9FC, and each FullChain `m_call_func` is 0x1C0.
  - Fitting 0xC00 would need new, more compact 17559 call gadgets in place of
    FullChain's proven ones. Not worth it for the first test.
- **If the chain outgrows both**:
  - Start it at 0xF7C400, right after the 0x400-byte config. That gives
    0xC00 more room, but those pages already have xeBuild's spare.
  - Or a fixed file slot in xeBuild-reBuild under `XEBUILD_FIXES`. That's
    the right home for a release, but it is a source change.

### 4.4 HV landing: freeboot instead of XeLL

- The HV lands on a **stub in the temp page**, not on freeboot. This changed
  after W1 (STATUS.md, 2026-12-21).
  - In `rsa.build_private_key`, the top qword of `q` becomes
    `0x8000000000000000 | (0x04010000 + STUB_OFF)`, with the stub at an
    unused offset such as +0x8000.
  - The chain copies the stub into the temp page with the rest of the data.
    The FullChain XeLL page allocation and the XeLL copies are dropped, with
    no 0x1C000000 allocation in their place.
  - The stub is 0x7C bytes (31 words, W3) of HV real-mode code, modelled on
    `payload.S` `ex_code`:
    - POST 0x10;
    - copy 0x1000 bytes from `0x80000200_C8090000` to `0x80000000_1C000000`,
      with `dcbst`/`icbi`/`sync`/`isync` per word;
    - POST 0x11;
    - jump to `0x80000000_1C000000`.
- Why the stub:
  - Only one fixed PA (temp) has to be free at the trigger, instead of two
    (W1.4).
  - The PCI window is used only inside stage 0 (W1.7).
  - freeboot is entered exactly as from `ex_code`: HV real mode, HRMOR
    bypassed by `0x8000…` addresses.
- freeboot works unchanged (W1.5):
  - It runs on PIR 0: the chain sets thread-0 affinity first. That kernel
    processor 0 is PIR 0 is inferred.
  - The other five threads are up (`KeStartupProcessors` runs before the
    trigger).
  - It is entered in HV real mode. The 17559 HV never writes the MSR or
    HRMOR, so the MSR is the one the `sc` interrupt set, as for the King Kong
    entry.
  - It sets its own stack, TOC and EE, and hooks the vectors relative to
    HRMOR.
- The ROP shrinks by about one call: two calls are dropped (the 0x1C000000
  allocation and the freeboot memcpy) and one is added (the stub memcpy,
  unless it merges into a data memcpy). The data grows by the stub.

### 4.5 The ini

- **Slot fit**: 17559's CF+CG must fit the 0x70000 slot. If they overflow,
  xeBuild writes the JTAG CG overflow to `sysupdate.xexp1` and the target's to
  `.xexp2` (`build.c`, near "Writing CG patch slot overflow"). Check the log.
- **Pairing and LDV**: the zero-paired CD 5770 accepts a CF only if its word
  at 0x21C is 0, or 1 when the CF header has flag 0x4000. A 1 marks an update
  not yet applied, and the kernel then blows an LDV fuse. CF 17559 has flag
  0x4000 (its header in the update container). xeBuild zeroes 0x20..0x22F
  when it loads the JTAG CF (`checkBl`, `build.c:1397`), and `cfEncrypt` with
  keep=1 (`build.c:3094`, `keys.c:727-740`) leaves them. So slot 0 gets slot
  byte 0 and word 0, and CD 5770 adds 0xD000, as with `cf_4532.bin`
  (`jtag2/tools/w1_zeropair.py`). That is reBuild 1.21.810's behaviour, so W4
  confirms it in the image.
- **Input files**: the JTAG CF/CG come from files, not the update container
  (only `FILE_CF`/`FILE_CG` fall back to `suGetCF`/`suGetCG`, `build.c:1805-1817`).
  `jtag2/tools/su_extract.py --key <1BL key file>` writes `cf_17559.bin` and
  `cg_17559.bin` from `su17559/` and checks their CRCs against `_jtag.ini`.
- **Version check**: `checkBl` only checks the magic and CRC, and
  `raiseKernel` sees 17559 in both slots.

### 4.6 The IPTV key: an extended key vault (2026-12-22)

`HvpIptvSetSessionKey` reads key slot 0x103 straight from the extended key
vault, at vault+0xA18, and tests no privilege. FullChain fills the slot
with `HvxKeysExSetKey`, which needs the ATTU mapping's privilege 8. On the
zero-paired chain the HV is in MFG mode and refuses that mapping (H3m).
`HvxKeysExLoadKeyVault` instead loads a whole 0x4000-byte vault. Its gates
are HV flags 0x2 and 0x1 set and 0x100 clear, all true at the trigger. It
accepts the vault if the KV check accepts it: digest = HMAC-SHA(CPU key,
plaintext ‖ 07 12)[:16], with the plaintext RC4'd under HMAC-SHA(CPU key,
digest)[:16] (`jtag2/tools/ida/h3_exkv.py`, `jtag2/tools/exkv.py`).

The plaintext is zero except for FullChain's crafted key (0x720 bytes,
slots 0x103 and 0x104) at 0xA18. The build computes the digest and RC4 key
from the CPU key. The chain carries those 0x20 bytes and rebuilds the vault
in the temp page at run time: `memset`, two `memcpy`, `XeCryptRc4`. Then it
calls `HvxKeysExLoadKeyVault(0x04010000, 0x4000)`, posts the call's status
byte, stalls 1.5 s (`KeStallExecutionProcessor`) and goes on to the IPTV
call as before. Dropped: `XeKeysExCreateKeyVault`, the game-region key,
the image mapping and both `HvxKeysExSetKey` calls. The vault lives only in
HV memory. Nothing writes it to flash, and freeboot's reboot discards it.
The chain (`jtag2raw.bin`, or `jtag2.bin` for the addon) is now
console-unique, because of those 0x20 derived bytes.

### 4.7 Native `-t jtag2` in xeBuild-reBuild (implemented 2026-12-23)

**Implemented** in the user's xeBuild repository, `xebuildBugFix`, on
branch `jtag2` (worktree `xebuildBugFix-jtag2`, uncommitted), under
`XEBUILD_FIXES`. `jtag2/xeBuild-reBuild` stays the read-only reference.
The checks and hashes are in STATUS.md ("Native -t jtag2").

The user asked for a `jtag2` image type (2026-12-22). It runs xeBuild's
JTAG code path with the stock patch sets, and builds what
`build_image.py h3kvraw` builds today:
`xeBuild -t jtag2 -c falcon -d <data> -f 17559`.
- **Placement:** xeBuild places the chain itself. The ini has no
  `[rawpatch]` and there's no `-a jtag2`.
- **Built in:** the stage 0 and the chain are built into the exe, as
  classic JTAG's payload and freeboot are, and files can override them.
- **The SMC** is a shipped file. xeBuild doesn't patch it.
- **Per console:** the only step is xeBuild filling the chain's 0x20 vault
  bytes (§4.6) from the CPU key.

The vault is still built in RAM at run time, so nothing new goes on flash.

**Only those 0x20 bytes depend on the CPU key.** Checked by script
(2026-12-22): `h3kv`'s chain built with two fake CPU keys differs only at
chain+0x2758..0x2778, the digest and the RC4 key (`DATA["extra"]`). Those
bytes are `exkv.material` of the chain's own key bytes (chain+0x1F0C,
0x720 bytes).

**What ships.** Our tools generate these, and they're the same for every
console:
- **The SMC:** `smc_jtag2.py`'s patched `SMCfzj` and `SMCaud`. They won't
  change. The user puts the right one in the data folder as `smc.bin`, as
  today.
- **`_jtag2.ini`** in the version folder: `_jtag.ini` with `[falconbl]`
  lines 4-5 naming `cf_17559.bin` and `cg_17559.bin` (CRCs as lines 8-9).
  It has no `[rawpatch]`.
- **`defJtag2Payload`** (0x200 bytes, `h3kvraw`'s stage 0) and
  **`defJtag2Chain`**, as C arrays in `build.c` next to `defJtagPayload`:
  - The chain is `h3kvraw`'s with the 0x20 bytes zeroed, then a 0x10-byte
    big-endian trailer: magic `JTG2`, the key offset, the key length and
    the fill offset.
  - A generator step writes the arrays.
  - `tools/re/split.py` owns the file boundaries, so there's no new source
    file.

**xeBuild-reBuild changes**, all under `XEBUILD_FIXES`. About 120 lines of
C, plus the generated arrays:
1. **`-t jtag2`** sets `BUILD_JTAG` and a new `xb.jtag2`, as `glitch2m`
   does for glitch. It must be tested before `jtag`: today
   `strnicmp(…, "jtag", 4)` already accepts `jtag2` as plain JTAG
   (`mode_build.c:220`).
2. **The ini** is `_jtag2` instead of `_jtag` (`mode_build.c:544`).
3. **The JTAG CF/CG** fall back to the system update (`suGetCF` and
   `suGetCG`), as the paired CF/CG already do (`build.c:1805-1817`). So the
   version folder needs no plain CF/CG files. They still load as
   `FILE_JTAG_CF` and `FILE_JTAG_CG`, so `checkBl` zeroes the JTAG CF's
   pairing and LDV as before (the fuse-safety rule; W4 still checks it in
   the image).
4. **Stage 0 and the chain:**
   - Each is loaded from `<version>/bin/payload_jtag2.bin` and
     `bin/jtag2chain.bin`, else the built-in array, with a log line. That's
     the way `FILE_PAYLOAD` and `FILE_FREEBOOT` work (`loadBinFile`, then
     `useBuiltIn`; `build.c:1899-1914`).
   - Override both or neither: the stage 0's copy count is the chain's
     length.
   - The stage 0 goes where the payload goes (NAND 0x200). The JTAG
     payload-size patch touches only the built-in King Kong payload
     (`build.c:3046`), so it leaves the stage 0 alone.
5. **The fill**, in `buildFlash` just before its `[rawpatch]` loop
   (`build.c:4033`):
   - Check the trailer: magic, key and fill inside the chain, a key
     length of at most 0x1138 − 0xA18, the fill bytes all zero.
   - Build the plaintext: 0x4000 zero bytes with the key at 0xA18.
   - digest = `XeCryptHmacSha(cpuKey, pt+0x10, 0x3FF0, 07 12)` and
     RC4 key = `XeCryptHmacSha(cpuKey, digest)`: the two calls in
     `kvEncrypt` (`keys.c:763`), without its salt `memcpy`.
   - Self-check: RC4 a copy of the vault under that key, and test it as
     `kvHashOk` does (`keys.c:785`).
6. **The placement:** `memcpy` the filled chain, without the trailer, into
   `xb.hdr` at `xb.smcConfigOffset + 0x1000`, with a log line. That's what
   `[rawpatch]` does, so the pages get the same FF spare and the same ECC
   from `finalizeImage` as `h3kvraw`'s.
7. **Guards.** Refuse to build unless:
   - the kernel is 17559 (the chain's addresses are 17559's);
   - the NAND is 16 MB small-block (the offset is `SMCCFG_OFFSET_16M` +
     0x1000; the others come later, W6);
   - the CPU key is loaded;
   - the SMC holds the jtag2 DMA target, PA 0x00873E00. That's a check
     only: a classic SMC would DMA the stage 0 to King Kong's PA.
8. **Untouched:** the patch sets, freeboot, the second chain, and the
   classic JTAG type.
9. **Housekeeping:** the README's fixes list, `make check` still
   byte-matching with the fixes off, and `make win32fixes`.

**Generator side** (`jtag2_chain.py`): write `payload_jtag2.bin`,
`jtag2chain.bin` and the C arrays. Assert that:
- filling the template with the console's material gives `jtag2raw.bin`
  byte for byte;
- with two fake CPU keys, only the 0x20 bytes differ.

**Later.** In `xebuild update`, the console info gives only "JTAG"
(`consoleinfo.c:219`), so update would pick `_jtag.ini` and build a classic
JTAG image. It should use guard 7's SMC test to pick `_jtag2`
(`mode_update.c:850`).

**Proof.** The native build of the user's Falcon must equal
`out_h3kvraw.bin`, except for the build-time parts (crl, dae, secdata and
FS-table timestamps). `image_check_j2.py h3kvraw` must pass on it
unchanged.

**Licence.** Built-in arrays put FullChain-derived bytes (the stage 0, and
the chain with the crafted key) into xeBuild-reBuild's source and exe.
Xbox360FullChain is by a friend of the user's, and the two will settle its
attribution before anything is published (the user, 2026-12-22). Until
then, don't publish xeBuild-reBuild with the arrays, or any other
FullChain-derived work, without the user's OK (AGENTS.md). Without the
arrays, the C code is generic.

**Dropped (2026-12-22):** sealing the whole vault at build time and putting
it on flash at block 0x3DC, with the chain copying it. Building the vault
on the fly (§4.6) is already proven on hardware. It needs no flash block
whose run-time users aren't known, no second window read, and no RC4 in
xeBuild.

### 4.8 Phase 2 (optional, after JTAG2 is complete): a split-CB first chain

**Two first-chain paths** (the user's decision, 2026-12-23, after H5b and
H5c):
- **Single CB, zero-paired, LDV 0:** CB/CD 5770 (§4.7). The default; 17559
  boots in MFG mode. Booted on hardware (H3kvraw). It covers any
  single-CB phat, each with its own JTAG CB/CD (W6).
- **Split CB, paired to the console:** CB_A/CB_B/CD 5774 (below). 17559
  boots in retail mode. It needs two fused values, from a fuse dump or
  the user:
  - the exact fused CF LDV (Fuse safety, below);
  - a fused CB LDV equal to the CB_B's sequence (0x3B1; 12 for 5774). The
    user: a paired 5774 chain needs fused CB LDV 12. This Falcon has 4, so
    H5c died before the HV. The allow mask is enough only zero-paired.
  `image_check_j2.py native-split` checks both.
  **Blocked (2026-12-23):** CB_B 5774 also resets the SFCX DMA registers
  before the CD (0x94D4), as every CB_B in `bl_blobs/` does (W6). The
  GPU's JTAG port is closed by then (the user), so the SMC can't arm again.
  So no split chain can trigger the DMA, even paired correctly or with an
  MFG CB_A/CB_B pair. This path stays as a record only.
- A zero-paired split chain only works with a signed MFG CB_A and the
  CB_B it pins at 0x39C. None is known; `cba_9188_mfg.bin` hasn't been
  checked. Until one is found, there is no zero-paired split path.
- Both split paths are blocked anyway: every CB_B resets the SFCX DMA
  registers (below, and W6).

**The xeBuild side (W7.5) and the image check (W7.6) are implemented**
(2026-12-23, the user's request), with §4.7. A 10-line `[<console>bl]`
selects the split layout. W7.1, W7.3 and W7.4 pass (static, STATUS.md "W7
static checks"). W7.2 found that CD 5774 has no zero-pairing path for the
CF, which is why H5 didn't boot, so the JTAG CF changes for a split chain
(below, 2026-12-23).

The user's first request (2026-12-22, superseded by the two paths above):
build the first chain with a split CB (CB_A + CB_B, such as 5774), still
zero-paired. The user's statement is
that this boots whatever CB LDV the CPU has fused, where CB 5770 doesn't.
W7.1 checked it statically for this Falcon. Only the first chain changes:
- **Unchanged:** the SMC, the stage 0, the chain, the 17559 CF/CG, the
  second chain (CB 5771/CD 8453, paired to the console's fuses) and freeboot.
- **Changed:** the first chain goes from CB, CD, CE to CB_A, CB_B, CD, CE.

**What we have** (`bl_blobs/`, headers read by script, 2026-12-22):
- `cba_5774.bin` 0x2000, `cbb_5774.bin` 0x9680 and `cd_5774.bin` 0x5080,
  with pairing word 0 in each header.
- CB_A 5774's header word at +6 is 0x1800. That's 0x0000 in CB 5770 and
  0x0801 in `cba_9188_mfg.bin` (glitch2m's CB_A). What it means isn't
  checked.

**Room.** In the JTAG layout the first chain runs from `FLASH_CB_OFFSET`
0x8000 to `FLASH_JTAG_CF` 0x70000 (`xebuild.h:419, 425`):
- CB_A 5774 + CB_B 5774 + CD 5774 + CE 1888 end at 0x6E76A, before
  alignment padding.
- Today's CB 5770 + CD 5770 + CE 1888 end at 0x6C56A.

**xeBuild-reBuild** (under `XEBUILD_FIXES`; this can't be done with input
files):
- The JTAG layout has one CB slot (`locJtag`, `filelist_ini.c:51`:
  `JTAG_CB`, `JTAG_CD`, `JTAG_CE`, then `JTAG_CF`/`JTAG_CG`). A split
  first chain needs:
  - a `FILE_JTAG_CB_B` type;
  - a jtag2 layout with the CB_B slot after the CB_A;
  - `_jtag2.ini` `[falconbl]` lines for CB_A, CB_B, CD, CE, CF, CG, then
    the second chain's CB, CD, CF and CG. The lines are positional.
- The CB_B's encryption for a zero-paired CB_A is the open part. glitch2m
  already builds a zero-paired CB_A with its CB_B (`cba_9188_mfg.bin`; the
  `xb.glitch2mfg` branches in `build.c`, such as 2632 and 2762). Reuse that
  rather than adding a new path. If the CB_B's key involves the CPU key,
  the first chain becomes console-unique, which xeBuild can already handle.
- `checkBl` must zero the pairing in the CB_A and the CB_B as it does in
  the JTAG CB.
- **The split first chain is paired to the console** (changed 2026-12-23,
  after H5b), as a retail split-CB image is. The CB_B gets the pairing
  data and SMC HMAC (`cbbEncrypt`, not zero), and the JTAG CF gets the
  CB_B's pairing. Zero-paired, the 17559 HV's `TheBigAnnoyingHvKeyFunction`
  re-checks a split CB_B with the zero key in MFG mode, while a retail CB_A
  uses the CPU key. That's H5b's panic. So 17559 boots in retail mode
  here, not MFG.
- **The JTAG CF is paired for CD 5774** (changed 2026-12-23, after H5).
  CD 5774 always checks the CF's CPU-key HMAC, and always expects its word
  at 0x21C to be the CB_B's pairing (0) | the fused CF LDV. So in a split
  chain, `cfEncrypt` (keep 2) keeps slot byte 0, and writes the CB_B's
  pairing, the fused CF LDV (xeBuild's, as for the second chain's CF) and
  the HMAC.
  CD 5774 then gives 0xD000, the flags CD 5770 gives today. The HV's
  `sub_A120` rewrites the LDV byte of header word 0x14 from the fuses at
  boot, so the HV sees the same word either way. The single-CB chain is
  unchanged.
- Built-in stage 0 and chain, the fill, the placement and the guards: as
  §4.7.

**Fuse safety.** Nothing in phase 2 is built until W7.1 to W7.3 pass.
AGENTS.md's fuse rule names CD 5770. It needs a CD 5774 line before phase
2 starts (the user's file).
- The JTAG CF's LDV byte must be exactly the fused CF LDV. One more opens
  the boot fuse path (0x4000 without 0x8000), as with CD 5770. So
  `image_check_j2.py native-split` compares it with the console's fuse
  lines 7-11 and won't clear an image for flashing without them.

## 5. Work items

**W1. Static checks** (IDA or source; answers go in STATUS.md):

1. Every FullChain gadget and function address matches this IDB (by script).
2. The frame layout at the trigger: page +0x08 is `HalSendSMCMessage`'s LR
   slot, +0x10 is `HalQueryRealTimeClock`'s r1 (stage 0 starts here) and
   page +0x60..0x6F (r1+0x50) is the RTC reply buffer
   (`HalQueryRealTimeClock` 0x90 frame, `HalSendSMCMessage` 0x90 frame with
   `__savegprlr_27`). The PA itself needs neoxe or hardware.
3. Nothing touches the SFCX registers (PA 0xEA00C000) between SMC arming and
   the RTC query: not CB/CD 5770, not the 17559 HV, not kernel Phase0/Phase1
   up to that point. Otherwise the DMA registers set at arming are lost.
4. PA 0x04010000–0x0401FFFF is free at the trigger
   (`MmAllocatePhysicalMemoryEx` with a fixed range fails otherwise). With
   the HV stub (§4.4) 0x1C000000 no longer needs allocating.
5. The HV state at the IPTV return (MSR, HRMOR, PIR) matches what
   `startup2.S` assumes. It was written for entry from the King Kong syscall.
6. The 17559 HV/kernel fuse-blow paths at boot, and their conditions. The
   first chain boots an *unpatched* 17559.
7. Nothing remaps the PCI window while the chain uses it. With the HV stub
   (§4.4), that's only inside stage 0.
8. The SoC ROM (1BL) is still readable from the HV after a 17559 boot
   (freeboot copies it).
9. There is no emulator, so plan to **measure the Phase1 stack PA on
   hardware** with a classic JTAG image that has a 17559 second chain. The
   user's console runs 13604, so it is rebuilt by xeBuild from its dump for
   17559, with one extra addon, `jtag2pa.bin` (`-a jtag2pa`), which patches
   only the second chain's patched 17559.
   - The addon replaces the start of `HalQueryRealTimeClock` (0x800695D8,
     0x7C of its 0xC0 bytes, image offset 0x695D8) with a probe. Nothing calls it before
     `Phase1Initialization`'s RTC query, and the probe never returns, so the
     boot hangs there. That is before `XeKeysLockSystemUpdate`, and the
     second chain's HV has its fuse helpers patched out anyway.
   - The probe works from entry r1: the page VA is r1 − 0xA0 (W1.2). It calls
     `MmGetPhysicalAddress` (0x80080048) on that VA, then posts three values
     forever through `HvxPostOutput` (0x80061000):
     - `A0`..`A3` followed by the VA bytes, high byte first;
     - `B0`..`B3` followed by the PA bytes;
     - `C0`..`C3` followed by the probe's return address. That shows who
       called it: 0x80061128 is `Phase1Initialization`, the only direct
       caller before that point, but indirect calls can't be ruled out
       statically;
     - 1 s per marker and 2 s per byte, timed with
       `KeStallExecutionProcessor` (0x80073484), so one cycle takes 36 s.
   - Expected if FullChain's emulator values hold: VA 0x3A074E00 (A0 3A A1 07
     A2 4E A3 00; `dma.py` stack page 0x3A074000 plus PA 0x873E00's page
     offset 0xE00) and PA 0x00873E00 (B0 00 B1 87 B2 3E B3 00, README), then
     C0 80 C1 06 C2 11 C3 28. VA and PA both matter: the DMA uses the PA,
     and stage 0 and the chain use the VA.
   - **Measured 2026-12-22** (second chain, STATUS.md hardware log): exactly
     these values, called from `Phase1Initialization`.
   - Generator: `jtag2/tools/jtag2pa.py` writes `jtag2/out/jtag2pa.bin`.
     IDB check: `jtag2/tools/ida/w1_probe.py`. To build, copy the file into
     the xeBuild `17559\bin` folder and add `-a jtag2pa` to the classic
     JTAG command. Image check: `jtag2/tools/image_check.py`, against a
     build without the addon and the known-good image.
   - It assumes the patched kernel allocates the same stack as the unpatched
     first boot:
     - xeBuild's set-4 kernel patches don't touch Phase0 or Phase1 before the
       RTC call (`w1_patchset4.py`).
     - The bootloaders differ, though (CB 5771/CD 8453 against 5770), and
       BldrFlags could differ with them. So H2 still has the final word.
   - Do this before H2, so that an H2 failure isn't a blind stop at POST
     0x6A.

**W2. SMC patcher** (`jtag2/tools/smc_jtag2.py`, IDA check
`jtag2/tools/ida/w2_smc.py`): reads a stock blob and asserts the original
table bytes and hook bytes before it patches. It writes two SMCs; either
goes in the data dir as `smc.bin`:
- `smc_jtag2.bin`: data to PA 0x873E00 (H2 onwards).
- `smc_jtag2_dry.bin`: data to the scratch PA 0x04018000 (H1). It differs
  from the full SMC only in the data PA.

The spare goes to 0x04018000 in both, and both have the delayed reply.

**W3. Chain generator** (`jtag2/tools/jtag2_chain.py`): imports the
Xbox360FullChain modules rather than copying them.
- Stage 0 is `dma.build_stack_payload`, with its module constants pointed
  at the JTAG2 window.
- The chain is sliced out of `iptv.build_chain_words`. The new blocks (the
  stub memcpy and the markers) use FullChain's `m_call_func`.
- The window, chain NAND offset and layout are fixed:
  - `[rawpatch]` (`h3kvraw`, the default): window 0xF70000, chain at
    0xF7D000;
  - addon: window 0x90000, chain at 0x92000.
- Variants, each a `payload.bin` + `jtag2.bin` pair: `h2` (up to D3, no
  overflow), `h3` (freeboot landing) and `h3post` (POST stub landing).
  XeLL comes from freeboot with eject, so there's no XeLL landing.
  - `h3kvraw` is `h3kv`'s chain as `jtag2raw.bin`, with its own stage 0.
- Inputs: the stock `patches_falcon.bin` and any addons that go before
  `jtag2`.
- Outputs: `payload.bin` and `jtag2.bin`, or `jtag2raw.bin` for `h3kvraw`.
- Asserts:
  - Stage 0 ≤ 0x200, with LR at +8.
  - `jtag2.bin` is a multiple of 4, starts with `FFFFFFFF` and ends with an
    explicit `FFFFFFFF`.
  - The padding isn't negative, and (patches − 4) + addons + 8 ≤ 0x4000.
  - The chain is inside the window, and within the stack bound.
  - `h3kvraw`: the chain ends by 0xF80000, and stage 0 differs from
    `h3kv`'s only in the map address and the copy source.

**W4. Offline build**: copy `XeBuild/_build` to an untracked work dir. Add a
version folder made from `17559/` with the edited `_jtag.ini` and the bin
files; check that xeBuild accepts a non-numeric folder name.

- Build (`[rawpatch]`, the default): `xeBuild -t jtag -c falcon -f <folder> -d <data> [-a ...] out.bin`,
  with `jtag2raw.bin` in `<folder>` and the `[rawpatch]` line in its
  `_jtag.ini`. The log has "[rawpatch] (1): 'jtag2raw.bin' copied to offset
  0xf7d000".
- Build (addon): `xeBuild -t jtag -c falcon -f <folder> -d <data> [other -a ...] -a jtag2 out.bin`.
- Check the log for: external payload, "jtag hack found in SMC binary",
  17559 in both CF slots, the LDV, the pairing bytes (top 3 not all zero), any slot overflow, and "added 0x… bytes to
  patches via N external patch files" (addon only). Then check that the
  chain bytes sit at the generator's NAND offset.
- Decode the image and check every offset in §2. Decrypt the JTAG CF slot
  (1BL key) and run `w1_zeropair.py` on it: slot byte 0, word 0.
- Use `_build/xeBuild.exe` (1.22). The reBuild source is 1.21.810, so
  confirm in the log any behaviour this plan relies on. (Done with the
  user's reBuild v1.21 exe instead, `jtag2/tools/build_image.py`; checked
  by `jtag2/tools/image_check_j2.py`.)

**W5. Hardware ladder** (the user flashes; agents record):

| Step | Image | Pass looks like |
|---|---|---|
| H0 | none | two matching NAND dumps, fused LDVs noted, a known-good JTAG image kept |
| H1 | JTAG2 with a dry-fire SMC (DMA to free PA 0x04018000) | retail 17559 reaches `MfgBootLauncher.xex` from the 5770 chain, shown by a distinctive red/green front-panel pattern (the user's description). A zero-paired 17559 launches it instead of the dash (`w1_mfg.py`). No network, no update media. If it fails, retry with a clean SMC (`smcnocheck`) to separate the causes |
| H2 | full SMC; chain `h2`: markers and the kernel-side setup (thread 0, temp page, stub copy, key vault, image mapping, keys), no overflow, then `DbgBreakPoint` | POST 0x6A, then D0 D1 D2 D3. The red/green pattern instead means the trigger missed and the kernel ran on |
| H2a | after H2 stopped at 0x6A (2026-12-22): probe `s0entry`, full SMC; stage 0 = `rest29`, `HvxPostOutput` D8, D9, spin | 0x6A, D8, D9. Nothing after 0x6A means `HalSendSMCMessage` never returned into stage 0 |
| H2b | if H2a passes: probe `s0copy`, full SMC; H2's stage 0 with `pivot_r31` swapped for `HvxPostOutput` | 0x6A, E0, 00. Nothing after 0x6A means the map or the flash read fails; E0 means H2 fails in the pivot or the chain's start |
| H2c | after H2b stalled in the copy: chain `h2` with stage 0 copying by `XeCryptBnDw_Copy` (`out_h2dw.bin`); backup probe `s1copy` (the same copy, then a post loop) | 0x6A, D0 D1 D2 D3, then a stop. If it stops at 0x6A: s1copy, whose pass is 00 while powered |
| H3 | chain `h3`, landing on freeboot; power on with eject | D0–D3, then 10 11 from the HV stub, then XeLL on screen (plus freeboot's banner, if UART is wired). DF means the overflow didn't take. If it fails after D3, use `h3post` (POST DE, then a spin) to split "HV exec" from "freeboot" |
| H3m | after H3 ended on DF: chain `h3map`, `h2` up to `HvxCreateImageMapping`, then POST its status's low byte and `DbgBreakPoint` (`out_h3map.bin`) | 0x6A, then 56 (0xC0000156: the HV's MFG mode refuses ATTU; STATUS.md, H3 diagnosis) or another status byte. 00 would mean the mapping works |
| H3kv | after H3m: chain `h3kv`, the ex-KV route (§4.6), landing on freeboot (`out_h3kv.bin`); power on with eject | 0x6A, D2, 00 (the vault load's status, held 1.5 s), D3, then 10 11 from the HV stub and XeLL. 0A: the HV refused the vault; 02: a flag gate; 00 then DF: the IPTV call still returned. If it stops after D3, `h3kvpost` (`out_h3kvpost.bin`): DE means the HV ran our code |
| H4 | the same image, power button | freeboot reboots into patched 17559 and DashLaunch |
| H3kvraw | after H3kv passed: `h3kv`'s chain carried by `[rawpatch]` at NAND 0xF7D000, not the addon (`out_h3kvraw.bin`, §4.3 carrier); power button, then eject | as H3kv and H4: the dashboard, and XeLL on eject. Stuck at 0x6A with no D-code: stage 0's read through the 0xF70000 window failed. Reflash `out_h3kv.bin` |

**W6. Other single-CB phats.** The user's goal (2026-12-23) was each
board's newest single CB as the zero-paired first chain, "so we can boot
it on *all* single CB phats". That's blocked:
- Those CBs reset the SFCX DMA registers before the CD (static checks,
  below).
- "the GPU closes off its JTAG port as part of hwinit, so i don't think
  the re-arm is going to work" (the user). The SMC can only arm the DMA
  at power-on, before the CB.
- So the first chain needs a CB without that reset. In `bl_blobs/`, those
  are exactly the CBs with sequence 5 or lower. Every CB with 6 or higher
  has the reset (1922, 1923, 1940, 4571, 4572, 4578, 4579, 5771, 6750,
  6751, 7373, 7375), and so does every CB_B.
- The first chains stay `_jtag.ini`'s classic CBs. JTAG2 covers the
  consoles classic JTAG covers, now on 17559 (inferred from the masks).

| Board | First-chain CB/CD (`_jtag.ini` lines 1-2) | Sequence; allow mask: the fused CB LDVs it boots | Newest single CB (has the reset) | SMC | State |
|---|---|---|---|---|---|
| Falcon | 5770 | 5; 4, 5 (and 0) | 5771 | `SMCfzj`/`SMCaud` | booted (H3kvraw) |
| Zephyr | 4580 | 5; 3-5 (and 0) | 4578 | `SMCfzj`/`SMCaud` | not built |
| Jasper | 6723 | 5; 5 (and 0) | 6750 | `SMCfzj`/`SMCaud` | not built |
| Xenon | 1921 | 5; 1, 2, 4, 5 (and 0) | 1923 | `SMCx` | not built |

**Static checks of the newest single CBs** (2026-12-23; capstone on
`bl_blobs/`, STATUS.md "Newest single CBs"):
- **Zero pairing:** each CB has CB 5770's site: all four pairing qwords
  zero set flag 0x1 and skip the per-box check (5771 0x69C0, 6750 0x70C8,
  1923 0x7380, 4578 0x55A8).
- **New 0xB0 check** (5771 0x6900-0x6930: header 0x3B0 = 1, flag 0x20
  clear, fuse line 2 nibbles 4-5 set): skipped. Every CB sets flag 0x20
  at entry (0x40C-0x41C). That r30 there is the CB's own header is
  inferred.
- **CD 8453** has CD 5770's zero-paired CF path (0xC80-0xCA4: with flag
  0x1 the expected word is 0). Its slot gate and fuse path aren't checked
  yet (W4; AGENTS.md's rule names CD 5770 only). Whether these CBs accept
  the classic CDs isn't checked.
- **Blocker: the CB resets the southbridge before it jumps to the CD**
  (5771 0x6DA8, called at 0x71F8 between POST 0x3B and 0x3A). It rewrites
  the PCI BARs and zeroes 21 device registers. Among them are
  SFCX_DPHYSADDR (0xEA00C01C) and SFCX_MPHYSADDR (0xEA00C020), the DMA
  targets the JTAG SMC writes at power-on (table entries 7 and 8).
  - The same register tables are in CB 1923, 4578 and 6750, and in 1940,
    4579 and CB_B 5774 (§4.8). They aren't in 1921, 4580, 5770 or 6723.
  - So with these CBs, the DMA at 17559's first RTC query would go to PA
    0, the HV, not the stage-0 page (inferred).
  - Re-arming from the SMC after the CB doesn't work: the GPU's JTAG port
    is closed by then (the user).

Before an image for a new board is offered:
- Its classic JTAG CD's CF check (CD 4580, 6723, 1921), done statically
  as for CD 5770 (W4; AGENTS.md's fuse rule names CD 5770 only).
- **Its NAND:** native `-t jtag2` builds only 16 MiB small-block images
  (`xebuildBugFix/src/build.c:2702`). A big-block Jasper (256 or 512 MB)
  needs its own SMC config block and stage-0 window for the chain.
- **Xenon SMC:** done in `smc_jtag2.py`, which has a Xenon profile
  (§4.1). xebuildBugFix accepts it as is: `smcHasJtag2Dma` searches for
  the table bytes, and `pat2` finds the JTAG hack. Its known-modified list
  only names it in the log.
- Also check that `xebuild update` keeps the `[rawpatch]` line. Native
  xeBuild support is §4.7.

**W7. Phase 2 (optional, after JTAG2 is complete): split-CB first chain**
(§4.8). Static checks first, answers in STATUS.md. Nothing is built until
1-3 pass:
1. **Fused LDV.** Whether a zero-paired CB_A/CB_B 5774 skips or passes the
   CB LDV check for any fused value (the user's statement), and what
   CB_A's header word 0x1800 does. Compare CB 5770, which refuses a higher
   fused LDV (inferred from the user's statement; check it too).
2. **The fuse paths, redone for the new bootloaders.**
   - CD 5774 with a zero-paired CF: what it compares the CF's word at
     0x21C with, and how it sets BldrFlags 0x4000 and 0x8000. Compare CD
     5770's behaviour (W1.6).
   - Whether CB_A, CB_B or CD 5774 blows or writes any fuse.
   - The 17559 gate (`XeKeysLockSystemUpdate`) must stay closed exactly
     as it is with CB/CD 5770.
3. **The SMC trigger survives the split chain.** CB_A, CB_B and CD 5774 mustn't
   touch the SFCX registers before the RTC query (W1.3, redone).
4. How CB_B is encrypted for a zero-paired CB_A, and with which key: glitch2m's
   path, from xeBuild-reBuild and `cba_9188_mfg.bin`.
5. xeBuild-reBuild: the `FILE_JTAG_CB_B` slot, the jtag2 layout and the
   `_jtag2.ini` lines (§4.8), on top of §4.7.
6. The image checks: extend `image_check_j2.py` with the CB_A/CB_B slots,
   their zeroed pairing, and the first chain ending before 0x70000.
7. **Hardware** (the user flashes):
   - **H5:** the split first chain on the Falcon. Pass looks like H3kvraw's:
     the dashboard, and XeLL on eject.
   - **H5b**, if the user has one: a console whose fused CB LDV CB 5770
     refuses. This is what proves the LDV claim. No network and no update
     media, as for every first-chain test.

## 6. Risks

| Risk | Shows as | Mitigation |
|---|---|---|
| The Phase1 stack PA isn't 0x873E00 on real hardware (it comes from neoxe; no emulator here) | H2: POST stops at 0x6A, or the boot just continues | W1.9 measured PA 0x873E00 and VA 0x3A074E00 on hardware, as FullChain has them. That was on the second chain (CB 5771/CD 8453, patched 17559). The user says kernel structures sit in the same place on every boot of a given kernel, so the zero-paired first chain should match. H2 confirms it; fall back to a kernel `.data` target (the kernel image has a fixed PA) |
| The DMA lands after the reply | H2 fails intermittently | the delay patch (§4.1) |
| DMA into a live, cached stack isn't coherent | H2 | the classic hack relied on DMA'd kernel data being seen; H2 settles it |
| 17559 doesn't boot from the 5770 CB/CD | H1 with a clean SMC | out of scope for this plan; try other zero-paired CB/CD |
| A retail 17559 boot blows fuses | (must never happen) | W1.6: at boot, only `XeKeysLockSystemUpdate`, after the trigger, gated by BldrFlags 0x4000 set and 0x8000 clear. Every boot that gets past the trigger point reaches it: H1, and any H2 that misses. CD 5770 sets 0x4000 from the CF header and 0x8000 when the CF's pairing/LDV word matches; zero-paired, it matches 0. So the JTAG CF needs word 0. xeBuild zeroes it on load; W4 checks the image. Past the kernel, a zero-paired boot sets HV status 0x8, and xam launches `MfgBootLauncher.xex` instead of the dash (`w1_mfg.py`). xam imports no fuse export. `MfgBootLauncher.xex` isn't checked; the user's call is that it does nothing without a manufacturing environment. No network or update media, because titles can call the exported fuse functions |
| SFCX registers are rewritten before the trigger | memory corruption at the trigger | W1.3 |
| The chain outgrows its room (0x3000 bytes in the SMC config block; the patches slot for the addon) | generator assert | §4.3 "If the chain outgrows both" |
| Something erases or rewrites SMC config block 0x3DF at run time | the next boot stops at 0x6A with no D-code | reflash. No 17559 kernel or xam code builds that address (scan); not ruled out: a writer that computes it from the flash geometry, or the SMC writing its own config |
| An addon is placed after `jtag2` and silently dropped (addon carrier only) | W4 log and offset check | `-a jtag2` last, no options.ini addons |
| freeboot hangs catching threads | H3: chain markers all posted, no XeLL | processors start before the trigger; check the IPI path; use the POST-stub landing |
| Phase 2: CD 5774 treats a zero-paired CF differently from CD 5770 and opens a fuse path | (must never happen) | W7.2: it does treat it differently (no zero-pairing path; H5 stopped in CD). The JTAG CF is paired with the fused CF LDV, checked against fuse lines 7-11; CD 5774 then gives 0xD000. H5 again with no network and no update media |

## 7. Test setup

The target console is a Falcon with ARGON_DATA wiring, so the SMC is
`SMCfzj.bin`. It has a POST reader attached. There's no neoxe, so the first
stage is validated on hardware only (W1.9, H2).
