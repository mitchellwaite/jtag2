# JTAG2: retail 17559 as the JTAG first chain

JTAG2 is a proof of concept. It boots a JTAG Xbox 360 into the 17559
hypervisor exploit (`HvxIptvSetSessionKey`) in place of King Kong. The image is
built with **stock xeBuild**: no source changes, only different input files.

On a classic JTAG image, the first chain boots 4532, and the SMC's DMA
triggers the King Kong bug. On a JTAG2 image, the first chain boots an
unpatched retail 17559, and the same DMA starts
[Xbox360FullChain](https://github.com/kmx360/Xbox360FullChain)'s 17559 IPTV
exploit chain. The chain then hands off to xeBuild's own freeboot and its
patched second chain, as classic JTAG does.

**Status: one console.** One Falcon (ARGON_DATA wiring, 16 MB NAND) boots a
JTAG2 image to the dashboard and to XeLL. That was the owner's report, on the
first try. Nothing else has been tested: other boards, other wiring, the
network, or repeated cold boots. The hardware log is in
[STATUS.md](STATUS.md), and the design is in [PLAN.md](PLAN.md).

## Read this first

- **You can lose the console.** Have two matching NAND dumps of your own
  console, the CPU key, and a way to write the NAND without the console
  booting (JTAG or SPI flasher).
- **Keep the console offline.** No network cable, no Wi-Fi, no USB or disc
  with a system update on it. The first chain runs an unpatched retail 17559.
  Whether anything can blow fuses in that window hasn't been worked out
  (PLAN.md W1.6). Fuses are permanent, and a higher fused LDV can end JTAG for
  good.
- **Console-unique files.** These are unique to your console and must not be
  shared or published: `jtag2raw.bin`, the built image and the xeBuild log.
  `jtag2raw.bin` holds 0x20 bytes derived from the CPU key. The log holds the
  CPU key itself, the serials, the pairing data and the DVD key. The other
  outputs listed below are the same for every console.
- **Scope.** This is for booting homebrew on your own console. It has nothing
  to do with Xbox Live.

## What you need

**The console:**
- A Falcon that already boots a classic JTAG image (`xeBuild -t jtag`) built
  from its own dump. That means the JTAG wiring, a 16 MB NAND, a fuse state
  that CB 5770 accepts, and the CPU key.
- JTAG2 uses the same first chain, CB/CD 5770, so it should run on the same
  consoles (inferred).
- Only ARGON_DATA wiring has been tested. AUD_CLAMP needs the other SMC (see
  step 3).

**On the PC (Windows):**
- **xeBuild**, either release:
  - xeBuild reBuild v1.21 (build `5feef3f0`): the tested image was built with
    it;
  - cOz's xeBuild 1.22.669 (`_build/xeBuild.exe` in
    [cOzInABox/XeBuild](https://github.com/cOzInABox/XeBuild)): see the note
    under step 6.
- **xeBuild's 17559 version folder**, with `su20076000_00000000`, and its
  `common/` bootloaders. A classic JTAG build already needs both.
- **Python 3 with capstone** (`python -m pip install capstone`). Tested with
  Python 3.15.0 and capstone 5.0.7.
- **Git.**

**Your console's data:**
- `nanddump.bin`, a current dump;
- `cpukey.txt`;
- the 1BL key, in xeBuild's `options.ini` or `1blkey.txt` as usual.

**The decrypted JTAG SMC:**
- ARGON_DATA: `SMCfzj.bin`. AUD_CLAMP: `SMCaud.bin`. These are the decrypted
  Falcon, Zephyr and Jasper JTAG SMCs; some xeBuild distributions ship them
  in `data\`.
- `smc_jtag2.py` checks the input by CRC and refuses any SMC it doesn't know.

## Step by step

The examples assume xeBuild is in `C:\xeBuild` and this repository is in
`C:\jtag2`. Run the Python tools from the repository root.

### 1. Get the repository

```powershell
git clone <this repository's URL> C:\jtag2
```

```powershell
cd C:\jtag2
```

Everything the tools need from other projects is in `third_party/`, copied
unmodified. [third_party/NOTICE.md](third_party/NOTICE.md) gives each file's
source and commit:
- five modules from Xbox360FullChain's `jtag2` branch, which give the stage
  0 and IPTV chain builders;
- xeBuild's `17559/_jtag.ini`, whose CRCs `su_extract.py` checks the
  extracted CF/CG against.

### 2. Put your inputs in place

```powershell
mkdir SMC_blobs, nand_data
copy <SMCfzj.bin or SMCaud.bin> SMC_blobs\
copy <your cpukey.txt> nand_data\cpukey.txt
```

- `nand_data\cpukey.txt` needs the CPU key as 32 hex digits.
  `jtag2_chain.py` reads it from there.
- `.gitignore` already excludes `nand_data/`, `SMC_blobs/` and `jtag2/out/`.

### 3. Generate the JTAG2 inputs

```powershell
python jtag2\tools\su_extract.py --key C:\xeBuild\options.ini C:\xeBuild\17559\su20076000_00000000 jtag2\out
```

```powershell
python jtag2\tools\smc_jtag2.py SMC_blobs\SMCfzj.bin jtag2\out
```

```powershell
python jtag2\tools\jtag2_chain.py C:\xeBuild\17559\bin jtag2\out
```

- **`su_extract.py`** decrypts the 17559 CF and CG from the system update the
  way xeBuild does, and checks their CRCs. `--key` takes `options.ini` (a
  `1blkey = ...` line) or `1blkey.txt`.
- **`smc_jtag2.py`** patches the SMC. It changes the GPU-JTAG DMA's target to
  the kernel stack page and adds a short delay, then checks the result in an
  8051 interpreter.
  - It's deterministic: the same input SMC gives the same output on every
    console.
  - Pass `SMCaud.bin` instead for AUD_CLAMP wiring.
- **`jtag2_chain.py`** builds stage 0 and the stage-1 chain. Every generator
  asserts its own checks and stops on a failure.
  - `jtag2_chain.py` also writes other variants under `jtag2\out\w3\` (probes
    and the addon fallback from development). Only `h3kvraw` is used here.

You now have these files. Compare the console-independent ones with the
SHA-256 values below.

| File | SHA-256 | Goes to |
|---|---|---|
| `jtag2\out\cf_17559.bin` | `c098fdf3c473ca5c5e121c6e5cfa150417508f2bb70b943daa0877ccba07a412` | version folder |
| `jtag2\out\cg_17559.bin` | `a469f770ef9d363c7f85004eefd9ed225ec99983ba316c85e715e1192896afc4` | version folder |
| `jtag2\out\w3\h3kvraw\jtag2raw.bin` | unique to your console; 0x27F4 bytes | version folder |
| `jtag2\out\w3\h3kvraw\payload.bin` | `227035270878e24c3317985a241b528a5b8c8fdfd1d5da01d1b4125553d65f68` | version folder's `bin\` |
| `jtag2\out\smc_jtag2.bin` from `SMCfzj.bin` | `182fc055fc591745e7724237fbf674767d8cf71a0d822ba0539bed58347d1b2c` | data folder, as `smc.bin` |
| `jtag2\out\smc_jtag2.bin` from `SMCaud.bin` | `75971ce134a0c15a9fb0b1bf9189161d8e661a14e3ef652de2a255991a046123` | data folder, as `smc.bin` |

These hashes assume the input files below:

| Input | SHA-256 |
|---|---|
| `SMCfzj.bin` | `fb3c03635332f3153c72fbd0d2f22e54da131462cc5d47dc32d9f67dfa02315f` |
| `SMCaud.bin` | `f1d532f6e85c9dc528c44b9734cc58ee2000cdca2ae2a085b8674af86524a029` |
| `su20076000_00000000` | `8119312192ad3ac41345336c6302a97bc471af2ab6689f04ffe92e9e07bc7c45` |

### 4. Make a JTAG2 version folder

Copy `C:\xeBuild\17559` to `C:\xeBuild\17559j2`. That leaves the stock folder
for normal builds. xeBuild takes the folder name from `-f` and the version
from the ini, so the name can be anything. Then edit
`17559j2\_jtag.ini`:

1. **The first chain boots 17559.** In the `[falconbl]` section only, lines 4
   and 5 become copies of lines 8 and 9. The file has the same lines in every
   board's section, so don't search and replace.

   ```ini
   [falconbl]
   cb_5770.bin,3279f0d5
   cd_5770.bin,d04e8927
   ce_1888.bin,ff9b60df
   cf_17559.bin,0883e155
   cg_17559.bin,10fbc84d
   cb_5771.bin,859140f0
   cd_8453.bin,25e0acd0
   cf_17559.bin,0883e155
   cg_17559.bin,10fbc84d
   ```

   Lines 4 and 5 were `cf_4532.bin,d28ef722` and `cg_4532.bin,2530f8ce`.

2. **xeBuild places the chain.** Add this section just before `[security]`:

   ```ini
   [rawpatch]
   jtag2raw.bin,0xF7D000

   ```

   NAND 0xF7D000 is in the SMC config block (0xF7C000). xeBuild fills only
   that block's first 0x1000 bytes, so the chain sits in pages nothing else
   uses. This offset is right only for 16 MB small-block NANDs.

Then copy the files in:

| From `C:\jtag2\jtag2\out\` | To |
|---|---|
| `cf_17559.bin`, `cg_17559.bin`, `w3\h3kvraw\jtag2raw.bin` | `C:\xeBuild\17559j2\` |
| `w3\h3kvraw\payload.bin` | `C:\xeBuild\17559j2\bin\payload.bin` (xeBuild then uses it in place of its built-in JTAG payload) |

xeBuild loads the JTAG CF/CG from files, not from the system update. It
looks in the version folder itself, not in `bin\`.

### 5. Make a data folder

Make a new, empty `C:\xeBuild\jtag2data` holding exactly these four files:

| File | From |
|---|---|
| `nanddump.bin` | your console's dump |
| `cpukey.txt` | your CPU key |
| `smc.bin` | `C:\jtag2\jtag2\out\smc_jtag2.bin`, renamed |
| `xell-2f.bin` | your xeBuild distribution: in `data\` or next to `xeBuild.exe`, depending on which one you have |

Don't reuse a data folder that holds `crl.bin`, `dae.bin`, `extended.bin`,
`secdata.bin`, `kv.bin` or `smc_config.bin` from another build. xeBuild
prefers those files to its own sources. The tested build had none of them,
so xeBuild took `crl.bin` and `dae.bin` from the system update and the rest
from the dump.

### 6. Build

```powershell
cd C:\xeBuild
```

```powershell
.\xeBuild.exe -t jtag -c falcon -d jtag2data -f 17559j2 -norandom -noenter -v updflash.bin > build_jtag2.log
```

- This is an ordinary JTAG build. There's no `-a` addon, because the chain
  comes from `[rawpatch]`.
- `-v` writes the log lines that step 7 checks.
- `-norandom` is optional. The tested image used it.

The image that booted was built with xeBuild reBuild v1.21 `5feef3f0`, and
these steps reproduce it byte for byte. The only differences are the
filesystem files that xeBuild stamps with the build time (crl, dae, secdata
and the FS table).

cOz's xeBuild 1.22.669 builds the same image, except for one header word:
- At 0x70, the patch-slot size, 1.22 writes 0 instead of 0x10000. Stock
  xeBuild does that for every JTAG image. reBuild sets 0x10000 by default,
  and its source says J-Runner also writes 0x10000 when the word is 0
  (`image_write.c`).
- 1.22 also logs `Writing CG zeropair patch slot overflow data` where reBuild
  logs `Writing CG patch slot overflow data`. The data is the same.
- No image built with 1.22 has been booted.

### 7. Check before you flash

Read `build_jtag2.log` and find each of these lines:

| Log line | What it shows |
|---|---|
| `reading 17559j2/bin/payload.bin (0x200 bytes)` | your stage 0, not xeBuild's built-in payload |
| `reading jtag2data/smc.bin (0x3000 bytes)`, then `unknown SMC found` and `jtag hack found in SMC binary!` | the patched SMC, still recognised as a JTAG SMC |
| `found (4) 'cf_17559.bin' crc: 0x0883e155`, `found (5) 'cg_17559.bin' crc: 0x10fbc84d`, and the same for (8) and (9) | 17559 in both chains |
| `adding cf_17559.bin at raw offset 0x00070000` and `... 0x00080000` | both CF slots |
| `[rawpatch] (1): 'jtag2raw.bin' copied to offset 0xf7d000 len: 0x27f4 (end: 0xf7f7f4) successfully!` | the chain where stage 0 expects it |
| `setting LDV from image to N` | the second chain's LDV, taken from your dump, as for any JTAG image |

Also check that:
- no line contains `ERROR`;
- the only `WARNING` is the missing `jtag2data/options.ini`;
- there's no `added 0x... bytes to patches` line, since nothing was added to
  the patch area.

xeBuild zero-pairs the JTAG CF as it loads it. It clears CF bytes 0x20-0x22F
and refills only the nonce and its filler, so the first chain's CF has
pairing and LDV 0 and slot byte 0, as CD 5770's zero-paired path needs. `jtag2\tools\image_check_j2.py` decrypts the image and
checks this, along with every offset in PLAN.md §2.

That check script was written for the developer's console. It compares
against that console's known-good image and an earlier probe build, and
asserts that console's LDV, so it fails on any other console. Use it as a
list of what to check, or adapt it.

### 8. Flash and boot

Flash `updflash.bin` with your usual tool, with the console offline.

On power-on, a working image reaches the dashboard through xeBuild's patched
17559, like a classic JTAG image. The eject button starts XeLL, which is
xeBuild's default. If it doesn't boot, write your known-good image back.

`jtag2\tools\build_image.py h3kvraw full <out.bin>` does steps 4 to 6 in this
repository's own layout. It expects:
- a copy of the xeBuild folder in `work\xebuild`;
- the dump as `nand_data\updflash.bin`;
- the 1BL key in `xebuild_folder\options.ini`.

It deletes its copies of the dump and keys afterwards, and removes the CPU
key from the logs.

## How it works

1. **Power-on.** The patched SMC arms the SFCX DMA over GPU JTAG, as the
   classic hack does, but the target is now the 17559 kernel stack page that
   stage 0 needs.
2. **First chain.** CB/CD 5770 boot zero-paired, then CE 1888 and CF/CG
   17559, so an unpatched retail 17559 hypervisor and kernel start.
3. **Trigger.** On the CPU's first SMC command 0x04 (the RTC query), the SMC
   fires one SFCX `DMA_PHY_TO_RAM`. It copies NAND page 0x200 (`payload.bin`)
   over the live stack page. Classic JTAG uses the same trigger for King
   Kong.
4. **Stage 0.** Stage 0 is FullChain's stage 0, retargeted. It maps the
   64 KB flash window at NAND 0xF70000, copies `jtag2raw.bin` from 0xF7D000
   to the stack and pivots to it.
5. **Stage 1.** Stage 1 is mostly FullChain's IPTV chain:
   - it builds an extended key vault holding the IPTV key (hence the CPU-key
     bytes);
   - it loads that vault;
   - it calls `HvxIptvSetSessionKey` with the overflowing input.
6. **Hand-off.** The hypervisor returns into a small stub. In real mode, the
   stub copies freeboot from NAND 0x90000 and jumps to it, as the classic
   payload does.
7. **Second chain.** Freeboot boots the second chain (CB 5771, CD 8453,
   CF/CG 17559, patched): a normal xeBuild JTAG boot.

The patch area and freeboot are stock, and so is the second chain.

## Limits

- **Boards:** tested on one Falcon. Xenon (CB 1921), Zephyr (CB 4580) and
  Jasper 16 MB (CB 6723) use the same layout and should work the same way
  (inferred), but none has been built or booted.
  - Xenon needs `SMCx.bin`. `smc_jtag2.py` patches it, but its output is
    untested.
  - Each board's first-chain CD hasn't had the static fuse-path check CD 5770
    got.
- **NAND:** 16 MB small block only. The `[rawpatch]` offset is fixed.
- **No newer CBs or split CBs:** the first chain must use a CB with fuse
  sequence 5 or lower.
  - Every newer single CB, and every CB_B, clears the SFCX DMA registers
    before the CD. By then the GPU's JTAG port is closed, so the SMC can't
    arm the DMA again.
  - So JTAG2 runs on the consoles classic JTAG runs on, and no others
    (PLAN.md W6 and §4.8).
- **Not covered:** network use, updating an installed JTAG2 image
  (`xeBuild update`, J-Runner), and boot reliability over many cold boots.

## Credits

- **The 17559 exploit chain:**
  [Xbox360FullChain](https://github.com/kmx360/Xbox360FullChain). Its IPTV
  chain, stage 0, ROP gadgets and "SMC/SFCX target" design are what JTAG2
  runs. JTAG2 uses five of its modules, from the `jtag2` branch (commit
  `2d8feb2`), in `third_party/Xbox360FullChain/`.
  - FullChain's SMC target existed only in its emulator. JTAG2 supplies the
    real DMA.
  - Its README, included with the copied modules, credits these people:
    - the `HvxIptvSetSessionKey` overflow was found independently by Mate
      Kukri ([AI-assisted formal
      verification](https://github.com/kukrimate/xbox-360-hypervisor-verification))
      and [Lander Brandt](https://github.com/landaire/);
    - Emma (InvoxiPlayGames) wrote the
      [write-up](https://github.com/InvoxiPlayGames/x360-research/blob/master/exploits/iptv_session_key_overflow.md).
- **The image builder:** xeBuild by cOz and team
  ([cOzInABox/XeBuild](https://github.com/cOzInABox/XeBuild), MIT). Its
  `17559/_jtag.ini` and `LICENSE` are in `third_party/XeBuild/`. Also
  xeBuild reBuild.
- **Prior work:** the classic JTAG SMC hack, and J-Runner's bootloader and
  SMC files.

Xbox360FullChain has no licence file. Its modules are included unmodified,
and all rights stay with their authors.
