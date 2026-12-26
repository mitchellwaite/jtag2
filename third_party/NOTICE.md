# Third-party files

These files are copied unmodified from their upstream repositories, so the
tools run without separate clones. The tools import them from here.

## Xbox360FullChain

- **Source:** <https://github.com/kmx360/Xbox360FullChain>, branch `jtag2`,
  commit `2d8feb2aab820c2be74d862921f90a44eb0b7c4f` ("Add early-boot SMC/SFCX
  DMA exploit support").
- **Files:** `dma.py`, `gadgets.py`, `iptv.py`, `rsa.py`, `nand.py`, and the
  upstream `README.md`, which holds the project's credits.
- **What JTAG2 uses:**
  - the stage 0 builder (`dma.py`);
  - the IPTV hypervisor chain and its data segment (`iptv.py`, `rsa.py`);
  - the 17559 gadget and function table (`gadgets.py`);
  - the NAND ECC and page helpers (`nand.py`).
- **Licence:** upstream has no licence file. All rights stay with its
  authors.

## XeBuild

- **Source:** <https://github.com/cOzInABox/XeBuild>, commit
  `d5a4a943bc4c8d701b50917d2f190ac8bb542726`.
- **Files:** `_build/17559/_jtag.ini` and the upstream `LICENSE`.
- **What JTAG2 uses:** `su_extract.py` and `w1_zeropair.py` check the
  CF/CG and bootloader CRCs against `_jtag.ini`.
- **Licence:** MIT, copyright cOz. See `XeBuild/LICENSE`.
