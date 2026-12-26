"""W1.2: the stack frames at the RTC trigger, checked as raw instruction words.

The SMC DMAs one 0x200-byte page over the stack while HalSendSMCMessage waits
for the RTC reply. FullChain's stage 0 (Xbox360FullChain/dma.py) assumes,
with page = HalQueryRealTimeClock's r1 - 0x10:
  page+0x00  HalSendSMCMessage's saved r31        (__savegprlr_27, -0x10)
  page+0x08  HalSendSMCMessage's saved LR          (SMC_STACK_SAVED_LR_OFF)
  page+0x10  HalQueryRealTimeClock's r1 = stage 0  (SMC_STACK_STAGE_OFF)
  page+0x60  the 16-byte RTC reply (r1+0x50), written after the DMA
The PA of the page (0x873E00 in FullChain) is not checked here (W1.9).

usage: python w1_frames.py <out.txt>
"""

import os
import sys

import idb

sys.path.insert(0, os.path.join(idb.ROOT, "third_party", "Xbox360FullChain"))
import dma  # noqa: E402

# EAs from ce_17559.bin.i64; each check below asserts the IDB name and bytes.
HQRTC = 0x800695D8          # HalQueryRealTimeClock
HSSM = 0x80067F48           # HalSendSMCMessage
SAVEGPRLR_27 = 0x8010CBC4   # __savegprlr_27
RESTGPRLR_27 = 0x8010CC14   # __restgprlr_27
DPC = 0x80068C40            # HalpDpcForSMCRequest
DPC_REPLY_LEN = 0x80068FA4  # li r5,0x10 before memcpy(reply, fifo copy, 0x10)

FRAME = 0x90


def bl(ea, target, link=1):
    return 0x48000000 | ((target - ea) & 0x03FFFFFC) | link


def main(out_path):
    with idb.session(out_path) as out:
        import idc

        def word(ea, want, what):
            got = idc.get_wide_dword(ea)
            assert got == want, "%08X %s: %08X != %08X" % (ea, what, got, want)
            out.write("%08X %08X  %s\n" % (ea, got, what))

        for ea, name in ((HQRTC, "HalQueryRealTimeClock"), (HSSM, "HalSendSMCMessage"),
                         (SAVEGPRLR_27, "__savegprlr_27"), (RESTGPRLR_27, "__restgprlr_27"),
                         (DPC, "HalpDpcForSMCRequest")):
            assert idc.get_func_name(ea) == name, (hex(ea), idc.get_func_name(ea))

        out.write("HalQueryRealTimeClock\n")
        word(0x800695E8, 0x9421FF70, "stwu r1,-0x90(r1)")
        word(0x800695F8, 0x38810050, "addi r4,r1,0x50   reply buffer")
        word(0x800695FC, 0x38610060, "addi r3,r1,0x60   command buffer")
        word(0x80069608, 0x39600004, "li r11,4")
        word(0x8006960C, 0x99610060, "stb r11,0x60(r1)  command 0x04")
        word(0x80069610, bl(0x80069610, HSSM), "bl HalSendSMCMessage")
        word(0x80069680, 0x38210090, "addi r1,r1,0x90")

        out.write("HalSendSMCMessage\n")
        word(0x80067F4C, bl(0x80067F4C, SAVEGPRLR_27), "bl __savegprlr_27 (before stwu: saves at caller r1)")
        word(0x80067F50, 0x9421FF70, "stwu r1,-0x90(r1)")
        word(0x80068078, 0x38210090, "addi r1,r1,0x90")
        word(0x8006807C, bl(0x8006807C, RESTGPRLR_27, 0), "b __restgprlr_27")

        out.write("__savegprlr_27 / __restgprlr_27\n")
        word(SAVEGPRLR_27 + 0x10, 0xFBE1FFF0, "std r31,-0x10(r1)")
        word(SAVEGPRLR_27 + 0x14, 0x9181FFF8, "stw r12,-8(r1)    LR")
        word(RESTGPRLR_27 + 0x10, 0xEBE1FFF0, "ld r31,-0x10(r1)")
        word(RESTGPRLR_27 + 0x14, 0x8181FFF8, "lwz r12,-8(r1)    LR")

        out.write("HalpDpcForSMCRequest\n")
        word(DPC_REPLY_LEN, 0x38A00010, "li r5,0x10        reply copy length")
        word(DPC_REPLY_LEN + 4, bl(DPC_REPLY_LEN + 4, idc.get_name_ea_simple("memcpy")), "bl memcpy")

        # Derived page layout (page = HalQueryRealTimeClock's r1 - 0x10).
        stage = 0x10
        lr_slot, r31_slot, reply = stage - 8, stage - 0x10, stage + 0x50
        assert (lr_slot, stage) == (dma.SMC_STACK_SAVED_LR_OFF, dma.SMC_STACK_STAGE_OFF)
        assert r31_slot == 0 and reply + 0x10 <= dma.SFCX_PAGE_SIZE
        # HalSendSMCMessage's own frame (with its wait event) is below the page.
        assert stage - FRAME < 0
        out.write("\npage+%#x saved r31, page+%#x saved LR, page+%#x stage 0 (r1), "
                  "page+%#x..%#x RTC reply\nOK\n" % (r31_slot, lr_slot, stage, reply, reply + 0xF))


if __name__ == "__main__":
    main(sys.argv[1])
