"""H3 ex-KV route: fill IPTV key slot 0x103 without the ATTU image mapping.

After H3m (STATUS.md), the zero-paired chain's MFG mode refuses ATTU, and
HvpKeysExSetKey needs ATTU's privilege for slots 0x103/0x104. This asserts
the other way in:
  1. HvpIptvSetSessionKey reads slot 0x103 straight from the extended key
     vault ([r2+0x16398] + 0xA18) and checks no privilege. The slot tables
     put 0x103 at 0xA00 (+0x18) and 0x104 at 0xD90 (+0x18), fixed 0x390.
  2. HvpKeysExLoadKeyVault (syscall 0x4F, kernel stub 0x80108550) copies a
     4 KB-aligned 0x4000-byte buffer into the vault and accepts it if
     sub_3760 does. Its gates: HV flags 0x2 and 0x1 set, 0x100 clear. No
     privilege, no MFG test. It sets 0x100 either way.
  3. sub_3760 is the KV check: key = 16 bytes at HV 0x20, RC4 key =
     HMAC-SHA(key, vault[0:0x10]), decrypt vault[0x10:0x4000], then
     HMAC-SHA(key, plaintext || 07 12)[:16] must equal vault[0:0x10].
     sub_75B8 checks the main KV from flash with it, so the key is the CPU
     key (inferred; the model verifies the console's real KV, STATUS.md).
  4. Only HvpKeysExCreateKeyVault and HvpKeysExLoadKeyVault set 0x100, and
     the kernel calls them only from Phase1Initialization after the trigger.
  5. The kernel functions the new chain calls: memset, XeCryptRc4,
     KeStallExecutionProcessor.

usage: python h3_exkv.py <out.txt>
"""

import sys

import idb

LOAD = 0x62C0           # HvpKeysExLoadKeyVault
CHECK = 0x3760          # sub_3760, the KV check
KV_FROM_FLASH = 0x75B8  # sub_75B8 (from HvpKeysInitialize)
IPTV = 0x30B70          # HvpIptvSetSessionKey
KSTUB_LOAD = 0x80108550     # HvxKeysExLoadKeyVault
TRIGGER_CALL = 0x80061124   # Phase1Initialization's HalQueryRealTimeClock call (STATUS.md, W1.9)
KERNEL = {"memset": 0x8010D110, "XeCryptRc4": 0x801150E0, "KeStallExecutionProcessor": 0x80073484}


def main(out_path):
    with idb.session(out_path) as out:
        import ida_bytes
        import idautils
        import idc

        w = idc.get_wide_dword
        dis = lambda a: " ".join(idc.generate_disasm_line(a, 0).split())  # noqa: E731

        def expect(want):
            bad = {hex(a): dis(a) for a, v in want.items() if dis(a) != v}
            assert not bad, bad

        for ea, n in ((LOAD, "HvpKeysExLoadKeyVault"), (CHECK, "sub_3760"), (KV_FROM_FLASH, "sub_75B8"),
                      (IPTV, "HvpIptvSetSessionKey"), (KSTUB_LOAD, "HvxKeysExLoadKeyVault"), *((v, k) for k, v in KERNEL.items())):
            assert idc.get_func_name(ea) == n, (hex(ea), idc.get_func_name(ea))

        # 1. slot tables and the IPTV reads
        for key, off in ((0x103, 0xA00), (0x104, 0xD90)):
            i = key - 0x100
            assert ida_bytes.get_word(0x10FA4 + 2 * i) == off
            ent = ida_bytes.get_dword(0x10FC0 + 4 * i)
            assert ent & 0xFFFF == 0x390 and ent >> 16 & 1, hex(ent)
        expect({0x30BAC: "ld r11, 0x6398(r11)", 0x30BB0: "addi r31, r11, 0xA18",
                0x30BC4: "ld r11, 0x6398(r11)", 0x30BC8: "addi r31, r11, 0xDA8",
                0x30BCC: "lwz r11, 0(r31)"})
        s, e = IPTV, idc.get_func_attr(IPTV, idc.FUNCATTR_END)
        calls = sorted({idc.get_func_name(t) for a in range(s, e, 4) for t in idautils.CodeRefsFrom(a, 0)
                        if idc.get_func_name(t) and not s <= t < e})
        assert "sub_B100" not in calls and not any(0x30 == x.to for a in range(s, e, 4) for x in idautils.DataRefsFrom(a)), calls
        out.write("IPTV: slot 0x103 = vault+0xA18 (0x104 +0xDA8), 0x390 fixed; no privilege or flag test: OK\n")

        # 2. the load's gates and path
        assert w(0x15FD0 + 4 * 0x4F) == LOAD
        assert [w(KSTUB_LOAD + 4 * i) for i in range(3)] == [0x3800004F, 0x44000002, 0x4E800020]
        expect({0x62D4: "rlwinm r11, r11, 0,30,30", 0x62DC: "beq cr6, loc_63B0",       # 0x2 set
                0x62E4: "rlwinm r11, r11, 0,23,23", 0x62EC: "bne cr6, loc_63B0",       # 0x100 clear
                0x62F4: "clrlwi r11, r11, 31", 0x62FC: "beq cr6, loc_63B0",            # 0x1 set
                0x6300: "clrlwi r11, r31, 20",                                          # 4 KB aligned
                0x6318: "cmplwi cr6, r4, 0x4000",
                0x633C: "bl sub_3280", 0x6350: "ld r3, 0x6398(r31)", 0x6354: "bl HV_memcpy",
                0x635C: "bl sub_3760", 0x6364: "bne cr6, loc_63A8",
                0x6384: "li r3, 0x100", 0x6388: "bl sub_3830",
                0x63A8: "li r29, 0", 0x63AC: "b loc_6380"})
        # sub_3280: 128-byte aligned, nonzero, in PA 0x40000..0x20000000
        expect({0x3294: "clrlwi r11, r3, 25", 0x32B8: "lis r11, 0x1FFB", 0x32BC: "addis r10, r3, -4",
                0x32CC: "lis r11, 0x2000"})
        out.write("HvpKeysExLoadKeyVault: gates 0x2, 0x1 set and 0x100 clear; 4 KB-aligned 0x4000 buffer; "
                  "accepts what sub_3760 accepts: OK\n")

        # 3. sub_3760 = the KV check; sub_75B8 uses it on the main KV from flash
        expect({0x37A4: "li r11, 0x712", 0x37A8: "li r4, 0x10", 0x37AC: "li r3, 0x20 # ' '",
                0x37B0: "sth r11, 0xC0+var_60(r1)", 0x37B4: "bl jt_XeCryptHmacSha",
                0x37BC: "li r6, 0x3FF0", 0x37C0: "li r4, 0x10", 0x37C8: "mr r5, r30", 0x37CC: "bl jt_XeCryptRc4",
                0x37E0: "li r8, 2", 0x37E4: "addi r7, r1, 0xC0+var_60", 0x37E8: "li r6, 0x3FF0",
                0x37F8: "li r3, 0x20 # ' '", 0x37FC: "bl jt_XeCryptHmacSha",
                0x3800: "li r5, 0x10", 0x380C: "bl jt_XeCryptMemDiff",
                0x7618: "bl CopyBy64", 0x7620: "bl sub_3760"})
        out.write("sub_3760: HMAC-SHA(HV 0x20, 16) / RC4 0x3FF0 / HMAC over plaintext + 0712; "
                  "sub_75B8 checks the flash KV with it: OK\n")

        # 4. who sets 0x100, and when the kernel loads or creates the vault
        setters = []
        for c in idautils.CodeRefsTo(0x3830, 0):
            if any(w(a) == 0x38600100 for a in range(c - 0x10, c, 4)):    # li r3, 0x100
                setters.append(idc.get_func_name(c))
        assert sorted(setters) == ["HvpKeysExCreateKeyVault", "HvpKeysExLoadKeyVault"], setters
        for f in ("XeKeysExLoadKeyVault", "XeKeysExCreateKeyVault"):
            ks = [x for x in idautils.CodeRefsTo(idc.get_name_ea_simple(f), 0)]
            assert ks and all(idc.get_func_name(x) == "Phase1Initialization" and x > TRIGGER_CALL for x in ks), (f, ks)
        for st in (0x80108540, KSTUB_LOAD):     # the Hvx stubs: called only by their Xe wrappers
            assert {idc.get_func_name(x) for x in idautils.CodeRefsTo(st, 0)} <= {"XeKeysExCreateKeyVault", "XeKeysExLoadKeyVault"}
        out.write("flag 0x100: set only by the vault create/load; the kernel calls them after the trigger: OK\n")

        # 5. kernel functions
        assert [w(KERNEL["memset"] + 4 * i) for i in range(3)] == [0x38050001, 0x7C0903A6, 0x60660000]   # addi r0,r5,1; mtctr; mr r6,r3
        assert [w(KERNEL["KeStallExecutionProcessor"] + 4 * i) for i in range(2)] == [0x78630020, 0x1C630032]  # clrldi r3; mulli r3,50
        out.write("kernel: memset 8010D110, XeCryptRc4 801150E0, KeStallExecutionProcessor 80073484 (us x 50 tb): OK\n")

        # 6. no way into slot 0x103 without a sealed vault (FullChain mfg-mode review, STATUS.md)
        # HvpKeysExSetKey: needs flags 0x2, 0x100 (a vault already created or loaded) and 0x1;
        # keys 0x100..0x10D; 0x103..0x108 also need privilege 8 (sub_B100 = jt1[0x28])
        expect({0x64B0: "rlwinm r11, r11, 0,30,30", 0x64BC: "beq cr6, loc_65D8",
                0x64C4: "rlwinm r11, r11, 0,23,23", 0x64CC: "beq cr6, loc_65D8",
                0x64D4: "clrlwi r11, r11, 31", 0x64DC: "beq cr6, loc_65D8",
                0x64E4: "cmplwi cr6, r11, 0xD", 0x64EC: "addi r11, r31, -0x103", 0x64F0: "cmplwi cr6, r11, 5",
                0x64F8: "li r3, 8", 0x64FC: "bl sub_B100", 0x6554: "addi r28, r11, 0x18",
                0x655C: "rlwinm r11, r31, 0,15,15", 0x656C: "cmplw cr6, r30, r29",   # fixed size: exact length
                0x658C: "cmplw cr6, r30, r29", 0x6598: "cmplwi cr6, r11, 2"})       # variable: len + 2 <= size
        assert [w(0xB100), w(0xB104) >> 26] == [0x39600028, 18]
        # the slots are packed: no key's write reaches past its own slot into 0x103
        ends = [ida_bytes.get_word(0x10FA4 + 2 * i) + (ida_bytes.get_dword(0x10FC0 + 4 * i) & 0xFFFF) for i in range(0xE)]
        offs = [ida_bytes.get_word(0x10FA4 + 2 * i) for i in range(0xE)]
        assert offs[0] == 0 and ends[:-1] == offs[1:] and 0x18 + ends[-1] <= 0x4000, (offs, ends)
        # privilege table (r2+0x16940): only the image mapping fills it (displacement scan of the HV)
        users = sorted({idc.get_func_name(a) for a in range(0, 0x40000, 4) if "0x6940" in idc.generate_disasm_line(a, 0)})
        assert users == ["HvpCreateImageMapping", "HvpUnmapImage", "HvpUnmapImageRange"], users
        # the mapping checks a signature over the image info before it uses it
        expect({0x2CADC: "bl HvpXeCryptSha", 0x2CB08: "bl sub_29A68", 0x2CB14: "blt cr6, loc_2D0DC"})
        # the vault: sub_270 = 0x76_01EE0000, vault = +0x4000 (RAM PA 0x01EE4000 behind the HV's
        # protection bits, so a device DMA can't plant plaintext there: inferred)
        assert [w(0x270 + 4 * i) for i in range(4)] == [0x38600076, 0x786307C6, 0x646301EE, 0x4E800020]
        expect({0x3F9C: "bl sub_270", 0x3FC4: "addi r11, r3, 0x4000", 0x3FC8: "std r11, 0x6398(r10)"})
        out.write("no other way in: ExSetKey needs a vault and privilege 8 for 0x103-0x108; slots packed; "
                  "privilege 8 only from a signed image mapping; vault at 0x76_01EE4000: OK\n")
        out.write("all OK\n")


if __name__ == "__main__":
    main(sys.argv[1])
