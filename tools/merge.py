#!/usr/bin/env python3
"""
Build a bootable 4 MiB SPI-flash image for the CSR-based headphone from the two
dumps in this repository.

    耳机 固件坏.bin   ("bad")      - original main board.
                                     DFU / BlueCore side was updated successfully,
                                     but the ADSP partition (slot A) was left at
                                     the OLD build when the upgrade died.
                                     Carries the ORIGINAL board's binding identity.
    耳机 未授权.bin   ("donor")    - replacement main board.
                                     Fully updated, healthy ADSP filesystem v539,
                                     but carries the DONOR board's identity, so the
                                     original unit reports "unauthorized".

Merge policy
------------
    everything except ADSP slot A  <-  bad     (keeps the original binding)
    ADSP slot A  0x246000..0x314000 <-  donor   (restores the missing firmware)

Rationale: the two dumps' DFU payloads are byte-identical apart from a signed
per-device identity block, so the DFU is NOT damaged and must not be touched -
it is CRC- and signature-protected and cannot be re-derived.  The ADSP slot, on
the other hand, holds no identity material at all (verified: no serial, no
identity blob, no BD_ADDR) and differs only by build, so it can be taken from
the donor wholesale.

Usage:  python3 tools/merge.py [-o OUT]
"""

from __future__ import annotations

import argparse
import hashlib
import os
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from csr_flash import (ADSP_SLOT_A, REGIONS, adsp_fs_xor16, csr_crc32, load,  # noqa: E402
                       parse_adsp_fs, parse_directory, parse_dfu_header, parse_fs,
                       parse_ps, walk_containers)

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BAD = os.path.join(ROOT, "耳机 固件坏.bin")
DONOR = os.path.join(ROOT, "耳机 未授权.bin")
DEFAULT_OUT = os.path.join(ROOT, "耳机 合并可用.bin")

DFU_BASE = 0x2008
PS_BLOCK = (0x24D0, 0x2678)      # records + 128-byte signature + crc32
FS_SIG = (0x2680, 0x2700)        # 128-byte signature guarding the DFU filesystem
DFU_FS = (0x2678, 0x109208)
DFU_CRC = 0x10B880


# --------------------------------------------------------------------------
def build(bad: bytes, donor: bytes) -> bytes:
    out = bytearray(bad)
    lo, hi = ADSP_SLOT_A
    out[lo:hi] = donor[lo:hi]
    return bytes(out)


# --------------------------------------------------------------------------
def verify(img: bytes, bad: bytes, donor: bytes) -> bool:
    ok = True

    def chk(cond, msg):
        nonlocal ok
        print(("  [ OK ] " if cond else "  [FAIL] ") + msg)
        ok = ok and bool(cond)

    print("\n== 1. geometry ==")
    chk(len(img) == 0x400000, f"image is exactly 4 MiB ({len(img)} bytes)")
    segs = parse_directory(img)
    chk(len(segs) == 35, f"directory holds 35 segments (got {len(segs)})")
    chk(segs[0].offset == 0x2000 and segs[-1].end == 0x3FE000,
        f"directory tiles {segs[0].offset:#x}..{segs[-1].end:#x}")
    chk(img[:0x2000] == bad[:0x2000], "directory identical to source dumps")

    print("\n== 2. DFU image (BlueCore/Kalimba side - identity bearing) ==")
    d = parse_dfu_header(img, DFU_BASE)
    chk(img[DFU_BASE:DFU_BASE + 8] == b"CSR-dfu2", f"magic CSR-dfu2 at {DFU_BASE:#x}")
    chk(d.file_length == 0x10987C and d.header_length == 0x4C8,
        f"file_length={d.file_length:#x} header_length={d.header_length:#x}")
    stored = struct.unpack_from("<I", img, DFU_CRC)[0]
    chk(csr_crc32(img[DFU_BASE:DFU_CRC]) == stored,
        f"DFU file CRC32 @ {DFU_CRC:#x} = {stored:#010x} verifies")
    chk(d.description.strip() == "606 for 10008788",
        f"description {d.description.strip()!r} is the ORIGINAL board's")
    chk(img[0x2000:0x202000] == bad[0x2000:0x202000],
        "whole DFU container taken byte-for-byte from the original dump")

    print("\n== 3. signed per-device identity block ==")
    p0, p1 = PS_BLOCK
    pstored = struct.unpack_from("<I", img, p1 - 4)[0]
    chk(csr_crc32(img[p0:p1 - 4]) == pstored,
        f"identity-block CRC32 @ {p1-4:#x} = {pstored:#010x} verifies")
    chk(img[p0:p1] == bad[p0:p1], "identity records + signature come from the original dump")
    ps = parse_ps(img, p0, p1 - p0)
    chk(ps.ok, f"PersistentStore CRC32 = {ps.crc_stored:#010x} verifies")
    chk(ps.clear == 0 and len(ps.records) == 5,
        f"PersistentStore: clear={ps.clear}, {len(ps.records)} PSKEY records")
    chk([r.key for r in ps.records] == [0x15E, 0x15F, 0x160, 0x161, 0x162],
        "PSKEYs " + ", ".join(f"{r.key:#05x}({len(r.data)}B)" for r in ps.records))
    chk(all(r.action == 2 for r in ps.records), "all records action=SET_ALWAYS")
    chk(len(ps.signature) == 128, "1024-bit store signature present")
    chk(ps.signature == bad[p1 - 4 - 128:p1 - 4],
        "1024-bit identity signature comes from the original dump")
    chk(img[FS_SIG[0]:FS_SIG[1]] == bad[FS_SIG[0]:FS_SIG[1]],
        "DFU filesystem 128-byte signature comes from the original dump")

    print("\n== 4. DFU internal filesystem (vm.app / decoders / dsp1,4,7) ==")
    fs = parse_fs(img, DFU_FS[0], DFU_FS[1])
    chk(fs.checksum == 0, f"filesystem XOR-16 self-checksum = {fs.checksum:#x} (0 = valid)")
    chk(len(fs.files) == 27, f"27 entries (got {len(fs.files)})")
    names = {f.name.rstrip("/") for f in fs.files}
    chk({"vm.app", "sbc_decoder.kap", "aac_decoder.kap", "mp3_decoder.kap",
         "aptx_decoder.kap", "aptxhd_decoder.kap"} <= names,
        "vm.app and all codec .kap files present")
    chk(img[0x2704:DFU_CRC] == donor[0x2704:DFU_CRC],
        "DFU filesystem body identical in both dumps (both sides run the same BlueCore build)")

    print("\n== 5. ADSP slot A (the repaired partition) ==")
    lo, hi = ADSP_SLOT_A
    a = parse_adsp_fs(img, lo)
    chk(img[lo:hi] == donor[lo:hi], "slot A taken byte-for-byte from the donor dump")
    chk(a.footer_ok, f"footer magic+size_copy valid (size_in_words={a.size_in_words:#x}, end={a.end:#x})")
    chk(adsp_fs_xor16(img, a) == 0, "slot A XOR-16 self-checksum = 0 (valid)")
    paths = {f.name for f in a.files}
    chk(a.nfiles == 74, f"74 blocks (got {a.nfiles}; the damaged dump had 40)")
    chk("version.txt" in paths, "version.txt present")
    vt = [f for f in a.files if f.name == "version.txt"][0]
    vdata = img[lo + vt.data_word * 2: lo + vt.data_word * 2 + vt.size]
    chk(vdata == b"539\r\n1", f"ADSP build = {vdata!r}")
    chk("moon_dsp6_anc.wmfw" in paths, "moon_dsp6_anc.wmfw present (was MISSING -> boot hang)")
    chk(all(f"moon_dsp{i}_{n}.wmfw" in paths for i, n in
            ((1, "factorytest"), (3, "soundclear"), (5, "freqresponse"), (6, "anc"))),
        "all four DSP cores present")
    chk(sum(1 for f in a.files if f.name.endswith(".prm")) == 32, "32 voice prompts (was 16)")
    chk(sum(1 for f in a.files if f.name.endswith(".idx")) == 32, "32 prompt headers (was 16)")
    chk(img[a.end:hi] == b"\xff" * (hi - a.end), f"slack {a.end:#x}..{hi:#x} erased")

    print("\n== 6. untouched regions ==")
    chk(img[0x314000:0x3E2000] == b"\xff" * (0x3E2000 - 0x314000), "ADSP slot B empty (as in both dumps)")
    chk(img[0x3FE000:] == b"\xff" * 0x2000, "final 8 KiB erased")
    chk(img[0x202000:0x246000] == bad[0x202000:0x246000], "runtime PS log kept from the original dump")
    chk(img[0x3E2000:0x3FE000] == bad[0x3E2000:0x3FE000], "tail PS log kept from the original dump")

    print("\n== 7. no donor identity leaked into the image ==")
    did = donor[PS_BLOCK[0]:PS_BLOCK[1]]
    chk(img.find(did[10:42]) < 0, "donor identity record bytes absent everywhere")
    chk(img.find(b"10167741") < 0, "donor serial '10167741' absent everywhere")
    chk(img.find(b"606 for 10008788") == 0x2018, "original serial present exactly once, in the DFU header")
    chk(img.find(donor[0x2680:0x2700]) < 0, "donor DFU-filesystem signature absent")

    print("\n== 8. region provenance ==")
    for name, s, e in REGIONS:
        src = []
        if img[s:e] == bad[s:e]:
            src.append("bad")
        if img[s:e] == donor[s:e]:
            src.append("donor")
        note = "identical in both dumps" if len(src) == 2 else f"from {'+'.join(src)}"
        chk(len(src) >= 1, f"  {name:12s} {s:#09x}..{e:#09x}  {note}")
    return ok


# --------------------------------------------------------------------------
def report(img: bytes) -> None:
    print("\n== containers in the merged image ==")
    for c in walk_containers(img):
        print(f"  {c.offset:#08x} len={c.total_len:7d} seq={c.seq:3d} name={c.name!r}")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("-o", "--out", default=DEFAULT_OUT)
    ap.add_argument("--bad", default=BAD)
    ap.add_argument("--donor", default=DONOR)
    args = ap.parse_args()

    bad, donor = load(args.bad), load(args.donor)
    print(f"bad    : {args.bad}  sha256={hashlib.sha256(bad).hexdigest()}")
    print(f"donor  : {args.donor}  sha256={hashlib.sha256(donor).hexdigest()}")

    img = build(bad, donor)
    print(f"merged : sha256={hashlib.sha256(img).hexdigest()}")

    ok = verify(img, bad, donor)
    report(img)

    with open(args.out, "wb") as f:
        f.write(img)
    print(f"\nwrote {args.out} ({len(img)} bytes)")
    print("ALL CHECKS PASSED" if ok else "*** VERIFICATION FAILED ***")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
