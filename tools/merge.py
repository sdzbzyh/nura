#!/usr/bin/env python3
"""
Build bootable 4 MiB SPI-flash images for the CSR-based headphone from the two
dumps in this repository.

    耳机 固件坏.bin   ("bad")    original main board.
                                 DFU/BlueCore side updated OK, but the ADSP
                                 partition (slot A) was left at the OLD build
                                 when the upgrade died.  Carries the ORIGINAL
                                 board's signed binding identity.
    耳机 未授权.bin   ("donor")  replacement main board.
                                 Fully updated and known to boot (ADSP v539),
                                 but carries the DONOR board's identity, so the
                                 original unit reports "unauthorized".

Four variants
-------------
v1  = bad base, ADSP slot A taken from donor
      -> keeps the original board's ADSP-side data store, tail included.
      -> observed on hardware: plays "welcome back", then resets.

v2  = donor base, DFU container taken from bad
      -> the known-booting donor image with ONLY the signed identity block
         swapped back to the original board's.  Differs from the donor dump in
         exactly 527 bytes, all of them identity/CRC.
      -> observed on hardware: boots, plays prompts, advertises "nuraphone 910"
         (the original unit's 3-digit pairing number), but announces
         "nuraphone 700" by voice (the donor's number, inherited with the
         donor's ADSP-side data store) and the Nura app will not connect.

v3  = v2 with the ADSP-side user data store (0x202000..0x246000) back from bad
      -> equivalently: v1 with only the tail counter store taken from donor.
      -> observed on hardware: "welcome back" reset loop, same as v1.  Since v3
         and v1 differ only in the 715-byte tail, the tail schema is NOT the
         cause; the main data store is.  The original board's two sound-profile
         containers are present with intact headers but their payloads were
         ZEROED by the interrupted upgrade (13 and 17 non-zero bytes out of
         1554, against 518 valid 24-bit coefficients in the donor's), and ADSP
         v539 dies on them.  The original unit's personalised data is therefore
         unrecoverable and v2 is the ceiling for region-level merging.

v4  = v2 with the donor board's previous owner's named profile removed
      -> container 0x204000 ("Gino", 1670 B) reset to the tombstone form the
         donor firmware itself uses for its own deleted containers.  Differs
         from v2 in 1365 bytes, all within that one 8 KiB slot.
      -> OBSOLETE / DO NOT FLASH.  Measured on hardware: fails EARLIER and
         HARDER than v1 or v3 - no "welcome back" prompt at all, only the faint
         click of the driver stage powering up.

         Post-mortem, part 1 - what IS established.  The ADSP data region is
         written in REDUNDANT PAIRS: the same logical entity keeps two copies
         and the live one may sit in either slot.  Slot states measured:

             0x202000/0x20A000  "Generic"  donor: both LIVE seq=2, identical
             0x204000/0x20C000  profile #1 donor: 0x204000 LIVE "Gino" seq=1,
                                         0x20C000 TOMBSTONE
                                bad:     0x204000 ERASED,
                                         0x20C000 LIVE "Flat Filter" seq=1
             0x22A000/0x230000  table     donor: 2464 B / 247 B(stale default)
                                bad:     247 B / 247 B (both default)
             0x242000/0x244000  records   donor: 401 / 401
                                bad:     401(default) / 1589(updated)

         So in the donor image the 0x20C000 tombstone means profile #1's live
         copy had already migrated to 0x204000, leaving exactly ONE live copy,
         and erasing it removed that entity outright.

         Post-mortem, part 2 - what was WITHDRAWN.  The mechanism originally
         proposed here ("other containers still reference current profile =
         Gino, so the reference dangles") is NOT supported by evidence and is
         retracted:

           (a) Searching all 4 MiB of both dumps for "Gino", "Generic" and
               "Flat Filter" (ASCII and UTF-16BE) finds each name ONLY at its
               own container header +0x10.  There is no name-based
               cross-container reference anywhere in the image.
           (b) The tombstone written here is BYTE-IDENTICAL to the three the
               donor firmware generated itself (0x20C000, 0x236000, 0x3E4000),
               and the 16 KiB variant at 0x212000 has the same header shape.
               So the construction is not at fault either.

         Therefore: v4 being unbootable is a measured fact, but its mechanism is
         UNKNOWN.  The advice to stop doing local surgery still stands, on purely
         empirical grounds - across four hardware tests every non-wholesale edit
         of the ADSP data region failed (v1/v3 used containers whose payloads had
         been zeroed, v4 tombstoned one container) and only the wholesale swap
         succeeded (v2).

         Also established: container header bytes +10..+13 are NOT a checksum
         (five CRC32/sum variants over several payload ranges all fail to match)
         but a write-time uptime stamp - factory defaults read 0x00000001 (1 ms)
         and 0x00000700 (1792 ms), user data reads 0x000e5c84 (~15.7 min),
         0x010d74ff (~4.9 h), 0x1386ab00 (~90.9 h).  Containers therefore carry
         no self-integrity check.  That closes the surgical route on empirical
         grounds, not on an understood mechanism.

The identity block (DFU PersistentStore PSKEY 0x015E-0x0162 + 1024-bit
signature + CRC32, the description serial and the filesystem signature) is
CRC- and signature-protected and cannot be re-derived, so it is always moved
as one indivisible, self-consistent unit: the whole 2 MiB DFU container.

Usage:  python3 tools/merge.py            # build + verify both variants
        python3 tools/merge.py --variant v2
"""

from __future__ import annotations

import argparse
import hashlib
import os
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from csr_flash import (ADSP_SLOT_A, REGIONS, adsp_fs_xor16, csr_crc32, load,  # noqa: E402
                       parse_adsp_fs, parse_directory, parse_dfu_header,
                       parse_fs, parse_ps, walk_containers)

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BAD = os.path.join(ROOT, "耳机 固件坏.bin")
DONOR = os.path.join(ROOT, "耳机 未授权.bin")

DFU_CONTAINER = (0x2000, 0x202000)
DFU_BASE = 0x2008
PS_BLOCK = (0x24D0, 0x2678)       # clear/keys + 5 records + 128B signature + crc32
FS_SIG = (0x2680, 0x2700)         # 128-byte signature guarding the DFU filesystem
DFU_FS_BODY = (0x2704, 0x10B880)  # identical in both dumps
DFU_CRC = 0x10B880
# The form the donor firmware itself uses for a deleted container: magic, a zero
# length, then 0xFF for the rest of the 8 KiB slot.  Four such slots already
# exist in the donor dump (0x20C000, 0x212000, 0x236000, 0x3E4000), so this is
# a state ADSP v539 is known to tolerate.
TOMBSTONE = b"DATA" + b"\x00" * 4 + b"\xff" * (8192 - 8)
GINO_SLOT = (0x204000, 0x206000)
PSLOG = (0x202000, 0x246000)
PSLOG_TAIL = (0x3E2000, 0x3FE000)
SLOT_B = (0x314000, 0x3E2000)

ORIG_SERIAL = b"606 for 10008788"
DONOR_SERIAL = b"10167741"


# --------------------------------------------------------------------------
def build_v1(bad: bytes, donor: bytes) -> bytes:
    """original board's flash, with only the ADSP partition replaced."""
    lo, hi = ADSP_SLOT_A
    return bad[:lo] + donor[lo:hi] + bad[hi:]


def build_v2(bad: bytes, donor: bytes) -> bytes:
    """known-booting donor flash, with only the signed DFU identity swapped in."""
    lo, hi = DFU_CONTAINER
    return donor[:lo] + bad[lo:hi] + donor[hi:]


def build_v3(bad: bytes, donor: bytes) -> bytes:
    """v2, but the ADSP-side user data store goes back to the original board's.

    Equivalent to v1 with only the tail counter store taken from the donor, i.e.
    it isolates the one region whose schema demonstrably changed between the two
    ADSP builds (544 B vs 392 B) while restoring the original unit's own profile
    data to every other PS container.
    """
    return donor[:DFU_CONTAINER[0]] + bad[DFU_CONTAINER[0]:PSLOG[1]] + donor[PSLOG[1]:]


def build_v4(bad: bytes, donor: bytes) -> bytes:
    """v2 with the donor board's previous owner's named profile removed.

    The donor's ADSP data store carries a user-created sound profile named
    "Gino" (container 0x204000, 1670 B).  It is the one piece of the donor's
    state that is unambiguously a third party's personal data, so it is the
    smallest meaningful surgical edit available on top of v2.  The slot is reset
    to the same tombstone form the donor firmware already uses for four of its
    own deleted containers, which keeps the edit inside a state v539 tolerates.
    """
    img = build_v2(bad, donor)
    return img[:GINO_SLOT[0]] + TOMBSTONE + img[GINO_SLOT[1]:]


BUILDERS = {"v1": build_v1, "v2": build_v2, "v3": build_v3, "v4": build_v4}
OUTNAME = {"v1": "耳机 合并可用.bin",
           "v2": "耳机 合并可用 v2.bin",
           "v3": "耳机 合并可用 v3.bin",
           "v4": "耳机 合并可用 v4.bin"}

# Variants that hardware testing has shown to be worse than doing nothing.  They
# are still built, for reproducibility of the experiment, but never recommended.
# NOTE (round 7): the premise of this whole merge has been overturned.  Timestamp
# analysis of every container header field +0x0A..+0x0D shows ALL of the bad
# board's containers were written within 1.8 s of a boot (max 1792 ms) while the
# donor's include writes at 15.7 min / 4.9 h / 11.8 h / 91 h; its user-profile
# slot 0x204000 was never written at all (donor: "Gino"); its ADSP slot A is an
# older generation (no version.txt, no dsp6_anc, prompts 8-23 only).  Together
# with the owner's statement that the original unit was never bound to an
# account, the bad board was factory-state and never personalised - so the
# earlier "the failed upgrade zeroed its personalisation" claim is wrong, there
# was nothing to lose.  Consequently the 527-byte identity set that v2 preserves
# buys only a serial number the cloud has no record of, and it is precisely what
# breaks the app channel: with the donor image the app got as far as a cloud
# ownership verdict ("unauthorised"), while v2 never gets a verdict at all.  The
# only self-consistent, booting, app-reachable configuration is the donor image
# itself.  v2 remains the best image that keeps the original serial; see
# RECOVERY.md sections 9.3-9.6 for the two recommended paths.
UNSAFE = {
    "v1": '循环重启（播 "welcome back" 后复位）',
    "v3": '循环重启（与 v1 相同，仅尾段不同 → 尾段 schema 不是病因）',
    "v4": '比 v1/v3 更早失败：连 "welcome back" 都没有。只改了 0x204000 一个 '
          '8KiB 槽（1365 字节）。机理未明——原提的"跨容器引用悬空"已被撤回'
          '（全片搜索证明容器名只出现在各自的头部；墓碑与固件自己生成的逐字节'
          '相同）。经验规律：局部改动一律失败，只有整体替换成功',
}

# Per-variant provenance of the two PS regions, and the expected number of bytes
# by which the result deviates from the known-booting donor dump outside the
# 527-byte DFU identity set.
SPEC = {
    "v1": {"pslog": "bad",   "tail": "bad",   "other_diff": 19269},
    "v2": {"pslog": "donor", "tail": "donor", "other_diff": 0},
    "v3": {"pslog": "bad",   "tail": "donor", "other_diff": 18554},
    "v4": {"pslog": "donor", "tail": "donor", "other_diff": 1365,
           "slot": GINO_SLOT},
}


# --------------------------------------------------------------------------
class Check:
    def __init__(self):
        self.ok = True
        self.n = 0

    def __call__(self, cond, msg):
        self.n += 1
        print(("  [ OK ] " if cond else "  [FAIL] ") + msg)
        self.ok = self.ok and bool(cond)
        return cond


def verify_common(c: Check, img: bytes, bad: bytes, donor: bytes) -> None:
    """Checks that must hold for every variant."""
    print("\n-- geometry --")
    c(len(img) == 0x400000, f"image is exactly 4 MiB ({len(img)} bytes)")
    segs = parse_directory(img)
    c(len(segs) == 35, f"directory holds 35 segments (got {len(segs)})")
    c(segs[0].offset == 0x2000 and segs[-1].end == 0x3FE000,
      f"directory tiles {segs[0].offset:#x}..{segs[-1].end:#x}")
    c(img[:0x2000] == bad[:0x2000] == donor[:0x2000], "directory identical to both dumps")

    print("\n-- DFU image (BlueCore/Kalimba side, identity bearing) --")
    d = parse_dfu_header(img, DFU_BASE)
    c(img[DFU_BASE:DFU_BASE + 8] == b"CSR-dfu2", f"magic CSR-dfu2 at {DFU_BASE:#x}")
    c(d.file_length == 0x10987C and d.header_length == 0x4C8,
      f"file_length={d.file_length:#x} header_length={d.header_length:#x}")
    stored = struct.unpack_from("<I", img, DFU_CRC)[0]
    c(csr_crc32(img[DFU_BASE:DFU_CRC]) == stored,
      f"DFU file CRC32 @ {DFU_CRC:#x} = {stored:#010x} verifies")
    lo, hi = DFU_CONTAINER
    c(img[lo:hi] == bad[lo:hi],
      "whole 2 MiB DFU container taken byte-for-byte from the original dump")
    c(img[DFU_FS_BODY[0]:DFU_FS_BODY[1]] == donor[DFU_FS_BODY[0]:DFU_FS_BODY[1]],
      "DFU filesystem body identical in both dumps (same BlueCore build)")
    fs = parse_fs(img, 0x2678, 0x109208)
    c(fs.checksum == 0, f"DFU filesystem XOR-16 self-checksum = {fs.checksum:#x} (0 = valid)")
    c(len(fs.files) == 27, f"DFU filesystem has 27 entries (got {len(fs.files)})")
    names = {f.name.rstrip("/") for f in fs.files}
    c({"vm.app", "sbc_decoder.kap", "aac_decoder.kap", "mp3_decoder.kap",
       "aptx_decoder.kap", "aptxhd_decoder.kap", "moon_headset_anc_tuning.pf"} <= names,
      "vm.app, all codec .kap files and the ANC tuning present")

    print("\n-- signed per-device identity block --")
    p0, p1 = PS_BLOCK
    ps = parse_ps(img, p0, p1 - p0)
    c(ps.ok, f"PersistentStore CRC32 = {ps.crc_stored:#010x} verifies")
    c(ps.clear == 0 and len(ps.records) == 5,
      f"PersistentStore: clear={ps.clear}, {len(ps.records)} PSKEY records")
    c([r.key for r in ps.records] == [0x15E, 0x15F, 0x160, 0x161, 0x162],
      "PSKEYs " + ", ".join(f"{r.key:#05x}({len(r.data)}B)" for r in ps.records))
    c(all(r.action == 2 for r in ps.records), "all records action=SET_ALWAYS")
    c(len(ps.signature) == 128, "1024-bit store signature present")
    c(img[p0:p1] == bad[p0:p1], "identity records + signature come from the original dump")
    c(img[FS_SIG[0]:FS_SIG[1]] == bad[FS_SIG[0]:FS_SIG[1]],
      "DFU filesystem 128-byte signature comes from the original dump")
    c(img.find(ORIG_SERIAL) == 0x2018,
      f"original serial {ORIG_SERIAL.decode()!r} present exactly at 0x2018")

    print("\n-- ADSP slot A (firmware partition) --")
    lo, hi = ADSP_SLOT_A
    a = parse_adsp_fs(img, lo)
    c(img[lo:hi] == donor[lo:hi], "slot A taken byte-for-byte from the donor dump")
    c(a.footer_ok,
      f"footer magic+size_copy valid (size_in_words={a.size_in_words:#x}, end={a.end:#x})")
    c(adsp_fs_xor16(img, a) == 0, "slot A XOR-16 self-checksum = 0 (valid)")
    paths = {f.name for f in a.files}
    c(a.nfiles == 74, f"74 blocks (got {a.nfiles}; the damaged dump had 40)")
    vt = [f for f in a.files if f.name == "version.txt"]
    c(bool(vt), "version.txt present")
    if vt:
        v = img[lo + vt[0].data_word * 2: lo + vt[0].data_word * 2 + vt[0].size]
        c(v == b"539\r\n1", f"ADSP build = {v!r}")
    c("moon_dsp6_anc.wmfw" in paths,
      "moon_dsp6_anc.wmfw present (missing in the damaged dump -> boot hang)")
    c(all(f"moon_dsp{i}_{n}.wmfw" in paths for i, n in
          ((1, "factorytest"), (3, "soundclear"), (5, "freqresponse"), (6, "anc"))),
      "all four DSP cores present")
    c(sum(1 for f in a.files if f.name.endswith(".prm")) == 32, "32 voice prompts (was 16)")
    c(sum(1 for f in a.files if f.name.endswith(".idx")) == 32, "32 prompt headers (was 16)")
    c(img[a.end:hi] == b"\xff" * (hi - a.end), f"slot A slack {a.end:#x}..{hi:#x} erased")

    print("\n-- untouched regions --")
    c(img[SLOT_B[0]:SLOT_B[1]] == b"\xff" * (SLOT_B[1] - SLOT_B[0]),
      "ADSP slot B empty (as in both dumps)")
    c(img[0x3FE000:] == b"\xff" * 0x2000, "final 8 KiB erased")

    print("\n-- no donor identity leaked --")
    c(img.find(DONOR_SERIAL) < 0, f"donor serial {DONOR_SERIAL.decode()!r} absent everywhere")
    c(img.find(donor[PS_BLOCK[0]:PS_BLOCK[1]]) < 0, "donor identity block absent everywhere")
    c(img.find(donor[FS_SIG[0]:FS_SIG[1]]) < 0, "donor DFU-filesystem signature absent")
    c(img.find(donor[0x24E0:0x2510]) < 0, "donor PSKEY 0x015E payload absent everywhere")


def verify_provenance(c: Check, img: bytes, bad: bytes, donor: bytes, variant: str) -> None:
    print("\n-- region provenance --")
    slot = SPEC[variant].get("slot")
    for name, s, e in REGIONS:
        src = []
        if img[s:e] == bad[s:e]:
            src.append("bad")
        if img[s:e] == donor[s:e]:
            src.append("donor")
        if src:
            note = "identical in both dumps" if len(src) == 2 else f"from {'+'.join(src)}"
            c(True, f"  {name:12s} {s:#09x}..{e:#09x}  {note}")
        else:
            c(bool(slot and s <= slot[0] < e),
              f"  {name:12s} {s:#09x}..{e:#09x}  from donor, surgically edited at "
              f"{slot[0]:#x}..{slot[1]:#x}" if slot else
              f"  {name:12s} {s:#09x}..{e:#09x}  UNEXPECTED provenance")

    print("\n-- deviation from the known-booting donor dump --")
    d = [i for i in range(len(img)) if img[i] != donor[i]]
    ident = sum(1 for i in d if DFU_CONTAINER[0] <= i < DFU_CONTAINER[1])
    other = len(d) - ident
    c(ident == 527, f"{ident} differing bytes inside the DFU container (identity/CRC)")
    exp = SPEC[variant]["other_diff"]
    c(other == exp, f"{other} differing bytes in the PS regions "
                    f"(expected {exp} for this variant's provenance)")


def verify_pslog(c: Check, img: bytes, bad: bytes, donor: bytes, variant: str) -> None:
    print("\n-- ADSP-side PS / user data store --")
    spec = SPEC[variant]
    slot = spec.get("slot")
    for nm, (s, e) in (("main", PSLOG), ("tail", PSLOG_TAIL)):
        which = spec["pslog"] if nm == "main" else spec["tail"]
        src = bad if which == "bad" else donor
        if slot and s <= slot[0] < e:
            c(img[s:slot[0]] + img[slot[1]:e] == src[s:slot[0]] + src[slot[1]:e],
              f"PS region {nm}: every byte outside {slot[0]:#x}..{slot[1]:#x} "
              f"taken from the {'original' if which == 'bad' else 'donor'} dump")
            c(img[slot[0]:slot[1]] == TOMBSTONE,
              f"slot {slot[0]:#x}..{slot[1]:#x} reset to the tombstone form the "
              f"donor firmware itself uses for deleted containers")
        else:
            c(img[s:e] == src[s:e],
              f"PS region {nm} {s:#x}..{e:#x} taken from the "
              f"{'original' if which == 'bad' else 'donor'} dump")
    allc = walk_containers(img)
    main = [ct for ct in allc if PSLOG[0] <= ct.offset < PSLOG[1]]
    tail = [ct for ct in allc if PSLOG_TAIL[0] <= ct.offset < PSLOG_TAIL[1]]
    c(all(16 <= ct.total_len <= 0x20000 for ct in main + tail),
      f"{len(main)} PS-log + {len(tail)} tail containers all have plausible lengths")
    pair = {ct.offset: ct for ct in main if ct.offset in (0x242000, 0x244000)}
    if len(pair) == 2 and pair[0x242000].total_len == pair[0x244000].total_len:
        c(True, f"mirrored pair 0x242000/0x244000 consistent "
                f"({[pair[o].total_len for o in sorted(pair)]})")
    else:
        print(f"  [note] mirrored pair 0x242000/0x244000 lengths "
              f"{[pair[o].total_len for o in sorted(pair)]} differ: 0x242000 is the "
              f"factory-default generation (byte-identical to the donor's), 0x244000 "
              f"holds the original unit's own newer record set")
    if spec["tail"] == "bad":
        print("  [note] tail counter store uses the OLD 544-byte schema "
              "(the donor ADSP build expects 392) - the v1 boot-loop suspect")
    else:
        c(all(ct.total_len == 392 for ct in tail if ct.total_len),
          f"tail counter store uses the donor ADSP build's 392-byte schema "
          f"({[ct.total_len for ct in tail]})")



# --------------------------------------------------------------------------
def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--variant", choices=sorted(BUILDERS), default=None,
                    help="build only one variant (default: both)")
    ap.add_argument("--bad", default=BAD)
    ap.add_argument("--donor", default=DONOR)
    args = ap.parse_args()

    bad, donor = load(args.bad), load(args.donor)
    print(f"bad    : sha256={hashlib.sha256(bad).hexdigest()}")
    print(f"donor  : sha256={hashlib.sha256(donor).hexdigest()}")

    variants = [args.variant] if args.variant else sorted(BUILDERS)
    allok = True
    for v in variants:
        img = BUILDERS[v](bad, donor)
        out = os.path.join(ROOT, OUTNAME[v])
        print("\n" + "=" * 78)
        print(f"variant {v}  ->  {OUTNAME[v]}")
        if v in UNSAFE:
            print("!" * 78)
            print(f"!!  DO NOT FLASH - measured on hardware: {UNSAFE[v]}")
            print("!" * 78)
        print(f"sha256={hashlib.sha256(img).hexdigest()}")
        print("=" * 78)
        c = Check()
        verify_common(c, img, bad, donor)
        verify_pslog(c, img, bad, donor, v)
        verify_provenance(c, img, bad, donor, v)
        print("\n-- containers --")
        for ct in walk_containers(img):
            print(f"  {ct.offset:#08x} len={ct.total_len:7d} seq={ct.seq:3d} name={ct.name!r}")
        with open(out, "wb") as f:
            f.write(img)
        print(f"\nwrote {out} ({len(img)} bytes)")
        print(f"variant {v}: {c.n} checks, " + ("ALL PASSED" if c.ok else "*** FAILED ***"))
        allok = allok and c.ok
    return 0 if allok else 1


if __name__ == "__main__":
    raise SystemExit(main())
