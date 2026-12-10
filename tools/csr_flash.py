#!/usr/bin/env python3
"""
Parser for full SPI-flash dumps of CSR (Cambridge Silicon Radio / Qualcomm)
BlueCore-class Bluetooth SoCs, as used in many headphones/earbuds.

Layout reverse-engineered from the dumps in this repository and cross-checked
against the CSR DFU file format (see .arena/ref/csr-dfu-parser/CSRDFU.bt).

Flash layout
------------
0x000000  directory header
            u32be  magic (0x48b5f15f)
            u32be  record_count
            u64    reserved
          record_count * 16 bytes, big-endian:
            u32be  word_address      (flash_byte_offset = word_address * 2)
            u32be  word_length
            u16be  type              (1 = image slot, 3 = data/PS)
            u16be  pad
            u32be  pad
0x002000  "DATA" container, then the embedded CSR DFU image at +8
...       image slots / persistent store / filesystem

The CSR XAP core is 16-bit word addressed, hence the *2 mapping.
"""

from __future__ import annotations

import struct
import sys
import zlib
from dataclasses import dataclass, field

DIR_MAGIC = 0x48B5F15F
DFU_MAGIC = b"CSR-dfu2"
SS_MAGIC = b"CSRbcfw1"
FS_MAGIC = b"fsr_dfu1"
FS_FILE_MAGIC = b"iFel"  # "File" in PDP-endian

FLASH_SIZE = 0x400000


# --------------------------------------------------------------------------
# helpers
# --------------------------------------------------------------------------
def pdp32(b: bytes) -> int:
    """CSR 'PDP-endian' (middle-endian) 32-bit.

    A 32-bit value is held as two little-endian 16-bit words, but the *words*
    are stored in reverse order:  value 0x000848be  ->  bytes 'be 48 08 00'.
    """
    x = struct.unpack("<I", b)[0]
    return ((x >> 16) & 0xFFFF) | ((x & 0xFFFF) << 16)


def enc_pdp32(v: int) -> bytes:
    x = ((v >> 16) & 0xFFFF) | ((v & 0xFFFF) << 16)
    return struct.pack("<I", x)


def csr_crc32(data: bytes) -> int:
    """CRC-32 as used in CSR DFU areas (zlib crc32, complemented per template)."""
    return (~zlib.crc32(data)) & 0xFFFFFFFF


# --------------------------------------------------------------------------
# flash directory
# --------------------------------------------------------------------------
@dataclass
class Segment:
    index: int
    word_addr: int
    word_len: int
    seg_type: int

    @property
    def offset(self) -> int:
        return self.word_addr * 2

    @property
    def end(self) -> int:
        return (self.word_addr + self.word_len) * 2

    @property
    def size(self) -> int:
        return self.word_len * 2


def parse_directory(flash: bytes) -> list[Segment]:
    magic, count = struct.unpack_from(">II", flash, 0)
    if magic != DIR_MAGIC:
        raise ValueError(f"bad directory magic {magic:#010x}")
    segs = []
    for i in range(count):
        o = 0x10 + i * 16
        wa, wl, t, _pad = struct.unpack_from(">IIHH", flash, o)
        _ = struct.unpack_from(">I", flash, o + 12)[0]
        segs.append(Segment(i, wa, wl, t))
    return segs


# --------------------------------------------------------------------------
# DFU header
# --------------------------------------------------------------------------
@dataclass
class DfuArea:
    kind: str
    index: int
    desc: tuple
    length: int


@dataclass
class DfuImage:
    base: int                      # offset of "CSR-dfu2" in flash
    version: int = 0
    file_length: int = 0
    header_length: int = 0
    description: str = ""
    counts: tuple = ()
    areas: list = field(default_factory=list)
    raw_header: bytes = b""

    # trailing bits
    file_crc_off: int = 0
    file_crc: int = 0
    suffix: dict = field(default_factory=dict)


def parse_dfu_header(flash: bytes, base: int) -> DfuImage:
    hdr = flash[base:base + 1224]
    if hdr[:8] != DFU_MAGIC:
        raise ValueError(f"no DFU magic at {base:#x}")
    version = struct.unpack_from("<H", hdr, 8)[0]
    file_length = struct.unpack_from("<I", hdr, 10)[0]
    header_length = struct.unpack_from("<H", hdr, 14)[0]
    description = hdr[16:80].rstrip(b"\x00").decode("latin-1")
    counts = struct.unpack_from("<6I", hdr, 80)

    img = DfuImage(base=base, version=version, file_length=file_length,
                   header_length=header_length, description=description,
                   counts=counts, raw_header=hdr[:header_length])

    o = 104
    names = ["ss", "as", "ps", "fs"]
    for kind in names:
        for i in range(16):
            if kind == "ss":
                bc, fg, ln = struct.unpack_from("<QQI", hdr, o); o += 20
                desc = (bc, fg)
            elif kind == "as":
                vm, s, ln = struct.unpack_from("<HqI", hdr, o); o += 14
                desc = (vm, s)
            elif kind == "ps":
                bc, ln, sps, aps = struct.unpack_from("<QIII", hdr, o); o += 20
                desc = (bc,)
                if ln:
                    img.areas.append(DfuArea("ps", i, desc, ln))
                if sps:
                    img.areas.append(DfuArea("sps", i, desc, sps))
                if aps:
                    img.areas.append(DfuArea("aps", i, desc, aps))
                continue
            else:
                ln, fs, vm, u1, u2, real = struct.unpack_from("<IHHHHI", hdr, o); o += 16
                desc = (fs, vm, u1, u2, real)
                ln = real
            if ln:
                img.areas.append(DfuArea(kind, i, desc, ln))
    return img


def area_offsets(img: DfuImage) -> list[tuple[DfuArea, int]]:
    """Areas are laid out sequentially after the header: SS, AS, PS, SPS, APS, FS."""
    order = {"ss": 0, "as": 1, "ps": 2, "sps": 3, "aps": 4, "fs": 5}
    areas = sorted(img.areas, key=lambda a: (order[a.kind], a.index))
    out = []
    o = img.base + img.header_length
    for a in areas:
        out.append((a, o))
        o += a.length
    return out


# --------------------------------------------------------------------------
# persistent store
# --------------------------------------------------------------------------
@dataclass
class PsRecord:
    action: int
    key: int
    data: bytes


@dataclass
class PsStore:
    offset: int
    length: int
    clear: int
    keys: list
    signature: bytes
    crc_stored: int
    crc_calc: int
    records: list

    @property
    def ok(self) -> bool:
        return self.crc_stored == self.crc_calc


def parse_ps(flash: bytes, off: int, length: int) -> PsStore:
    start = off
    clear, nkeys = struct.unpack_from("<HH", flash, off); off += 4
    recs = []
    keys = []
    for _ in range(nkeys):
        action, key, ln = struct.unpack_from("<HHH", flash, off); off += 6
        data = flash[off:off + ln * 2]; off += ln * 2
        recs.append(PsRecord(action, key, data))
        keys.append(key)
    sig = b""
    if start + length - off == 128 + 4:
        sig = flash[off:off + 128]; off += 128
    crc_stored = struct.unpack_from("<I", flash, off)[0]
    crc_calc = csr_crc32(flash[start:off])
    return PsStore(start, length, clear, keys, sig, crc_stored, crc_calc, recs)


# --------------------------------------------------------------------------
# stack software (firmware) area
# --------------------------------------------------------------------------
@dataclass
class StackSoftware:
    offset: int
    length: int
    crc_stored: int
    crc_calc: int
    prog_len: int
    const_len: int
    version: int

    @property
    def ok(self) -> bool:
        return self.crc_stored == self.crc_calc


def parse_ss(flash: bytes, off: int, length: int) -> StackSoftware:
    magic = flash[off:off + 8]
    if magic != SS_MAGIC:
        raise ValueError(f"bad stack-software magic {magic!r} at {off:#x}")
    crc_stored = struct.unpack_from("<I", flash, off + 8)[0]
    prog_len = struct.unpack_from("<I", flash, off + 12)[0]
    const_len = struct.unpack_from("<H", flash, off + 16)[0]
    version = struct.unpack_from("<H", flash, off + 18)[0]
    # crc covers program_data_length .. end of constant_data
    body_start = off + 12
    body_end = off + 20 + prog_len + const_len
    crc_calc = csr_crc32(flash[body_start:body_end])
    return StackSoftware(off, length, crc_stored, crc_calc, prog_len, const_len, version)


# --------------------------------------------------------------------------
# filesystem
# --------------------------------------------------------------------------
@dataclass
class FsEntry:
    name: str
    is_dir: bool
    data_off: int
    size: int


@dataclass
class FsArea:
    offset: int
    length: int
    size_in_words: int
    files: list
    checksum: int


def parse_fs(flash: bytes, off: int, length: int) -> FsArea:
    magic = flash[off:off + 8]
    if magic != FS_MAGIC:
        raise ValueError(f"bad fs magic {magic!r} at {off:#x}")
    sig = flash[off + 8:off + 8 + 128]
    unknown_crc = struct.unpack_from("<I", flash, off + 136)[0]
    mp = off + 140
    if flash[mp:mp + 4] != FS_FILE_MAGIC:
        raise ValueError(f"bad fs prefix at {mp:#x}")
    size_in_words = pdp32(flash[mp + 4:mp + 8])
    nfiles = struct.unpack_from("<H", flash, mp + 8)[0]

    def wstr(wo):
        p = mp + wo * 2
        n = struct.unpack_from("<H", flash, p)[0]
        return flash[p + 2:p + 2 + n * 2].decode("utf-16-le", "replace")

    files = []
    o = mp + 10
    for _ in range(nfiles):
        fno = pdp32(flash[o:o + 4])
        doff = pdp32(flash[o + 4:o + 8])
        size = pdp32(flash[o + 8:o + 12])
        o += 12
        name_off = fno & 0xFFFFFF
        flags = fno >> 24
        name = wstr(name_off) if name_off else ""
        files.append(FsEntry(name + ("/" if flags & 0x80 else ""),
                             bool(flags & 0x80), doff, size))

    csum = 0
    for i in range(size_in_words):
        csum ^= struct.unpack_from("<H", flash, mp + i * 2)[0]
    return FsArea(off, length, size_in_words, files, csum & 0xFFFF)


# --------------------------------------------------------------------------
# top level
# --------------------------------------------------------------------------
def find_dfu(flash: bytes, limit: int = 0x100000) -> int:
    return flash.find(DFU_MAGIC, 0, limit)


def load(path: str) -> bytes:
    with open(path, "rb") as f:
        return f.read()


if __name__ == "__main__":
    for path in sys.argv[1:]:
        flash = load(path)
        print(f"\n{'=' * 78}\n{path}  ({len(flash)} bytes)\n{'=' * 78}")
        segs = parse_directory(flash)
        print(f"directory: {len(segs)} segments, "
              f"coverage {segs[0].offset:#x}..{segs[-1].end:#x}")
        base = find_dfu(flash)
        print(f"DFU magic at flash offset {base:#x}")
        img = parse_dfu_header(flash, base)
        print(f"  version={img.version} file_length={img.file_length:#x} "
              f"header_length={img.header_length:#x}")
        print(f"  description={img.description!r}")
        print(f"  counts(ss,as,ps,sps,aps,desc)={img.counts}")


# --------------------------------------------------------------------------
# ADSP filesystem ("File" magic, big-endian, UTF-16BE names)
# --------------------------------------------------------------------------
@dataclass
class AdspFile:
    block: int
    name: str
    is_dir: int
    data_word: int
    size: int


@dataclass
class AdspFs:
    offset: int
    size_in_words: int
    nfiles: int
    files: list
    footer_ok: bool
    size_copy: int

    @property
    def end(self) -> int:
        return self.offset + self.size_in_words * 2


def parse_adsp_fs(flash: bytes, off: int) -> AdspFs:
    if flash[off:off + 4] != b"File":
        raise ValueError(f"no 'File' magic at {off:#x}")
    size_w = struct.unpack_from(">I", flash, off + 4)[0]
    nfiles = struct.unpack_from(">H", flash, off + 8)[0]
    files = []
    for i in range(nfiles):
        o = off + 10 + i * 12
        fno, doff, size = struct.unpack_from(">III", flash, o)
        flags, noff = fno >> 24, fno & 0xFFFFFF
        name = ""
        if noff:
            p = off + noff * 2
            ln = struct.unpack_from(">H", flash, p)[0]
            name = flash[p + 2:p + 2 + ln * 2].decode("utf-16-be", "replace")
        files.append(AdspFile(i, name + ("/" if flags & 0x80 else ""),
                              bool(flags & 0x80), doff, size))
    end = off + size_w * 2
    size_copy = struct.unpack_from(">I", flash, end - 8)[0]
    ok = (size_copy == size_w) and flash[end - 4:end] == b"File"
    return AdspFs(off, size_w, nfiles, files, ok, size_copy)


def adsp_paths(fs: AdspFs) -> dict:
    """Resolve directory nesting into full paths -> AdspFile."""
    out = {}
    stack = [("", 0, len(fs.files))]
    # directories: data_word = 1-based index of first child block, size = child count
    for f in fs.files:
        out.setdefault(f.name, f)
    # build hierarchy
    def walk(prefix, blk_idx, count):
        for k in range(count):
            i = blk_idx + k
            if i >= len(fs.files):
                break
            f = fs.files[i]
            path = prefix + "/" + f.name.rstrip("/")
            out[path] = f
            if f.is_dir:
                walk(path, f.data_word - 1, f.size)
    for f in fs.files:
        if f.is_dir and f.data_word:
            walk(f.name.rstrip("/"), f.data_word - 1, f.size)
    return out


def adsp_fs_xor16(flash: bytes, fs: AdspFs) -> int:
    """CSR filesystem self-check: XOR of every 16-bit word over the body == 0."""
    c = 0
    for i in range(fs.size_in_words):
        c ^= struct.unpack_from("<H", flash, fs.offset + i * 2)[0]
    return c & 0xFFFF


# --------------------------------------------------------------------------
# "DATA" containers (runtime persistent-store log)
# --------------------------------------------------------------------------
@dataclass
class Container:
    offset: int
    total_len: int
    payload: bytes

    @property
    def seq(self) -> int:
        return self.payload[1] if len(self.payload) > 1 else -1

    @property
    def name(self) -> str:
        p = self.payload[8:8 + 64]
        return p.split(b"\x00")[0].decode("latin-1", "replace") if p[:1].isalpha() else ""


def walk_containers(flash: bytes, lo: int = 0x2000, hi: int = FLASH_SIZE) -> list:
    """Find every plausible 'DATA' container in [lo, hi)."""
    out = []
    off = lo
    while off < hi:
        i = flash.find(b"DATA", off, hi)
        if i < 0:
            break
        ln = struct.unpack_from(">I", flash, i + 4)[0]
        if 16 <= ln <= 0x200000 and i + ln <= hi:
            out.append(Container(i, ln, flash[i + 8:i + ln]))
            off = i + ln
        else:
            off = i + 4
    return out


# --------------------------------------------------------------------------
# region map used by the merge
# --------------------------------------------------------------------------
ADSP_SLOT_A = (0x246000, 0x314000)

REGIONS = [
    ("directory",          0x000000, 0x002000),
    ("dfu-image",          0x002000, 0x202000),
    ("ps-log",             0x202000, 0x246000),
    ("adsp-slot-a",        0x246000, 0x314000),
    ("adsp-slot-b",        0x314000, 0x3E2000),
    ("ps-log-tail",        0x3E2000, 0x3FE000),
    ("spare",              0x3FE000, 0x400000),
]

# --------------------------------------------------------------------------
# ADTS / AAC-LC —— ADSP slot A 里的 .prm 提示音就是这个格式
# --------------------------------------------------------------------------
AAC_SAMPLE_RATES = {0: 96000, 1: 88200, 2: 64000, 3: 48000, 4: 44100, 5: 32000,
                    6: 24000, 7: 22050, 8: 16000, 9: 12000, 10: 11025, 11: 8000,
                    12: 7350}
AAC_PROFILES = ("Main", "LC", "SSR", "LTP")


def adts_scan(data: bytes):
    """解析 ADTS 帧链。返回 (frames, chain_valid, consumed_exactly)。

    frames 每项: dict(off, len, profile, sr_idx, ch)
    chain_valid       —— 从 0 到中断处每一帧都合法
    consumed_exactly  —— 帧链恰好在文件末尾结束（无尾部残留）
    """
    i, frames, ok = 0, [], True
    while i + 7 <= len(data):
        if data[i] != 0xFF or (data[i + 1] & 0xF0) != 0xF0:
            ok = False
            break
        fl = ((data[i + 3] & 0x03) << 11) | (data[i + 4] << 3) | ((data[i + 5] & 0xE0) >> 5)
        if fl < 7 or i + fl > len(data):
            ok = False
            break
        frames.append(dict(off=i, len=fl,
                           profile=(data[i + 2] >> 6) & 3,
                           sr_idx=(data[i + 2] >> 2) & 0xF,
                           ch=((data[i + 2] & 1) << 2) | (data[i + 3] >> 6)))
        i += fl
    return frames, ok, i == len(data)


def adts_duration(frames) -> float:
    """AAC-LC 每帧 1024 个采样。"""
    if not frames:
        return 0.0
    sr = AAC_SAMPLE_RATES.get(frames[0]["sr_idx"], 0)
    return len(frames) * 1024 / sr if sr else 0.0
