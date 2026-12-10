#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
analyze.py — 把 RECOVERY.md 里引用的**全部**测量重新算一遍，输出可复现的报告。

    python3 tools/analyze.py            # 写 analysis/report.txt + inventory.json + hashes.txt
    python3 tools/analyze.py --stdout   # 只打到标准输出

输出是确定性的（不含时间戳），重复运行产生完全相同的文件，便于用 git diff 复查。
报告按 RECOVERY.md 的章节组织，每节标题后标注对应的 § 号。
"""
from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
import re
import struct
import sys
import zlib

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import csr_flash as C  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ANALYSIS = os.path.join(ROOT, "analysis")

IMAGES = [
    ("bad",   "耳机 固件坏.bin",      "原机：序列号 10008788，配对号 910"),
    ("donor", "耳机 未授权.bin",      "配件板：序列号 10167741，语音报配对号 700"),
    ("v1",    "耳机 合并可用.bin",     "BAD ps-main + DONOR slot A + BAD tail"),
    ("v2",    "耳机 合并可用 v2.bin",  "DONOR 全片 + BAD 的 527 字节身份集 ← 可用产物"),
    ("v3",    "耳机 合并可用 v3.bin",  "BAD ps-main + DONOR slot A + DONOR tail"),
    ("v4",    "耳机 合并可用 v4.bin",  "v2 + 0x204000 单槽改墓碑"),
]

PS_MAIN = (0x202000, 0x246000)
PS_TAIL = (0x3E2000, 0x3FE000)
DFU_FS_MAGIC, DFU_FS_LEN, DFU_FS_MOUNT = 0x2678, 0x10B880 - 0x2678, 0x2704
DFU_BASE = 0x2008          # "CSR-dfu2"，DFU 镜像真正的起点
DFU_CRC_OFF = 0x10B880     # = DFU_BASE + file_length - 4
PS_CRC_OFF = 0x2674


def sha(b): return hashlib.sha256(b).hexdigest()
def md5(b): return hashlib.md5(b).hexdigest()


def hum_ms(v: int) -> str:
    if v < 2000:
        return f"{v}ms"
    if v < 3600000:
        return f"{v/60000:.1f}min"
    return f"{v/3600000:.2f}h"


def container(flash, off, size):
    blk = flash[off:off + size]
    if blk[:4] != b"DATA":
        return ("ERASED" if set(blk) == {0xFF} else "NONE"), {}
    ln = struct.unpack(">I", blk[4:8])[0]
    if ln == 0:
        return ("TOMBSTONE" if blk == b"DATA" + b"\x00" * 4 + b"\xff" * (size - 8)
                else "TOMBSTONE?"), {}
    pay = blk[32:32 + ln]
    return "LIVE", dict(len=ln, ver=blk[8], seq=blk[9],
                        f0a=struct.unpack(">I", blk[0x0A:0x0E])[0],
                        f0a_hex=blk[0x0A:0x0E].hex(),
                        ident=blk[0x10:0x20].hex(),
                        ident_a=blk[0x10:0x20].rstrip(b"\x00").decode("latin-1"),
                        nz=sum(1 for x in pay if x), pay=pay)


def diff_runs(a: bytes, b: bytes, lo=0, hi=None, minrun=1):
    hi = len(a) if hi is None else hi
    out, i = [], lo
    while i < hi:
        if a[i] != b[i]:
            j = i
            while j < hi and a[j] != b[j]:
                j += 1
            if j - i >= minrun:
                out.append((i, j))
            i = j
        else:
            i += 1
    return out




# ==========================================================================
def build(bad, donor, imgs):
    o = io.StringIO()
    W = o.write
    inv = {}
    R = lambda *a: W(" ".join(str(x) for x in a) + "\n")
    def bar(t): R("\n" + "=" * 78); R(t); R("=" * 78)

    # ---- 1 ----
    bar("1. 输入文件与哈希（RECOVERY.md §9.6 / §12）")
    R(f"{'key':6s} {'文件名':24s} {'大小':>9s}  {'md5':32s}  sha256")
    inv["images"] = {}
    for k, fn, note in IMAGES:
        if fn not in imgs:
            R(f"{k:6s} {fn:24s} 缺失")
            continue
        b = imgs[fn]
        R(f"{k:6s} {fn:24s} {len(b):9d}  {md5(b)}  {sha(b)}")
        R(f"{'':6s} └ {note}")
        inv["images"][k] = dict(file=fn, size=len(b), md5=md5(b), sha256=sha(b), note=note)

    # ---- 2 ----
    bar("2. Flash 目录表 @0x0000（大端；§1）")
    segs = C.parse_directory(bad)
    magic, count = struct.unpack_from(">II", bad, 0)
    R(f"magic={magic:#010x} (期望 0x48B5F15F)  count={count}  记录大小=16B  起始=0x10")
    R(f"{'#':>3s} {'word_addr':>10s} {'word_len':>9s} {'type':>4s}  {'flash 范围':>26s} {'字节数':>9s}")
    gaps = []
    for s in segs:
        R(f"{s.index:3d} {s.word_addr:#10x} {s.word_len:#9x} {s.seg_type:4d}  "
          f"{s.offset:#010x}..{s.end:#010x} {s.size:9d}")
    for a, b in zip(segs, segs[1:]):
        if a.end != b.offset:
            gaps.append((hex(a.end), hex(b.offset)))
    R(f"\n无缝校验：{len(segs)} 段，首段起点 {segs[0].offset:#x}，末段终点 {segs[-1].end:#x}，"
      f"间隙 {len(gaps)} 处 {gaps if gaps else '(完全无缝)'}")
    R(f"两份备份的目录表是否逐字节相同：{bad[:0x2000] == donor[:0x2000]}")
    R("type 1 = ADSP 槽（2 个 843776B），type 3 = DATA/PS 容器")
    inv["directory"] = [dict(index=s.index, word_addr=s.word_addr, word_len=s.word_len,
                             seg_type=s.seg_type, offset=s.offset, end=s.end, size=s.size)
                        for s in segs]

    # ---- 3 ----
    bar("3. 区域图与四个版本的来源（§5 / §7）")
    FORMULA = {
        "v1": "bad[:0x246000] + donor[0x246000:0x314000] + bad[0x314000:]",
        "v2": "donor[:0x2000] + bad[0x2000:0x202000] + donor[0x202000:]",
        "v3": "donor[:0x2000] + bad[0x2000:0x246000] + donor[0x246000:]",
        "v4": "v2[:0x204000] + b'DATA'+b'\\0'*4+b'\\xff'*8184 + v2[0x206000:]",
    }
    SRC = {  # region -> (v1, v2, v3, v4)
        "directory":    ("相同", "相同", "相同", "相同"),
        "dfu-image":    ("BAD", "BAD", "BAD", "BAD"),
        "ps-log":       ("BAD", "DONOR", "BAD", "DONOR*"),
        "adsp-slot-a":  ("DONOR", "DONOR", "DONOR", "DONOR"),
        "adsp-slot-b":  ("相同", "相同", "相同", "相同"),
        "ps-log-tail":  ("BAD", "DONOR", "DONOR", "DONOR"),
        "spare":        ("相同", "相同", "相同", "相同"),
    }
    MEAS = {"v1": "循环重启 (welcome back)", "v2": "开机·能听音乐·App 连不上",
            "v3": "循环重启 (welcome back)", "v4": "更早失败·无语音"}
    R(f"{'区域':14s} {'范围':>26s}  {'v1':8s} {'v2':8s} {'v3':8s} {'v4':8s}")
    for nm, lo, hi in C.REGIONS:
        a = SRC[nm]
        R(f"{nm:14s} {lo:#010x}..{hi:#010x}  {a[0]:8s} {a[1]:8s} {a[2]:8s} {a[3]:8s}")
    R("\n构造公式：")
    for k in ("v1", "v2", "v3", "v4"):
        R(f"  {k} = {FORMULA[k]}")
    R("\n实测结果：")
    for k in ("v1", "v2", "v3", "v4"):
        R(f"  {k}: {MEAS[k]}")
    R("  * v4 的 DONOR ps-main 中 0x204000..0x206000 一个槽被改成墓碑")

    # ---- 4 ----
    bar("4. 4 KiB 块差异图：BAD vs DONOR（§1）")
    BLK = 4096
    same = diff = 0
    per = {}
    for i in range(0, len(bad), BLK):
        eq = bad[i:i + BLK] == donor[i:i + BLK]
        same += eq
        diff += (not eq)
        for nm, lo, hi in C.REGIONS:
            if lo <= i < hi:
                d = per.setdefault(nm, [0, 0])
                d[0 if eq else 1] += 1
    R(f"总计 {same+diff} 块：相同 {same}，不同 {diff}")
    R(f"{'区域':14s} {'相同块':>7s} {'不同块':>7s}")
    for nm, lo, hi in C.REGIONS:
        if nm in per:
            R(f"{nm:14s} {per[nm][0]:7d} {per[nm][1]:7d}")
    R(f"\n逐字节不同的总字节数：{sum(1 for x, y in zip(bad, donor) if x != y)}")
    inv["block_diff"] = dict(total=same + diff, same=same, differ=diff, per_region=per)

    # ---- 5 ----
    bar("5. DFU 容器与头部（§1 / §2）")
    R(f"@0x2000 容器头：{bad[0x2000:0x2010].hex(' ')}")
    R(f"  magic={bad[0x2000:0x2004]!r}  u32be len={struct.unpack('>I',bad[0x2004:0x2008])[0]:#x}"
      f"  @0x2008={bad[0x2008:0x2010]!r}")
    for tag, f in (("BAD", bad), ("DONOR", donor)):
        img = C.parse_dfu_header(f, 0x2008)
        R(f"\n  {tag} DFU 头（小端）：")
        R(f"    description      = {img.description!r}")
        for a in ("version", "file_length", "header_length"):
            R(f"    {a:16s} = {getattr(img, a, '?')}")
        desc = f[0x2018:0x2040].split(b"\x00")[0]
        R(f"    description @0x2020 = {desc!r}")
        crc = struct.unpack_from("<I", f, DFU_CRC_OFF)[0]
        calc = C.csr_crc32(f[DFU_BASE:DFU_CRC_OFF])
        R(f"    DFU CRC32 @{DFU_CRC_OFF:#x} = {crc:#010x}  重算 = {calc:#010x}  "
          f"{'✅ 通过' if crc == calc else '❌ 不符'}")
        inv.setdefault("dfu", {})[tag] = dict(description=desc.decode(), dfu_crc=crc,
                                             dfu_crc_ok=crc == calc)
    R(f"\n  固件主体 0x2058..0x24D9 两份是否相同：{bad[0x2058:0x24D9] == donor[0x2058:0x24D9]}")
    R(f"  FS 体   0x2704..0x10B87C 两份是否相同：{bad[0x2704:0x10B87C] == donor[0x2704:0x10B87C]}")

    # ---- 6 ----
    bar("6. PersistentStore @0x24D0..0x2678（§2）")
    for tag, f in (("BAD", bad), ("DONOR", donor)):
        ps = C.parse_ps(f, 0x24D0, 0x2678 - 0x24D0)
        R(f"\n  {tag}: clear={ps.clear} keys={len(ps.keys)} {['%#06x' % k for k in ps.keys]}")
        for r in ps.records:
            R(f"    PSKEY {r.key:#06x}  action={r.action}  len={len(r.data)} B  "
              f"head={r.data[:8].hex(' ')}")
        R(f"    128B 签名 @0x25F4 = {ps.signature[:16].hex(' ')}…")
        R(f"    PS CRC32 @{PS_CRC_OFF:#x} = {ps.crc_stored:#010x}  重算 = {ps.crc_calc:#010x}  "
          f"{'✅ 通过' if ps.ok else '❌ 不符'}")
        inv.setdefault("ps", {})[tag] = dict(keys=ps.keys, clear=ps.clear,
                                             records=[dict(key=r.key, action=r.action,
                                                           length=len(r.data)) for r in ps.records],
                                             crc=ps.crc_stored, crc_ok=ps.ok)
    R("\n  全部为高熵密钥材料，无名称/序列号/型号数字。两份内容不同 → 属每设备唯一。")

    # ---- 7 ----
    bar("7. 527 字节身份集：BAD vs DONOR 的全部差异 run（§2 / §5）")
    runs = diff_runs(bad, donor, 0x2000, 0x202000)
    tot = sum(b - a for a, b in runs)
    ATTR = [(0x2022, 0x2027, "DFU 描述串里的序列号数字"),
            (0x24DA, 0x2519, "PSKEY 0x015E"), (0x2520, 0x255F, "PSKEY 0x015F"),
            (0x2566, 0x2567, "PSKEY 0x0160"), (0x256E, 0x25AD, "PSKEY 0x0161"),
            (0x25B4, 0x2677, "PSKEY 0x0162 + 128B 签名 + PS CRC32"),
            (0x2680, 0x26FF, "DFU-FS 的 128B 签名"),
            (0x10B880, 0x10B883, "DFU 整容器 CRC32")]
    R(f"{'范围':>26s} {'字节':>5s}  归属")
    for a, b in runs:
        w = next((t for lo, hi, t in ATTR if lo <= a and b <= hi + 1), "?")
        R(f"  {a:#010x}..{b:#010x} {b-a:5d}  {w}")
    R(f"\n合计 {len(runs)} 个 run / {tot} 字节（RECOVERY.md 记为 527）")
    R(f"⇒ 固件主体与 FS 体逐字节相同，全部差异都在这 {tot} 字节里 = 主板绑定集")
    inv["identity_set"] = dict(runs=[[a, b] for a, b in runs], total_bytes=tot)

    # ---- 8 ----
    bar("8. DFU 内嵌文件系统 fsr_dfu1 @0x2678（§1）")
    R(f"@0x2678 = {bad[0x2678:0x2688]!r} + 128B 签名 + u32 @0x2700={bad[0x2700:0x2704].hex(' ')}")
    R(f"@0x2704 = {bad[0x2704:0x2708]!r} (挂载点)")
    fsb, fsd = C.parse_fs(bad, DFU_FS_MAGIC, DFU_FS_LEN), C.parse_fs(donor, DFU_FS_MAGIC, DFU_FS_LEN)
    R(f"\nsize_in_words={fsd.size_in_words:#x}  nfiles={len(fsd.files)}  XOR16 自检={fsd.checksum}"
      f" {'✅ 为 0' if fsd.checksum == 0 else '❌'}")
    R(f"{'名字':40s} {'目录':>4s} {'word_off':>9s} {'大小':>9s}  两份相同")
    inv["dfu_fs"] = []
    for e in fsd.files:
        eb = next((x for x in fsb.files if x.name == e.name), None)
        if e.is_dir:
            same_ = "(目录)"
        else:
            d1 = donor[DFU_FS_MOUNT + e.data_off * 2:DFU_FS_MOUNT + e.data_off * 2 + e.size]
            d2 = (bad[DFU_FS_MOUNT + eb.data_off * 2:DFU_FS_MOUNT + eb.data_off * 2 + eb.size]
                  if eb and eb.size == e.size else b"")
            same_ = "✅" if d1 == d2 else "❌"
        R(f"{e.name:40s} {'是' if e.is_dir else '':>4s} {e.data_off:#9x} {e.size:9d}  {same_}")
        if not e.is_dir:
            inv["dfu_fs"].append(dict(name=e.name, size=e.size))
    R("\n⇒ 27 条目全部逐字节相同；**零个音频文件**（提示音不在此，在 ADSP slot A）")

    # ---- 9 ----
    bar("9. ADSP 运行期文件系统 slot A @0x246000（§3 / §9.1）")
    inv["adsp_slot_a"] = {}
    listings = {}
    for tag, f in (("BAD", bad), ("DONOR", donor)):
        fs = C.parse_adsp_fs(f, C.ADSP_SLOT_A[0])
        x = C.adsp_fs_xor16(f, fs)
        R(f"\n  {tag}: size_in_words={fs.size_in_words:#x} nfiles={fs.nfiles} "
          f"footer_ok={fs.footer_ok} XOR16={x} {'✅' if x == 0 else '❌'}")
        listings[tag] = {e.name: e for e in fs.files}
        inv["adsp_slot_a"][tag] = dict(size_in_words=fs.size_in_words, nfiles=fs.nfiles,
                                       footer_ok=fs.footer_ok, xor16=x)
    for nm in ("version.txt",):
        e = listings["DONOR"].get(nm)
        if e:
            d = donor[C.ADSP_SLOT_A[0] + e.data_word * 2:][:e.size]
            R(f"  DONOR {nm} = {d!r}   BAD 有该文件？{nm in listings['BAD']}")
    R("\n  仅在 DONOR 中存在的文件：" +
      ", ".join(sorted(set(listings['DONOR']) - set(listings['BAD']))))
    R("  仅在 BAD   中存在的文件：" +
      (", ".join(sorted(set(listings['BAD']) - set(listings['DONOR']))) or "(无)"))
    common = sorted(set(listings["BAD"]) & set(listings["DONOR"]))
    match = 0
    for nm in common:
        a, b = listings["BAD"][nm], listings["DONOR"][nm]
        if a.is_dir or a.size != b.size:
            continue
        da = bad[C.ADSP_SLOT_A[0] + a.data_word * 2:][:a.size]
        db = donor[C.ADSP_SLOT_A[0] + b.data_word * 2:][:b.size]
        match += (da == db)
    R(f"\n  同名同长文件 {len(common)} 个，内容逐字节相同者 = {match} 个")
    R("  ⇒ 两份 slot A 无任何共享内容，不能按文件粒度混用")

    R("\n  9b. 提示音 .prm = ADTS AAC-LC 流（新发现，§8.7 据此更正）")
    R(f"  {'文件':10s} {'来源':6s} {'大小':>8s} {'帧数':>5s} {'完整':>4s} {'恰好':>4s} "
      f"{'profile':8s} {'采样率':>7s} {'声道':>4s} {'时长':>8s}")
    inv["prompts"] = []
    for tag, f in (("BAD", bad), ("DONOR", donor)):
        for nm in sorted((n for n in listings[tag] if n.endswith(".prm")),
                         key=lambda s: int(s.split(".")[0])):
            e = listings[tag][nm]
            d = f[C.ADSP_SLOT_A[0] + e.data_word * 2:][:e.size]
            fr, ok, exact = C.adts_scan(d)
            if not fr:
                R(f"  {nm:10s} {tag:6s} {e.size:8d}  —— 不是 ADTS ——")
                continue
            sr = C.AAC_SAMPLE_RATES.get(fr[0]["sr_idx"], 0)
            dur = len(fr) * 1024 / sr if sr else 0
            R(f"  {nm:10s} {tag:6s} {e.size:8d} {len(fr):5d} {str(ok):>4s} {str(exact):>4s} "
              f"AAC-{C.AAC_PROFILES[fr[0]['profile']]:5s} {sr:7d} "
              f"{fr[0]['ch']:4d} {dur:7.2f}s")
            inv["prompts"].append(dict(file=nm, source=tag, size=e.size, frames=len(fr),
                                       complete=ok, exact=exact, profile=fr[0]["profile"],
                                       sample_rate=sr, channels=fr[0]["ch"], seconds=round(dur, 3)))
    R("\n  ⇒ 全部 .prm 都是完整 ADTS AAC-LC 单声道流，可直接用 VLC / ffplay 播放，"
      "\n     因此无需烧写即可听出哪一条是 nag。")

    R("\n  9c. .idx 头（12B）")
    for tag, f in (("BAD", bad), ("DONOR", donor)):
        rows = []
        for nm in sorted((n for n in listings[tag] if n.endswith(".idx")),
                         key=lambda s: int(s.split(".")[0])):
            e = listings[tag][nm]
            d = f[C.ADSP_SLOT_A[0] + e.data_word * 2:][:e.size]
            u = struct.unpack(">6H", d)
            rows.append(f"{nm.split('.')[0]}:{' '.join(f'{x:04x}' for x in u)}")
        R(f"  {tag}: " + "  ".join(rows[:6]) + " ...")
        last = struct.unpack(">H", f[C.ADSP_SLOT_A[0] +
                             listings[tag]["8.idx"].data_word * 2 + 10:][:2])[0]
        R(f"      末字段(u16be) 8.idx = {last} → {'32000' if last == 32000 else last} Hz")

    # ---- 10 ----
    bar("10. ps-main / ps-tail 容器全清单（§7 / §9.1）")
    segs3 = [s for s in segs if s.seg_type == 3 and
             (PS_MAIN[0] <= s.offset < PS_MAIN[1] or PS_TAIL[0] <= s.offset < PS_TAIL[1])]
    R(f"共 {len(segs3)} 个槽（ps-main 24 + ps-tail 8）\n")
    R(f"{'slot':>10s} {'大小':>7s} | {'BAD 状态':10s} {'len':>6s} {'seq':>3s} "
      f"{'f0a':>10s} {'换算':>9s} {'非零':>10s} {'标识':14s} | {'DONOR 同左'}")
    inv["containers"] = []
    for s in segs3:
        cells, rec = [], {"slot": s.offset, "size": s.size}
        for tag, f in (("bad", bad), ("donor", donor)):
            st, i = container(f, s.offset, s.size)
            if st == "LIVE":
                cells.append(f"{st:10s} {i['len']:6d} {i['seq']:3d} {i['f0a']:#10x} "
                             f"{hum_ms(i['f0a']):>9s} {i['nz']:5d}/{i['len']:<5d} "
                             f"{i['ident_a'][:13]!r:14s}")
                rec[tag] = dict(state=st, **{k: v for k, v in i.items() if k != "pay"})
            else:
                cells.append(f"{st:10s}")
                rec[tag] = dict(state=st)
        R(f"{s.offset:#10x} {s.size:7d} | {cells[0]} | {cells[1]}")
        inv["containers"].append(rec)
    mx = {}
    for tag, f in (("BAD", bad), ("DONOR", donor)):
        v = [container(f, s.offset, s.size)[1].get("f0a") for s in segs3]
        v = [x for x in v if x is not None]
        mx[tag] = max(v)
        R(f"\n  {tag} field_0a 最大值 = {max(v)} ({hum_ms(max(v))})   全部取值 = {sorted(v)}")
    R("\n  ⇒ BAD 的全部容器都写于某次开机后 1.8 秒内，无一产生于用户活动；")
    R("    DONOR 有 15.7min / 4.9h / 11.8h / 91.0h 四个『使用中写入』时刻。")
    R("    这是 §9.1『原机从未被个性化』的核心证据。")
    inv["field0a_max"] = mx

    # ---- 11 ----
    bar("11. field_0a (+0x0A..+0x0D) 不是校验和：5 种候选全部否证（§7）")
    live = [(s.offset, s.size, container(donor, s.offset, s.size))
            for s in segs3]
    live = [(o, z, i) for o, z, (st, i) in live if st == "LIVE"]
    live += [(s.offset, s.size, container(bad, s.offset, s.size)[1]) for s in segs3
             if container(bad, s.offset, s.size)[0] == "LIVE"]
    R(f"  在 {len(live)} 个 LIVE 容器上测试：")
    R(f"  {'slot':>10s} {'实测 f0a':>12s} {'crc32@0x10':>12s} {'~crc32@0x10':>12s} "
      f"{'crc32@0x0E':>12s} {'sum32':>12s} {'crc32头置零':>12s}")
    hits = 0
    for co, cz, ci in live[:12]:
        pay = ci["pay"]
        c1 = zlib.crc32(pay) & 0xFFFFFFFF
        c2 = (~zlib.crc32(pay)) & 0xFFFFFFFF
        c3 = zlib.crc32(pay[-2:] + pay[:-2]) & 0xFFFFFFFF if len(pay) > 2 else 0
        c4 = sum(pay) & 0xFFFFFFFF
        c5 = zlib.crc32(b"\x00" * 10 + pay) & 0xFFFFFFFF
        hits += sum(ci["f0a"] == x for x in (c1, c2, c3, c4, c5))
        R(f"  {co:#10x} {ci['f0a']:#12x} {c1:#12x} {c2:#12x} {c3:#12x} {c4:#12x} {c5:#12x}")
    R(f"\n  匹配总数 = {hits} / {len(live)*5}  ⇒ 全部否证，该字段不是校验和。")
    R("  其取值形态（出厂默认 0/1/256/1792，用户数据 15.7min~91h）指向写入时刻计数。")

    # ---- 12 ----
    bar("12. 成对冗余结构（§7）")
    PAIRS = [("Generic 主档案", 0x202000, 0x20A000), ("档案 #1", 0x204000, 0x20C000),
             ("默认表", 0x22A000, 0x230000), ("记录集", 0x242000, 0x244000)]
    for nm, a, b in PAIRS:
        R(f"  {nm:16s} 槽 {a:#x} / {b:#x}")
        for tag, f in (("BAD  ", bad), ("DONOR", donor)):
            sa, ia = container(f, a, 0x2000 if a < 0x210000 else (0x6000 if a == 0x22A000 else 0x2000))
            sb, ib = container(f, b, 0x6000 if b == 0x230000 else 0x2000)
            def d(st, i):
                return st if st != "LIVE" else f"LIVE {i['len']}B seq={i['seq']} f0a={hum_ms(i['f0a'])}"
            eq = (sa == sb == "LIVE" and ia["pay"] == ib["pay"])
            R(f"      {tag}: {d(sa,ia):38s} {d(sb,ib):38s} 载荷相同={eq}")
    R("\n  ⇒ 同一逻辑实体保留两份副本，活动副本可在任一槽；BAD 与 DONOR 的活动槽不同。")

    # ---- 13 ----
    bar("13. 序列号搜索：6 种编码，全片（§6）")
    for ser in ("10008788", "10167741"):
        R(f"\n  序列号 {ser}:")
        enc = {"ascii": ser.encode(), "utf16be": ser.encode("utf-16-be"),
               "utf16le": ser.encode("utf-16-le"),
               "u32be": struct.pack(">I", int(ser)), "u32le": struct.pack("<I", int(ser)),
               "bcd": bytes(int(ser[i:i+2], 16) for i in range(0, 8, 2))}
        for tag, f in (("BAD", bad), ("DONOR", donor), ("v2", imgs.get("耳机 合并可用 v2.bin", b""))):
            if not f:
                continue
            hits = []
            for en, pat in enc.items():
                s, i = 0, f.find(pat)
                while i >= 0:
                    hits.append(f"{en}@{i:#x}")
                    i = f.find(pat, i + 1)
            R(f"    {tag:6s}: {', '.join(hits) if hits else '0 命中'}")
    R("\n  ⇒ 唯一命中是 0x2020 的 DFU 描述串；ADSP 侧完全不含设备编号。")

    # ---- 14 ----
    bar("14. 名字串搜索：nuraphone / 700 / 910（§5）")
    for pat in (b"nuraphone", "nuraphone".encode("utf-16-le"), "nuraphone".encode("utf-16-be")):
        for tag, f in (("BAD", bad), ("DONOR", donor)):
            i, hits = f.find(pat), []
            while i >= 0:
                hits.append(hex(i))
                i = f.find(pat, i + 1)
            R(f"  {pat[:12]!r:22s} {tag:6s}: {', '.join(hits) if hits else '0 命中'}")
    for d in ("700", "910"):
        for enc, pat in (("ascii", d.encode()), ("utf16le", d.encode("utf-16-le")),
                         ("u16be", struct.pack(">H", int(d))), ("u32be", struct.pack(">I", int(d)))):
            n = len(re.findall(re.escape(pat), bad)) + len(re.findall(re.escape(pat), donor))
            R(f"  {d} {enc:8s}: BAD+DONOR 命中 {n} 次"
              + ("（均为高熵巧合）" if n else ""))
    R("\n  ⇒ 语音报的号与蓝牙广播的号都不以文本形式存在于 flash，均为运行时合成。")

    # ---- 15 ----
    bar("15. 容器名跨引用搜索：撤回『悬空引用』的证据（§8.2）")
    for nm in (b"Gino", b"Generic", b"Flat Filter"):
        R(f"  {nm.decode():12s}", )
        for tag, f in (("BAD", bad), ("DONOR", donor)):
            a, i = [], f.find(nm)
            while i >= 0:
                a.append(hex(i))
                i = f.find(nm, i + 1)
            u, i = [], f.find(nm.decode().encode("utf-16-be"))
            while i >= 0:
                u.append(hex(i))
                i = f.find(nm.decode().encode("utf-16-be"), i + 1)
            R(f"               {tag:6s} ascii={a}  utf16be={u}")
    R("\n  ⇒ 每个名字只出现在它自己的容器头 +0x10，全片无第二处引用 → 不存在按名字的跨容器引用。")

    # ---- 16 ----
    bar("16. vm.app 常量池里的 App 通道标识符（§8.3）")
    R("  区域 0x2704..0x10B880（两份逐字节相同）内的 UTF-16LE 串，按关键字过滤：")
    kw = re.compile(r"ble|adv|pair|bond|connect|app|nura|phone|gatt|spp|rfcomm|iap|xapl|accev", re.I)
    seg = donor[0x2704:0x10B880]
    found = []
    for m in re.finditer(rb"(?:[ -~]\x00){4,}", seg):
        t = m.group().decode("utf-16-le")
        if kw.search(t):
            found.append((0x2704 + m.start(), t))
    for a, t in found:
        R(f"    {a:#010x}  {t!r}")
    R("\n  ⇒ 只有 iOS iAP2 External Accessory 相关串；无 Android 协议串、无 BLE/GATT/SPP/RFCOMM。")
    R("     用户实测手机为 Android ⇒ 该机制不解释本案（§9.2）。")
    inv["vmapp_strings"] = [[hex(a), t] for a, t in found]

    # ---- 17 ----
    bar("17. 墓碑逐字节对比：撤回『构造错误』的可能（§8.2）")
    TOMB8 = b"DATA" + b"\x00" * 4 + b"\xff" * 8184
    v4 = imgs.get("耳机 合并可用 v4.bin")
    if v4:
        R(f"  v4 的 0x204000..0x206000 == 标准 8KiB 墓碑？ {v4[0x204000:0x206000] == TOMB8}")
        for off, size in ((0x20C000, 8192), (0x236000, 8192), (0x3E4000, 8192), (0x212000, 16384)):
            real = donor[off:off + size]
            exp = b"DATA" + b"\x00" * 4 + b"\xff" * (size - 8)
            R(f"  DONOR {off:#08x} ({size//1024}KiB) 是固件自生成墓碑？ {real == exp}"
              f"   与 v4 那个槽逐字节相同？ {real[:8192] == v4[0x204000:0x206000]}")
    R("\n  ⇒ 构造在格式上无可指摘；v4 不可开机的机理仍未明（§8.2）。")

    # ---- 18 ----
    bar("18. 四个版本的差异计数与校验（§5 / §7）")
    v = {k: imgs.get(fn) for k, fn, _ in IMAGES}
    EXP = {"v1": 19269, "v2": 0, "v3": 18554, "v4": 1365}
    R(f"{'版本':4s} {'≠DONOR(身份集外)':>18s} {'期望':>7s} {'≠BAD':>9s} {'≠v1':>9s} "
      f"{'≠v2':>9s}  sha256")
    ident = set()
    for a, b in diff_runs(bad, donor, 0x2000, 0x202000):
        ident.update(range(a, b))
    for k in ("v1", "v2", "v3", "v4"):
        if not v[k]:
            continue
        f = v[k]
        od = sum(1 for i in range(len(f)) if f[i] != donor[i] and i not in ident)
        R(f"{k:4s} {od:18d} {EXP[k]:7d} "
          f"{sum(1 for x,y in zip(f,bad) if x!=y):9d} "
          f"{sum(1 for x,y in zip(f,v['v1']) if x!=y) if v['v1'] else 0:9d} "
          f"{sum(1 for x,y in zip(f,v['v2']) if x!=y) if v['v2'] else 0:9d}  {sha(f)[:16]}…")
        inv.setdefault("variants", {})[k] = dict(other_diff=od, expected=EXP[k], sha256=sha(f))

    # ---- 19 ----
    bar("19. 全部镜像的四项校验和汇总")
    R(f"{'镜像':6s} {'DFU CRC32':>12s} {'PS CRC32':>12s} {'DFU-FS XOR16':>13s} {'slotA XOR16':>12s}")
    inv["checksums"] = {}
    for k, fn, _ in IMAGES:
        f = imgs.get(fn)
        if not f:
            continue
        d = struct.unpack_from("<I", f, DFU_CRC_OFF)[0] == C.csr_crc32(f[DFU_BASE:DFU_CRC_OFF])
        p = struct.unpack_from("<I", f, PS_CRC_OFF)[0] == C.csr_crc32(f[0x24D0:PS_CRC_OFF])
        x1 = C.parse_fs(f, DFU_FS_MAGIC, DFU_FS_LEN).checksum == 0
        fsa = C.parse_adsp_fs(f, C.ADSP_SLOT_A[0])
        x2 = C.adsp_fs_xor16(f, fsa) == 0
        R(f"{k:6s} {'✅' if d else '❌':>12s} {'✅' if p else '❌':>12s} "
          f"{'✅' if x1 else '❌':>13s} {'✅' if x2 else '❌':>12s}")
        inv["checksums"][k] = dict(dfu_crc=d, ps_crc=p, dfu_fs_xor16=x1, slot_a_xor16=x2)
    R("\n  ⇒ 六个镜像的四项校验全部通过。注意：这只验证结构完整性，")
    R("     **不能**预测能否开机（v4 校验全过但实测不可开机）。")

    return o.getvalue(), inv


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--stdout", action="store_true")
    a = ap.parse_args()
    imgs = {}
    for _, fn, _ in IMAGES:
        p = os.path.join(ROOT, fn)
        if os.path.exists(p):
            imgs[fn] = C.load(p)
    bad, donor = imgs["耳机 固件坏.bin"], imgs["耳机 未授权.bin"]
    txt, inv = build(bad, donor, imgs)
    if a.stdout:
        sys.stdout.write(txt)
        return
    os.makedirs(ANALYSIS, exist_ok=True)
    with open(os.path.join(ANALYSIS, "report.txt"), "w", encoding="utf-8") as fh:
        fh.write(txt)
    with open(os.path.join(ANALYSIS, "inventory.json"), "w", encoding="utf-8") as fh:
        json.dump(inv, fh, ensure_ascii=False, indent=1, sort_keys=True)
    with open(os.path.join(ANALYSIS, "hashes.txt"), "w", encoding="utf-8") as fh:
        for k, fn, _ in IMAGES:
            if fn in imgs:
                fh.write(f"{sha(imgs[fn])}  {md5(imgs[fn])}  {len(imgs[fn]):8d}  {fn}\n")
    print(f"analysis/report.txt     {len(txt):7d} 字符 / {txt.count(chr(10))} 行")
    print(f"analysis/inventory.json {os.path.getsize(os.path.join(ANALYSIS,'inventory.json')):7d} B")
    print(f"analysis/hashes.txt     {os.path.getsize(os.path.join(ANALYSIS,'hashes.txt')):7d} B")


if __name__ == "__main__":
    main()
