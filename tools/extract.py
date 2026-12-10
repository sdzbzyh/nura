#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
extract.py — 把两份 4 MiB 备份里所有可解析的文件系统落成真实文件。

产出（全部写入 extracted/）：

  extracted/dfu-fs/                      DFU 内嵌文件系统
                                         magic `fsr_dfu1` @0x2678，挂载点 `iFel` @0x2704。
                                         两份备份中该区**逐字节相同**，故只存一份，
                                         提取时会同时校验两份一致。

  extracted/adsp-slot-a/原机-固件坏/     运行期 ADSP 文件系统（slot A @0x246000）
  extracted/adsp-slot-a/配件板-未授权/   magic `File`，大端，字偏移 ×2。
                                         两份内容完全不同（0/35 个同名文件内容一致）。

  extracted/containers/原机-固件坏/      ps-main(0x202000..0x246000) 与
  extracted/containers/配件板-未授权/    ps-tail(0x3E2000..0x3FE000) 里每个 LIVE
                                         容器的载荷，单独存为 .bin。
                                         ERASED / TOMBSTONE 槽不产出文件，只记入清单。

  extracted/MANIFEST.tsv                 每个产出文件的来源、flash 偏移、长度、sha256。

用法：
    python3 tools/extract.py                 # 提取全部
    python3 tools/extract.py --clean         # 先删除 extracted/ 再提取
"""
from __future__ import annotations

import argparse
import hashlib
import os
import re
import shutil
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import csr_flash as C  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = os.path.join(ROOT, "extracted")

BAD_BIN = "耳机 固件坏.bin"
DONOR_BIN = "耳机 未授权.bin"

# DFU 内嵌文件系统：magic 在 0x2678，挂载点 iFel 在 0x2704，体到 0x10B880（CRC 之前）
DFU_FS_MAGIC_OFF = 0x2678
DFU_FS_LENGTH = 0x10B880 - 0x2678
DFU_FS_MOUNT = 0x2704

PS_MAIN = (0x202000, 0x246000)
PS_TAIL = (0x3E2000, 0x3FE000)

TOMBSTONE_BODY = None  # 由 slot 大小决定，见 container_state()


def sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def safe(name: str) -> str:
    """把文件系统里的名字变成安全的相对路径分量。"""
    name = name.replace("\x00", "").strip()
    name = re.sub(r"[\\:*?\"<>|\x01-\x1f]", "_", name)
    return name or "_"


# --------------------------------------------------------------------------
# 容器状态判定（与 RECOVERY.md §7 / §9.1 使用同一套定义）
# --------------------------------------------------------------------------
def container_state(flash: bytes, off: int, size: int):
    """返回 (state, info)。state ∈ ERASED / TOMBSTONE / LIVE / NONE"""
    blk = flash[off:off + size]
    if blk[:4] != b"DATA":
        if set(blk) == {0xFF}:
            return "ERASED", {}
        return "NONE", {}
    ln = struct.unpack(">I", blk[4:8])[0]
    if ln == 0:
        tomb = b"DATA" + b"\x00" * 4 + b"\xff" * (size - 8)
        return ("TOMBSTONE" if blk == tomb else "TOMBSTONE?"), {}
    pay = blk[32:32 + ln]
    return "LIVE", {
        "len": ln,
        "ver": blk[8],
        "seq": blk[9],
        "field_0a": blk[0x0A:0x0E].hex(),
        "field_0a_u32be": struct.unpack(">I", blk[0x0A:0x0E])[0],
        "ident": blk[0x10:0x20].hex(),
        "ident_ascii": blk[0x10:0x20].rstrip(b"\x00").decode("latin-1"),
        "payload_off": off + 32,
        "payload_nonzero": sum(1 for b in pay if b),
        "payload": pay,
    }


def slot_sizes(flash: bytes, lo: int, hi: int):
    """ps 区的槽边界：目录表里 seg_type==3 的 DATA 分段。"""
    return [s for s in C.parse_directory(flash)
            if s.seg_type == 3 and lo <= s.offset < hi]


# --------------------------------------------------------------------------
def extract_dfu_fs(manifest):
    bad = C.load(os.path.join(ROOT, BAD_BIN))
    don = C.load(os.path.join(ROOT, DONOR_BIN))
    d = os.path.join(OUT, "dfu-fs")
    os.makedirs(d, exist_ok=True)

    fs_b = C.parse_fs(bad, DFU_FS_MAGIC_OFF, DFU_FS_LENGTH)
    fs_d = C.parse_fs(don, DFU_FS_MAGIC_OFF, DFU_FS_LENGTH)

    identical = True
    n = 0
    for e in fs_d.files:
        if e.is_dir:
            continue
        data = don[DFU_FS_MOUNT + e.data_off * 2:
                   DFU_FS_MOUNT + e.data_off * 2 + e.size]
        # 校验原机同一文件逐字节相同
        eb = next((x for x in fs_b.files if x.name == e.name), None)
        if eb is None or eb.size != e.size:
            identical = False
        else:
            db = bad[DFU_FS_MOUNT + eb.data_off * 2:
                     DFU_FS_MOUNT + eb.data_off * 2 + eb.size]
            if db != data:
                identical = False
        p = os.path.join(d, safe(e.name))
        os.makedirs(os.path.dirname(p), exist_ok=True) if os.path.dirname(p) else None
        with open(p, "wb") as fh:
            fh.write(data)
        n += 1
        manifest.append({
            "out": os.path.relpath(p, ROOT), "source": "dfu-fs(两份相同)",
            "flash_off": hex(DFU_FS_MOUNT + e.data_off * 2), "size": e.size,
            "sha256": sha(data),
        })
    return n, identical, fs_d


def resolve_adsp(fs) -> list:
    """把 ADSP 文件系统解析成 [(relpath, AdspFile)]，去掉重复的裸名键。"""
    paths = C.adsp_paths(fs)
    seen, out = set(), []
    for k, f in sorted(paths.items()):
        if id(f) in seen:
            continue
        if not k.startswith("/"):
            continue          # 裸名键，已被完整路径覆盖
        seen.add(id(f))
        rel = k.lstrip("/")
        out.append((rel, f))
    # 未被任何目录遍历到的文件（防御性兜底）
    for f in fs.files:
        if id(f) not in seen and not f.is_dir:
            seen.add(id(f))
            out.append((f.name.lstrip("/"), f))
    return out


def extract_adsp_slot_a(manifest):
    res = {}
    for tag, binname in (("原机-固件坏", BAD_BIN), ("配件板-未授权", DONOR_BIN)):
        flash = C.load(os.path.join(ROOT, binname))
        fs = C.parse_adsp_fs(flash, C.ADSP_SLOT_A[0])
        d = os.path.join(OUT, "adsp-slot-a", tag)
        os.makedirs(d, exist_ok=True)
        n = 0
        for rel, f in resolve_adsp(fs):
            if f.is_dir:
                os.makedirs(os.path.join(d, safe(rel)), exist_ok=True)
                continue
            data = flash[C.ADSP_SLOT_A[0] + f.data_word * 2:
                         C.ADSP_SLOT_A[0] + f.data_word * 2 + f.size]
            p = os.path.join(d, *[safe(x) for x in rel.split("/")])
            os.makedirs(os.path.dirname(p), exist_ok=True)
            with open(p, "wb") as fh:
                fh.write(data)
            n += 1
            manifest.append({
                "out": os.path.relpath(p, ROOT), "source": f"adsp-slot-a/{tag}",
                "flash_off": hex(C.ADSP_SLOT_A[0] + f.data_word * 2),
                "size": f.size, "sha256": sha(data),
            })
        res[tag] = (fs, n)
    return res


def extract_containers(manifest):
    bad = C.load(os.path.join(ROOT, BAD_BIN))
    segs = (slot_sizes(bad, PS_MAIN[0], PS_MAIN[1])
            + slot_sizes(bad, PS_TAIL[0], PS_TAIL[1]))
    summary = []
    for tag, flash in (("原机-固件坏", bad),
                       ("配件板-未授权", C.load(os.path.join(ROOT, DONOR_BIN)))):
        d = os.path.join(OUT, "containers", tag)
        os.makedirs(d, exist_ok=True)
        for s in segs:
            size = s.size
            st, info = container_state(flash, s.offset, size)
            rec = {"slot": hex(s.offset), "size": size, "state": st}
            if st == "LIVE":
                nm = info["ident_ascii"]
                nm = re.sub(r"[^\w .-]", "", nm).strip() or "unnamed"
                fn = f"{s.offset:#08x}_{nm}_{info['len']}B.bin"
                p = os.path.join(d, safe(fn))
                with open(p, "wb") as fh:
                    fh.write(info["payload"])
                rec.update({"file": os.path.relpath(p, ROOT), "len": info["len"],
                            "seq": info["seq"], "ver": info["ver"],
                            "field_0a": info["field_0a"],
                            "nonzero": info["payload_nonzero"],
                            "sha256": sha(info["payload"])})
                manifest.append({
                    "out": rec["file"], "source": f"container/{tag}",
                    "flash_off": hex(info["payload_off"]), "size": info["len"],
                    "sha256": rec["sha256"],
                })
            rec["tag"] = tag
            summary.append(rec)
    return summary, segs


# --------------------------------------------------------------------------
# 提示音试听页 + 目录说明
# --------------------------------------------------------------------------
def write_prompt_player():
    """生成 extracted/prompts.html：所有 .prm 的可点听索引。

    .prm 是 ADTS AAC-LC 裸流，Chrome / Edge / Safari 的 <audio> 能直接播；
    Firefox 可能拒绝，此时用 VLC 或 ffplay。
    """
    from urllib.parse import quote
    rows = []
    for tag in ("原机-固件坏", "配件板-未授权"):
        d = os.path.join(OUT, "adsp-slot-a", tag, "prompts")
        if not os.path.isdir(d):
            continue
        for fn in sorted(os.listdir(d), key=lambda x: int(x.split(".")[0])
                         if x.split(".")[0].isdigit() else 0):
            if not fn.endswith(".prm"):
                continue
            data = open(os.path.join(d, fn), "rb").read()
            fr, ok, exact = C.adts_scan(data)
            if not fr:
                continue
            sr = C.AAC_SAMPLE_RATES.get(fr[0]["sr_idx"], 0)
            dur = C.adts_duration(fr)
            idx = os.path.join(OUT, "adsp-slot-a", tag, "headers", fn.replace(".prm", ".idx"))
            ih = open(idx, "rb").read().hex(" ") if os.path.exists(idx) else ""
            href = quote(f"adsp-slot-a/{tag}/prompts/{fn}")
            only = "（仅配件板有）" if tag == "配件板-未授权" and int(fn.split(".")[0]) >= 24 else ""
            rows.append(
                f'<tr class="{"donor" if "配件板" in tag else "bad"}">'
                f'<td>{fn.split(".")[0]}</td><td>{tag}{only}</td>'
                f'<td><audio controls preload="none" src="{href}"></audio></td>'
                f'<td class="n">{dur:.2f} s</td><td class="n">{len(data)}</td>'
                f'<td class="n">{len(fr)}</td><td class="n">{sr} Hz</td>'
                f'<td class="n">{"完整" if ok else "中断"}{"·恰好" if exact else ""}</td>'
                f'<td class="mono">{ih}</td></tr>')
    html = """<!DOCTYPE html>
<html lang="zh"><head><meta charset="utf-8">
<title>nuraphone 提示音索引 — 从两份 SPI flash 备份提取</title>
<style>
 body{font:14px/1.6 -apple-system,"Segoe UI","Noto Sans CJK SC",sans-serif;margin:2em auto;max-width:1100px;color:#222}
 h1{font-size:1.4em} table{border-collapse:collapse;width:100%%}
 th,td{border-bottom:1px solid #e3e3e3;padding:6px 8px;text-align:left;vertical-align:middle}
 th{background:#f6f6f6;position:sticky;top:0} td.n{text-align:right;font-variant-numeric:tabular-nums}
 td.mono{font:11px/1.4 ui-monospace,Menlo,Consolas,monospace;color:#666}
 tr.donor td:nth-child(2){color:#0a6} audio{height:30px;width:230px}
 .note{background:#fffbe6;border-left:4px solid #e6c200;padding:.7em 1em;margin:1em 0}
 code{background:#f2f2f2;padding:1px 4px;border-radius:3px}
</style></head><body>
<h1>nuraphone 提示音索引</h1>
<p>从 <code>耳机 固件坏.bin</code>（原机）与 <code>耳机 未授权.bin</code>（配件板）的
ADSP slot A 文件系统提取，由 <code>python3 tools/extract.py</code> 生成。</p>
<div class="note"><b>格式</b>：每个 <code>.prm</code> 都是完整的 <b>ADTS AAC-LC 单声道</b>裸流
（不是裸 PCM）。Chrome / Edge / Safari 的播放器可直接播放；Firefox 可能不支持 ADTS，
此时改用 <code>ffplay 24.prm</code>、<code>mpv 24.prm</code> 或 VLC，
或转成 WAV：<code>ffmpeg -i 24.prm -ar 16000 -ac 1 24.wav</code>。
本页用 <code>preload="none"</code>，点播放才加载，不会一次拖全部文件。</div>
<div class="note"><b>为什么值得听</b>：提示音在文件系统里只有编号（<code>8.prm</code>–<code>39.prm</code>），
没有语义名，所以无法从数据判断哪一条是设备周期性播报的
&ldquo;请连接 nura App&rdquo;。配件板比原机多出 <code>24</code>–<code>39</code> 共 16 条，
<b>nag 必然在这 16 条里</b>。逐条听一遍即可确定编号 —— 不需要烧写、不需要拆机。</div>
<table><thead><tr><th>编号</th><th>来源</th><th>试听</th><th>时长</th><th>字节</th>
<th>ADTS 帧</th><th>采样率</th><th>帧链</th><th>.idx 头（12 B）</th></tr></thead>
<tbody>
%s
</tbody></table>
<p style="color:#888;margin-top:2em">原机采样率 32 kHz、提示音 8–23 共 16 条；
配件板采样率 16 kHz、提示音 8–39 共 32 条。两份 slot A 无任何内容相同的文件。</p>
</body></html>
""" % "\n".join(rows)
    with open(os.path.join(OUT, "prompts.html"), "w", encoding="utf-8") as fh:
        fh.write(html)
    return len(rows)


EXTRACT_README = """# extracted/ — 从两份 4 MiB 备份中提取出的全部文件

由 `python3 tools/extract.py --clean` 生成；不要手工编辑。
配套的测量报告见 `../analysis/report.txt`（由 `python3 tools/analyze.py` 生成）。

| 目录 | 内容 | 来源 |
|---|---|---|
| `dfu-fs/` | DFU 内嵌文件系统的 15 个文件 | magic `fsr_dfu1` @`0x2678`，挂载点 `iFel` @`0x2704`。**两份备份逐字节相同**，故只存一份（提取时会校验一致） |
| `adsp-slot-a/原机-固件坏/` | 运行期 ADSP 文件系统的 35 个文件 | `File` magic @`0x246000`，大端，字偏移 ×2 |
| `adsp-slot-a/配件板-未授权/` | 同上，69 个文件 | 同上 |
| `containers/原机-固件坏/` | ps 区每个 LIVE 容器的载荷 | 目录表 `seg_type==3` 的槽，`DATA` 容器头 +32 起 |
| `containers/配件板-未授权/` | 同上 | 同上 |
| `MANIFEST.tsv` | 每个产出文件的来源、flash 偏移、长度、sha256 | — |
| `containers/INVENTORY.tsv` | 全部 32 个槽 × 2 份的状态清单（含 ERASED / TOMBSTONE，它们不产出文件） | — |
| `prompts.html` | 提示音可点听索引 | — |

## 两份 slot A 的差异

- 原机：`size_in_words=0x5a6e2`，40 条目（35 文件 + 5 目录），**旧一代**——
  无 `version.txt`、无 `moon_dsp6_anc.wmfw`、提示音只有 `8`–`23`、采样率 **32 kHz**
- 配件板：`size_in_words=0x62c7c`，74 条目（69 文件 + 5 目录），`version.txt` = `539\r\n1`、
  多出 `moon_dsp6_anc.wmfw`、提示音 `8`–`39`、采样率 **16 kHz**
- **同名同长的文件里，内容逐字节相同者 = 0 个** ⇒ 不能按文件粒度混用两份 slot A

## 提示音是 ADTS AAC-LC，不是裸 PCM

每个 `.prm` 都以 `ff f1 60 40`（或 `ff f1 5c 40`）开头 —— ADTS 同步字 `0xFFF` +
MPEG-4 + AAC-LC + 采样率索引 + 单声道。全部 32（配件板）/ 16（原机）条
都能完整解析到文件末尾，时长 1.8–17.4 秒，是合理的语音提示长度。

播放方式（任选）：

```sh
ffplay "extracted/adsp-slot-a/配件板-未授权/prompts/24.prm"
mpv    "extracted/adsp-slot-a/配件板-未授权/prompts/24.prm"
ffmpeg -i 24.prm -ar 16000 -ac 1 24.wav     # 转 WAV
```

或直接在浏览器里打开 `prompts.html`（Chrome / Edge / Safari 可内联播放；
Firefox 可能不支持 ADTS，需用上面的命令）。

**这件事的价值**：提示音在文件系统里只有编号、没有语义名，
所以此前无法判断设备周期性播报的那句"请连接 nura App"是哪一条。
现在可以在电脑上逐条听，**不需要烧写、不需要拆机**。
配件板比原机多出 `24`–`39` 共 16 条，nag 必在其中。

## 容器载荷的命名

`containers/*/` 下文件名格式为 `<槽偏移>_<标识字段前若干字符>_<长度>B.bin`，
例如 `0x204000_Gino_1670B.bin`。标识字段是容器头 `+0x10..+0x1F` 那 16 字节：
命名容器放 ASCII 名（`Generic` / `Gino` / `Flat Filter`），其余放二进制 key。
ERASED（全 `0xFF`）与 TOMBSTONE（`DATA`+`u32be(0)`+`0xFF`）两种槽态不产出文件，
只记入 `containers/INVENTORY.tsv`。
"""


def write_readme():
    with open(os.path.join(OUT, "README.md"), "w", encoding="utf-8") as fh:
        fh.write(EXTRACT_README)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--clean", action="store_true", help="先删除 extracted/")
    a = ap.parse_args()
    if a.clean and os.path.isdir(OUT):
        shutil.rmtree(OUT)
    os.makedirs(OUT, exist_ok=True)

    manifest = []
    ndfu, dfu_identical, fs_d = extract_dfu_fs(manifest)
    adsp = extract_adsp_slot_a(manifest)
    csum, segs = extract_containers(manifest)

    # ---- MANIFEST.tsv ----
    with open(os.path.join(OUT, "MANIFEST.tsv"), "w", encoding="utf-8") as fh:
        fh.write("out\tsource\tflash_off\tsize\tsha256\n")
        for m in sorted(manifest, key=lambda x: x["out"]):
            fh.write(f"{m['out']}\t{m['source']}\t{m['flash_off']}\t{m['size']}\t{m['sha256']}\n")

    # ---- containers/INVENTORY.tsv ----
    with open(os.path.join(OUT, "containers", "INVENTORY.tsv"), "w", encoding="utf-8") as fh:
        fh.write("tag\tslot\tsize\tstate\tlen\tseq\tver\tfield_0a\tnonzero\tfile\tsha256\n")
        for r in csum:
            fh.write("\t".join(str(r.get(k, "")) for k in
                     ("tag", "slot", "size", "state", "len", "seq", "ver",
                      "field_0a", "nonzero", "file", "sha256")) + "\n")

    print(f"dfu-fs              : {ndfu} 个文件，两份备份逐字节相同 = {dfu_identical}"
          f"，XOR16 自检 = {fs_d.checksum}")
    for tag, (fs, n) in adsp.items():
        print(f"adsp-slot-a/{tag:14s}: {n} 个文件（nfiles={fs.nfiles}，"
              f"size_in_words={fs.size_in_words:#x}，footer_ok={fs.footer_ok}，"
              f"XOR16={C.adsp_fs_xor16(C.load(os.path.join(ROOT, BAD_BIN if '原机' in tag else DONOR_BIN)), fs)}）")
    live = sum(1 for r in csum if r["state"] == "LIVE")
    print(f"containers          : {len(segs)} 个槽 × 2 份 = {len(csum)} 条，其中 LIVE {live} 个已导出载荷")
    np_ = write_prompt_player()
    write_readme()
    print(f"清单                : extracted/MANIFEST.tsv ({len(manifest)} 行)")
    print(f"提示音索引          : extracted/prompts.html ({np_} 条可试听)")
    print(f"目录说明            : extracted/README.md")


if __name__ == "__main__":
    main()