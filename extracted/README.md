# extracted/ — 从两份 4 MiB 备份中提取出的全部文件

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
- 配件板：`size_in_words=0x62c7c`，74 条目（69 文件 + 5 目录），`version.txt` = `539
1`、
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
