# 耳机 SPI Flash 双备份整合报告

产物：**`耳机 合并可用.bin`**（4 MiB，可直接用编程器整片写入）

```
sha256  c3322b0842a4d3566d7aab67ed1fabd7b7920e6db38e2ae285000591fcdda5c5
size    4194304 bytes (4 MiB)
```

复现：`python3 tools/merge.py`（重新生成镜像并跑完 43 项校验）

---

## 1. 芯片与镜像格式

`0x2008` 处的魔数 **`CSR-dfu2`** 表明这是 CSR / Qualcomm BlueCore 系蓝牙音频 SoC
（Kalimba DSP，`vm.app` + `.kap` 解码器；项目代号 **moon**）的 SPI Flash 全量备份。

Flash 开头 `0x0000` 是一张 **35 条记录的大端目录表**，把 `0x2000..0x3FE000` 无缝铺满：

```
u32be magic = 0x48B5F15F
u32be record_count = 35          (0x23)
u64   reserved
35 × { u32be word_address, u32be word_length, u16be type, u16be pad, u32be pad }
```

CSR 的 XAP 内核按 16-bit 字寻址，所以 **flash 字节偏移 = word_address × 2**。
按此换算后目录与实测差异区完全吻合，可作为格式已被正确解读的交叉验证。

### 分区图

| flash 范围 | 内容 | 类型 | 两份备份的关系 |
|---|---|---|---|
| `0x000000..0x002000` | 目录表 | — | **完全相同** |
| `0x002000..0x202000` | `DATA` 容器 → **CSR DFU 镜像**（1,087,628 B） | 3 | 仅身份块不同 |
| `0x202000..0x246000` | 运行时 PS 日志（`DATA` 容器，用户数据） | 3 | 不同（各自的） |
| `0x246000..0x314000` | **ADSP 文件系统 slot A** | 1 | **不同（版本不同）** |
| `0x314000..0x3E2000` | ADSP slot B | 1 | 两份都是全 `0xFF`（未使用） |
| `0x3E2000..0x3FE000` | 运行时 PS 日志（尾段） | 3 | 不同（各自的） |
| `0x3FE000..0x400000` | 备用 | — | 全 `0xFF` |

### DFU 镜像内部（`0x2008` 起）

标准 CSR DFU 文件结构，头部 `0x4C8` = 1224 字节：

- `file_length = 0x10987C`，`description = "606 for <设备编号>"`
- 描述符数组里 **只有 filesystem 区非零**：`real_length = 0x109208`
- `0x24D0..0x2678`：**PersistentStore（设备身份块）**，424 字节
- `0x2678..0x10B880`：filesystem（`fsr_dfu1`），27 个条目
- `0x10B880`：整镜像 CRC32

DFU 文件系统内容（两份**逐字节相同**）：

```
vm.app                        439882      <- Kalimba 主程序
sbc/aac/mp3/aptx/aptxhd_decoder.kap        <- 编解码器
two_mic_example_16k/cvsd.kap
moon_dsp1_hearingtest.wmfw     58350
moon_dsp4_hsdetect.wmfw        31513
moon_dsp7_playback.wmfw        42467
moon_headset_routing.pf         1968
moon_headset_anc_tuning.pf      2071      <- ANC 调音
moon_headset_soundclear_tuning.pf 11179
```

---

## 2. "绑定"到底是什么

绑定的实体是 DFU 里那段 **424 字节的 PersistentStore**，位于 `0x24D0..0x2678`：

```
u16 clear = 0
u16 keys  = 5
  PSKEY 0x015E  64 B   SET_ALWAYS
  PSKEY 0x015F  64 B   SET_ALWAYS
  PSKEY 0x0160   2 B   SET_ALWAYS
  PSKEY 0x0161  64 B   SET_ALWAYS
  PSKEY 0x0162  64 B   SET_ALWAYS
signature[128]                 <- 1024-bit 厂商签名
u32 crc32                      <- 0x2674
```

外加两处配套数据：

- `0x2680..0x26FF`：DFU 文件系统的 128 字节签名
- `0x2018`：描述串里的设备编号 —— 原机 **10008788**，配件板 **10167741**

关键性质（已实测）：

1. 这 5 个 PSKEY 的数据**高熵且两机完全不同**，是每机唯一的密钥/证书材料。
2. 整块由 **CRC32 + 1024-bit 签名**双重保护 → **无法自行构造或移植后重算**。
3. 全盘搜索确认：这些身份字节**只出现在 `0x24E0` 等 PS 块内**，slot A、PS 日志、
   其它任何位置都没有副本。
4. 两份 dump 的该块 CRC 各自都校验通过 → 两台机器的身份块本身都是好的。

这就解释了实测现象：交换 flash 后身份块与主板不匹配 → 拒绝授权 / 不开机。

**结论：身份块必须整块原样保留，不能改一个字节。**

---

## 3. 故障定位

### DFU（BlueCore/Kalimba 侧）—— 完好

| 校验项 | 固件坏 | 未授权 |
|---|---|---|
| DFU 整镜像 CRC32 @ `0x10B880` | ✅ `0x49FC477B` | ✅ `0x21E0C442` |
| PersistentStore CRC32 @ `0x2674` | ✅ `0x0F777E0E` | ✅ `0x94668FFA` |
| DFU 文件系统 XOR-16 自检 | ✅ 0 | ✅ 0 |

而且 **DFU 的固件负载（`0x2704..0x10B880`，约 1.04 MiB）在两份里逐字节相同**。
整个 segment 0 只有 527 字节不同，全部落在身份块 / 描述串 / 签名 / CRC 上。

→ **升级过程把 DFU 完整写成功了，"固件坏"并不在 DFU 里。**

### ADSP slot A —— 真正的损坏点

| | 固件坏 | 未授权 |
|---|---|---|
| 块数 | **40** | 74 |
| `version.txt` | **缺失** | `539\r\n1` |
| `cl_adsp2/firmware/` | dsp1, dsp3, dsp5 | dsp1, dsp3, dsp5, **dsp6_anc** |
| `headers/*.idx` | **16 个**（8–23） | 32 个（8–39） |
| `prompts/*.prm` | **16 个**（8–23） | 32 个（8–39） |
| footer / XOR-16 | ✅ 有效 | ✅ 有效 |

两份的 slot A 结构都自洽（footer、size 副本、XOR-16 全过，文件区间无越界无重叠），
35 个文件**没有一个**内容能对上 —— 所以这不是"写到一半的撕裂"，
而是 **slot A 整个停留在旧版本，从未被这次升级改写**。

时间线因此非常清楚：

```
升级开始
  ├─ 写 DFU（BlueCore/Kalimba 新版）      ✅ 成功，CRC 有效
  └─ 写 ADSP slot A（应更新到 v539）      ✗ 未执行 / 中断，仍是旧版
故障发生 → 新版 vm.app 起来后找不到配套的 ADSP 固件
```

致命的一处：新版 DFU 带着 **`moon_headset_anc_tuning.pf`（ANC 调音）**，
但旧 slot A 里**根本没有 `moon_dsp6_anc.wmfw`（ANC DSP 核心）**。
ANC 调音无处加载，加上 16 组语音提示（24–39）缺失，初始化失败 → 不开机。

### 运行时 PS 日志

`0x202000..0x246000` 与 `0x3E2000..0x3FE000` 是日志结构的用户数据区
（`DATA` 容器带递增序号，含 `Generic` / `Flat Filter` 等命名条目、
配件板还有 `Gino`）。属于各机私有数据，与固件版本无耦合
—— 佐证：`0x230000`、`0x242000` 两处容器在两份 dump 里完全相同，
尽管它们的 slot A 版本不同。

---

## 4. 合并策略

只需替换一个区域：

```
基片 = 耳机 固件坏.bin                     (保留原机全部绑定身份)
覆盖 = 耳机 未授权.bin[0x246000:0x314000]  (补上健康的 ADSP v539)
```

| 区域 | 取自 | 理由 |
|---|---|---|
| 目录表 | 原机（两份相同） | 无需选择 |
| **DFU 镜像 `0x2000..0x202000`** | **原机** | 承载签名身份块，CRC 有效，整块原样保留 |
| PS 日志 `0x202000..0x246000` | 原机 | 设备私有用户数据（配对/预设） |
| **ADSP slot A `0x246000..0x314000`** | **配件板** | 纯固件，不含任何身份材料，且是唯一损坏处 |
| ADSP slot B | 不变 | 两份都是空 |
| PS 日志尾段 `0x3E2000..0x3FE000` | 原机 | 同上 |

为什么这样是安全的：

- slot A 里**没有**设备编号、**没有**身份块字节、**没有**任何一机独有的材料
  （已全盘搜索验证）→ 移植过来不会带入配件板的绑定。
- DFU 的固件负载两份完全一致 → 换 slot A **不会**造成 BlueCore 与 DFU 版本错配，
  反而是把错配修正回来。
- 合并后 DFU 的 CRC32 无需重算：因为我们没动 DFU 的任何一个字节。

---

## 5. 校验结果

`python3 tools/merge.py` 输出 43 项检查，全部通过。要点：

```
[ OK ] image is exactly 4 MiB (4194304 bytes)
[ OK ] directory holds 35 segments; tiles 0x2000..0x3fe000
[ OK ] DFU file CRC32 @ 0x10b880 = 0x49fc477b verifies
[ OK ] description '606 for 10008788' is the ORIGINAL board's
[ OK ] PersistentStore CRC32 = 0x0f777e0e verifies
[ OK ] PSKEYs 0x15e(64B) 0x15f(64B) 0x160(2B) 0x161(64B) 0x162(64B)
[ OK ] 1024-bit store signature comes from the original dump
[ OK ] DFU filesystem XOR-16 self-checksum = 0x0
[ OK ] slot A footer valid; XOR-16 self-checksum = 0
[ OK ] 74 blocks; version.txt = b'539\r\n1'
[ OK ] moon_dsp6_anc.wmfw present (was MISSING -> boot hang)
[ OK ] all four DSP cores present
[ OK ] 32 voice prompts / 32 prompt headers (was 16 / 16)
[ OK ] donor serial '10167741' absent everywhere
[ OK ] donor identity bytes / signature absent everywhere
```

---

## 6. 写入注意事项

1. **写入目标：原来那块主板**（编号 10008788 的那台）。
   镜像里的身份块是它的，换到别的板子上同样会"未授权"。
2. 芯片是 4 MiB（32 Mbit）SPI NOR。写入前先**整片擦除**，再写全片，
   不要只写差异区 —— slot B 和尾部空白必须是 `0xFF`。
3. 编程器电压按芯片规格（多数为 1.8 V 或 3.3 V，**先确认再上电**）。
   在线夹子烧写时最好断开电池/供电，避免总线竞争导致校验失败。
4. 写完**回读比对**，确认回读文件的 sha256 与上面一致。
5. 文件名含中文和空格，若编程器软件处理不了，可自行改名为
   `merged.bin` 之类，内容不变。

### 若仍然不开机

按可能性排序：

1. **回读校验不过** → 烧写物理层问题（接触、电压、芯片本身已损坏）。
2. **原机主板硬件在升级事故中受损**（电源/晶振/Flash 座），与固件无关。
3. **绑定不止在 flash 内**：若 CSR 芯片内部还有与身份块配对的唯一 ID，
   则身份块只在原芯片上有效 —— 这正是必须写回原板的原因。
4. 可选的最后手段：把 PS 日志区（`0x202000..0x246000`、`0x3E2000..0x3FE000`）
   清成 `0xFF` 做一次"恢复出厂"。**但请先备份**，蓝牙地址等可能就在其中，
   清掉可能带来新的问题；且身份块不在这里，清空不会解除绑定。

### 不要做的事

- 不要试图修改身份块里的任何字节（含设备编号字符串）：CRC32 与 1024-bit
  签名都会立刻失效，且签名无法重算。
- 不要用配件板那份 dump 直接写原机：那就是你已经试过的"未授权"。
- 不要把 slot A 之外的区域也换成配件板的：PS 日志是各机私有数据。

---

## 7. 仓库文件

| 文件 | 说明 |
|---|---|
| `tools/csr_flash.py` | CSR flash / DFU / PersistentStore / ADSP 文件系统解析库 |
| `tools/merge.py` | 生成合并镜像 + 43 项校验 |
| `耳机 合并可用.bin` | **最终产物** |
| `耳机 固件坏.bin` | 原始备份（原机，身份有效 / ADSP 陈旧） |
| `耳机 未授权.bin` | 原始备份（配件板，固件完好 / 身份不符） |
