# nura

CSR/Qualcomm 蓝牙音频 SoC 的 SPI Flash 备份修复工程。

两份 4 MiB 全量备份来自同一款耳机的两块主板：一份升级中断（固件坏），
一份来自后购的配件主板（绑定不符，未授权）。本工程把二者整合成
可开机、且保留原机绑定身份的完整镜像。

- **最终产物：`耳机 合并可用 v2.bin`** —— 四个版本里唯一实测能开机的，请烧这个并回读校验
- v2 实测（已复烧确认）：**能开机、能配对 `nuraphone 910`、听音乐正常**；
  但周期性播报要求连接 App，且 Nura App 始终连不上
- v1 / v3 实测：均 "welcome back" 循环重启
- v4 实测：**比 v1/v3 更早失败，禁止烧写**（机理未明，原先的解释已撤回）
- 结论：v2 已是终点。原机 ADSP 用户档案载荷被那次失败的升级**清零销毁**（不可恢复）；
  对 ADSP 数据区的任何局部改动实测一律失败，只有整体替换成功
- **App 连不上的机制已定位**：固件里 App 通道是 iOS **iAP2 External Accessory**
  （`com.nuraphone.ios` / `com.nuraphone.ios.eap` / `AT+XAPL=6872-0000-0000,6`），
  必须先通过 **MFi 认证芯片**的 challenge-response；而 A2DP 音频不需要 MFi，
  所以"能听音乐、App 转圈"完全自洽。MFi 证书不在这颗 flash 里
- 那句 nag 是**账号未绑定**的播报（有二手 nura 设备被前主人订阅锁住时反复播报
  "connect to the nura app"、云端解锁后消失的先例），不是固件故障
- 唯一还有信息量的实验：**换一台 Android 手机试 App**（Android 没有 MFi 这一层）
- 完整分析、诊断推理、风险与试烧判别表：见 **[RECOVERY.md](RECOVERY.md)**
- 重新生成并校验四版：`python3 tools/merge.py`

| 文件 | 说明 |
|---|---|
| `tools/csr_flash.py` | flash 目录表 / CSR DFU / PersistentStore / ADSP 文件系统解析库 |
| `tools/merge.py` | 构建 v1–v4 + 全部完整性校验（`--variant v1\|v2\|v3\|v4`） |
| `耳机 固件坏.bin` | 原始备份：原机（配对号 910），身份有效，ADSP 分区陈旧 |
| `耳机 未授权.bin` | 原始备份：配件板（配对号 700），固件完好，身份不符 |
| `耳机 合并可用.bin` | v1：原机 ADSP 数据 + 配件板 ADSP 固件 |
| `耳机 合并可用 v2.bin` | v2：配件板整机配置 + 原机签名身份块（能开机） |
| `耳机 合并可用 v3.bin` | v3：v2 + 原机 ADSP 用户数据区（实测循环重启，对照实验留档） |
| `耳机 合并可用 v4.bin` | v4：**已实测失败，禁止烧写**（悬空引用实验留档） |
