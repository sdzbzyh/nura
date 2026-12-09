# nura

CSR/Qualcomm 蓝牙音频 SoC 的 SPI Flash 备份修复工程。

两份 4 MiB 全量备份来自同一款耳机的两块主板：一份升级中断（固件坏），
一份来自后购的配件主板（绑定不符，未授权）。本工程把二者整合成
可开机、且保留原机绑定身份的完整镜像。

- **当前建议烧写：`耳机 合并可用 v2.bin`**
- 上一版 `耳机 合并可用.bin`（v1）已实测：播 "welcome back" 后重启
- 完整分析、诊断推理、风险与试烧判别表：见 **[RECOVERY.md](RECOVERY.md)**
- 重新生成并校验两版：`python3 tools/merge.py`

| 文件 | 说明 |
|---|---|
| `tools/csr_flash.py` | flash 目录表 / CSR DFU / PersistentStore / ADSP 文件系统解析库 |
| `tools/merge.py` | 构建 v1、v2 + 全部完整性校验（`--variant v1\|v2`） |
| `耳机 固件坏.bin` | 原始备份：原机，身份有效，ADSP 分区陈旧 |
| `耳机 未授权.bin` | 原始备份：配件板，固件完好，身份不符 |
| `耳机 合并可用.bin` | v1：原机 PS 日志 + 配件板 ADSP 固件 |
| `耳机 合并可用 v2.bin` | **v2：配件板整机配置 + 原机签名身份块** |
