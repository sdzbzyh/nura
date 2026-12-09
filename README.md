# nura

CSR/Qualcomm 蓝牙音频 SoC 的 SPI Flash 备份修复工程。

两份 4 MiB 全量备份来自同一款耳机的两块主板：一份升级中断（固件坏），
一份来自后购的配件主板（绑定不符，未授权）。本工程把二者整合成一个
可开机、且保留原机绑定身份的完整镜像。

- **产物：`耳机 合并可用.bin`**
- 分析、诊断与写入注意事项：见 **[RECOVERY.md](RECOVERY.md)**
- 重新生成并校验：`python3 tools/merge.py`

| 文件 | 说明 |
|---|---|
| `tools/csr_flash.py` | flash 目录表 / CSR DFU / PersistentStore / ADSP 文件系统解析库 |
| `tools/merge.py` | 合并 + 43 项完整性校验 |
| `耳机 固件坏.bin` | 原始备份：原机，身份有效，ADSP 分区陈旧 |
| `耳机 未授权.bin` | 原始备份：配件板，固件完好，身份不符 |
| `耳机 合并可用.bin` | 合并产物，供编程器整片写入 |
