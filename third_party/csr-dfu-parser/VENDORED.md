# vendored: ramikg/csr-dfu-parser

- 上游：<https://github.com/ramikg/csr-dfu-parser>
- 提交：`605ad24c65e47eb7cde7327e9b34ff6070eb4ce3`（`--depth 1` 克隆于本次工程期间）
- 许可：**Unlicense（公有领域）**，见同目录 `LICENSE`

## 为什么在这里

本工程开始时，手上只有两份裸 4 MiB 镜像，没有任何格式文档。这个仓库是
GitHub 上唯一能搜到的、专门解析 CSR DFU 容器格式的开源实现，提供了：

- `CSRDFU.bt` —— 010 Editor 的二进制模板，给出了 CSR DFU 头的字段布局
  （magic `CSR-dfu2`、version、file_length、header_length、description、area 表）
- `unpack_dfu_fs.1sc` —— 010 Editor 脚本，说明 DFU 内嵌文件系统
  （magic `fsr_dfu1`、挂载点 `iFel`）的条目编码方式：**pdp32**（字交换的小端 32 位）
- `README.md` —— 指向上游资料

## 实际用到 / 修正了什么

`tools/csr_flash.py` 的 `parse_dfu_header` / `parse_fs` / `pdp32` 是照这个模板写的，
但有两处与本项目镜像不符，是实测修正的：

1. **`parse_dfu_header` 对本镜像给出的 area 计数全为 0** —— 这是 in-flash 镜像
   （已在 SPI flash 里就位），不是 `.dfu` 文件，area 表不适用。改为按 magic 定位：
   `fsr_dfu1` @`0x2678`、`iFel` @`0x2704`、`File` @`0x246000`。
2. **运行期 ADSP 的 `File` 文件系统是大端，不是 pdp32** —— pdp32 只适用于 DFU 内嵌的
   `fsr_dfu1`/`iFel` 那一层。这一点模板里没有，是实测出来的。

另外，DFU 整体 CRC32 的覆盖范围是 **`0x2008..0x10B880`**（从 `CSR-dfu2` 起，
不含 `0x2000` 的 `DATA` 容器头），取 `~zlib.crc32(...)`，存为 u32le。
本仓库早期文档曾误记为从 `0x2000` 起，已在 `RECOVERY.md` §1 更正。

## 上游 README 提到、但本工程没用到的

- AN093 *BlueCore01 DFU File Format Specification*（上游 README 里有 web.archive.org 存档链接）
- Andrea Bittau 的 CSR tools
- XAP 反汇编器（radare2 / IDA 处理器模块）—— 若要继续逆向 `vm.app` 会用到
