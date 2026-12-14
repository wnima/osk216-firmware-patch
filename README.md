# OSK216 (JieLi BR25 / AC696N) USB 音箱固件音量修复工具集

针对 **OSK216** USB 桌面音箱（杰理 **BR25 / AC696N**，`VID_4C4A&PID_4155`）的 SPI NOR Flash 提取、解密拆包、PI32v2 反汇编与定点机器码补丁工具集。

本补丁通过极小化的 6 处二进制修改（不修改原厂音频与蓝牙密钥分区），彻底解决两个固件原生缺陷：
1. **提示音音量不受控且极大**：让开机、蓝牙模式、PC 模式等全部语音提示音**实时跟随机身物理旋钮**（支持 `0` 档完全静音与 `0..30` 全量程），不再写死在 `15` 档。
2. **PC 模式开机音量未校准**：将机身物理旋钮（硬件 DAC 总音量）与操作系统音量（Windows CoreAudio 32-bit 浮点软件混音）彻底解耦，音箱内部 UAC 数字增益固定 `0 dB` 直通，**插拔或重启后立即以电脑当前音量播放，无需手动拖动滑块“校准”**。

> 详细逆向分析与两级音量结构说明见 [docs/ANALYSIS.md](docs/ANALYSIS.md)。

---

## ⚠️ 使用前安全警告

1. **仅限同型号同版本固件**：`patch_firmware.py` 会严格校验每处目标地址的原厂指令字节，若你的设备并非相同版本固件，脚本会自动中止而不会生成错误镜像。**切勿跳过校验或强行刷写其他型号设备。**
2. **先备份再操作**：务必通过 `scripts/dump_flash.py` 保存一份完整的 512 KiB 原始 Flash 备份并妥善保管，任何时候均可通过 `--restore` 一键还原。
3. **绝对保护引导区**：`flash_sectors.py` 内置硬性保护，严禁擦写 `0x000000`–`0x001FFF`（含 `uboot.boot` 与 `isd_config.ini`），且刷写前会校验 `Chip Key == 0x3496` 与 `Flash ID == 0x00856013`，每擦写一个 4 KiB 扇区都会逐字节回读比对。
4. **免责声明**：本仓库不包含任何原厂闭源二进制固件或音色文件；刷写固件存在变砖风险，操作后果请自行评估并承担。

---

## 硬件与兼容性对照

| 项目 | 实测参数 |
| :--- | :--- |
| USB 设备标识 | `USB\VID_4C4A&PID_4155`（`BR25 UDISK USB Device`） |
| 主控芯片 / 指令集 | JieLi **BR25 / AC696N**（PI32v2） |
| SPI NOR Flash ID / 容量 | `0x00856013`（512 KiB / `0x80000`） |
| SFC Chip Key | `0x3496` |
| `app.bin` 大小 / XIP 基址 | `388438` 字节 / `0x01E00120`（Flash `0x002120`） |

---

## 快速开始（Windows PowerShell 5.1）

### 1. 安装依赖与第三方底层工具

脚本会在本仓库下的 `.venv/` 与 `third_party/` 中配置 Python 环境并拉取上游开源依赖（不会写入 Git 仓库）：

```powershell
.\scripts\setup_deps.ps1
```

### 2. 提取原厂 512 KiB 固件备份

将 OSK216 音箱通过 USB 连接电脑并处于开机工作状态（无需管理员权限，利用 `BR25 UDISK` SCSI 指令切入 `UBOOT1.00` 并加载 `br25loader.bin`）：

```powershell
.\.venv\Scripts\python.exe .\scripts\dump_flash.py
```

默认输出到 `work\osk216_br25_flash.bin` 并打印 SHA-256。请额外复制一份安全备份。

### 3. （可选）解包与反汇编查阅

```powershell
.\.venv\Scripts\python.exe .\scripts\unpack_firmware.py
.\.venv\Scripts\python.exe .\scripts\disasm_app.py --index
.\.venv\Scripts\python.exe .\scripts\dump_asm_slice.py 1e39540-1e39668
```

### 4. 生成补丁镜像

脚本会基于原厂备份解密 `0x002000`–`0x068700`、校验原字节、应用 6 处补丁、重算 `app.bin` 与 `app_area_head` 的 JLFS CRC16、反汇编回显补丁段并验证全部 16 个分区 CRC：

```powershell
.\.venv\Scripts\python.exe .\scripts\patch_firmware.py
```

默认生成 `work\osk216_br25_flash_patched.bin`，仅改动以下 5 个 4 KiB 扇区：
`0x002000`、`0x03B000`、`0x03C000`、`0x044000`、`0x04B000`。

### 5. 刷写到音箱

```powershell
.\.venv\Scripts\python.exe .\scripts\flash_sectors.py --file .\work\osk216_br25_flash_patched.bin
```

刷写完成后音箱会自动重启并播报提示音，等待约 8–10 秒待 Windows 重新识别 USB（`REV_0101`）即可。

### 6. 验证 Windows CoreAudio 状态

```powershell
.\scripts\check_windows_audio.ps1
```

预期结果：
- `扬声器 (OSK216)` 与 `Microphone (OSK216)` 状态均为 `OK`
- `HwMask=0x2`（仅硬件静音，由 Windows 软件音量控制）
- `Range=[-96.00, 0.00]`
- Feature Unit ID=2 描述符显示 `0A 24 06 02 01 01 01 00 00 00`

### 7. 一键还原原厂固件

```powershell
.\.venv\Scripts\python.exe .\scripts\flash_sectors.py --restore
```

---

## 致谢（上游开源工具）

- [kagaimiq/jl-uboot-tool](https://github.com/kagaimiq/jl-uboot-tool) — 杰理 USB SCSI UBOOT 协议与 BR25 Flash 读写实现
- [kagaimiq/jl-misctools](https://github.com/kagaimiq/jl-misctools) — JLFS 解析、SFC/ENC 加解密、`jl_crc16` 与 `isd_config.ini` 密钥解码
- [jvitkauskas/pi32v2-isa](https://github.com/jvitkauskas/pi32v2-isa) — 纯 Python PI32v2 指令集解码与反汇编工具

## License

[MIT](LICENSE)
