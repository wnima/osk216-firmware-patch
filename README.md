# OSK216 USB 音箱固件零依赖一键修复工具

**无需 Python、无需 Git、无需联网、无需管理员权限**，解压即用，解决 **OSK216** USB 桌面音箱（杰理 **BR25 / AC696N**，`VID_4C4A&PID_4155`）的两个原生固件缺陷：

1. **提示音不再震耳欲聋**：开机、“蓝牙模式”、“PC 模式”等全部语音提示音**实时跟随机身物理旋钮大小**（支持拧到 `0` 档完全静音），不再写死在 15 档超大声。
2. **PC 开机音量立即准确**：将**机身物理旋钮（总音量）**与 **Windows 音量滑块（系统软件混音）**彻底解耦，重新插拔或重启电脑后立刻按你设定的音量播放，**不用每次开机再手动拨一下电脑音量“校准”**。

> 原理解析与反汇编细节见 [docs/ANALYSIS.md](docs/ANALYSIS.md)。

---

## 小白三步一键使用（0 安装、0 依赖）

工具基于 Windows 10 / 11 系统**原生自带**的 `.NET Framework 4.x` 运行，核心逻辑全部集中在单文件 [src/Osk216Fix.cs](src/Osk216Fix.cs)（源码完全透明可审计）。

1. **下载本项目**：点击本页右上角绿色按钮 **Code → Download ZIP**，把压缩包**完整解压**到任意文件夹（也可从 Releases 直接下载编译好的单个 `.exe`）。
2. **连接音箱**：用 USB 数据线把 OSK216 音箱插到电脑上并**开机**。
3. **双击运行**：双击文件夹里的 **`一键修复.bat`**，在弹出的中文窗口里输入 **`1`** 并按回车。

程序会自动完成以下全部工作：
- 从你的音箱里读取并永久保存一份 512 KiB **原厂固件备份**（`work\osk216_br25_flash.bin` 及带时间戳的副本）；
- 严格校验你这台音箱的固件版本与每处原始机器码（若批次不符会自动中止，绝不乱刷）；
- 打上 6 处修复补丁并重算全部 16 个分区 CRC16 校验值；
- 经你确认 `Y` 后刷入 5 个改动扇区并逐字节回读校验；
- 倒计时等待音箱重启并自动检测 Windows 音频端点状态。

随时想还原回出厂固件？再次双击 **`一键修复.bat`**，输入 **`2`** 回车即可一键还原。

---

## ⚠️ 使用前安全须知

1. **只修同型号同固件批次**：补丁程序会严格比对 6 处目标机器码的原始字节。若你的音箱内部硬件或固件版本不同，程序会自动中止并保持原样，**绝不会误刷变砖**。
2. **妥善保管原厂备份**：首次运行时生成在 `work\` 下的 `osk216_br25_flash.bin` 包含你的原厂固件和设备蓝牙数据，建议复制留存。
3. **引导区绝对只读**：刷写逻辑硬性禁止擦写 `0x000000`–`0x001FFF` 引导区，并在擦写前核对 `Chip Key == 0x3496`、`Flash ID == 0x00856013`，每写入一个 4 KiB 扇区均做逐字节回读校验。
4. **免责声明**：本仓库不包含任何原厂闭源程序或语音文件；刷写固件仍有一定风险，使用前请自行评估。

---

## 项目结构

```text
.
├── 一键修复.bat                  # 小白双击入口（调用系统自带 .NET 编译并启动）
├── src/Osk216Fix.cs              # 零依赖 C# 核心源码（SCSI 读写 + 加解密 + 补丁 + 校验）
├── data/br25loader.bin           # BR25 USB Flash 读写加载器（MIT 协议，来自 jl-uboot-tool）
├── .github/workflows/release.yml # GitHub Actions 自动构建单文件 .exe Release
├── docs/ANALYSIS.md              # 详细逆向与双级音量架构分析文档
└── research/                     # 可选：Python 拆包与 PI32v2 全量反汇编研究脚本
```

---

## 进阶命令行用法

如果更习惯命令行操作或已在 Release 下载了 `Osk216Fix.exe`：

```powershell
# 只读检测 USB 设备、CoreAudio HwMask 与实时 Feature Unit 描述符
.\work\Osk216Fix.exe --check

# 读取原厂固件
.\work\Osk216Fix.exe --dump .\work\osk216_br25_flash.bin

# 离线生成补丁镜像并校验 16 个 JLFS 分区 CRC
.\work\Osk216Fix.exe --patch .\work\osk216_br25_flash.bin .\work\osk216_br25_flash_patched.bin

# 刷入补丁 / 还原备份
.\work\Osk216Fix.exe --flash .\work\osk216_br25_flash_patched.bin
.\work\Osk216Fix.exe --restore .\work\osk216_br25_flash.bin
```

---

## 致谢（开源协议说明见 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)）

- [kagaimiq/jl-uboot-tool](https://github.com/kagaimiq/jl-uboot-tool)（MIT）— `data/br25loader.bin` 与杰理 USB SCSI UBOOT 协议
- [kagaimiq/jl-misctools](https://github.com/kagaimiq/jl-misctools) — JLFS 结构、SFC/ENC 算法、`jl_crc16` 参考
- [jvitkauskas/pi32v2-isa](https://github.com/jvitkauskas/pi32v2-isa) — PI32v2 指令集解码与反汇编验证

## License

[MIT](LICENSE)
