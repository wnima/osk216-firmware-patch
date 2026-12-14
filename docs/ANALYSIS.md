# 技术分析：OSK216（杰理 BR25 / AC696N）固件音量架构与修复原理

## 1. 硬件与 Flash 分区结构

- **设备**：`OSK216` USB 音箱（`USB\VID_4C4A&PID_4155`）
- **主控芯片**：JieLi **BR25 / AC696N**（PI32v2 指令集）
- **SPI NOR Flash**：`0x856013`，总容量 512 KiB（`0x000000`–`0x07FFFF`）
- **加密密钥**：Chip Key `0x3496`（存储在受保护头部的 `isd_config.ini` 中）

| Flash 范围 | 加密 / 校验 | 内容 | 修改策略 |
| :--- | :--- | :--- | :--- |
| `0x001000`–`0x001FFF` | `ENC(0xFFFF)` / bankcb / 明文 JLFS | `header`、`uboot.boot`、`isd_config.ini` | **只读保护区，禁止擦写** |
| `0x002000`–`0x00211F` | `SFC(0x3496)` + `jl_crc16` | `app_area_head` 及子文件头（含 `app.bin`、`cfg_tool.bin`、`VM`、`BTIF` 指针） | 仅更新 CRC |
| `0x002120`–`0x060E75` | `SFC(0x3496)` | `app.bin`（XIP 基址 `0x01E00120`，388,438 字节） | **主程序补丁目标** |
| `0x060E76`–`0x061215` | `SFC(0x3496)` | `cfg_tool.bin`（含 `CFG_AUDIO_ID`、蓝牙名 `OSK216`） | 保持原厂 |
| `0x061216`–`0x068665` | `SFC(0x3496)` | `tone/` 提示音 MP3 资源（9 首 + `index.idx`） | 保持原厂 |
| `0x068700`–`0x07FFFF` | RawFlash | `VM.bin`、`BTIF.bin`、`key_mac.bin` | 保持原厂 |

XIP 地址与 Flash 偏移换算关系（已由跳转表与符号引用校验）：
`flash_offset = 0x002120 + (vaddr - 0x01E00120)`

---

## 2. 固件中的双级串联音量模型

反汇编 `app.bin` 确认固件内部存在**两级互相串联、各自独立的音量控制**：

1. **第一级：OS（UAC）数字混音缩放（`0..31` 档）**
   - 函数 `0x01E41744(vol_0_31)` 通过 `0x01E2B23E` 控制数字音量模块（句柄位于 `app_var+480`，查表 `0x01E489B0`：32 项 `0..16384`，在 `audio_init` @ `0x01E39772` 初始化为 `31 = 16384` 即 `0 dB` 直通）。
2. **第二级：物理旋钮硬件 DAC 总音量（`0..30` 档）**
   - 2ms 定时器回调 `0x01E4146C`（在 `0x01E3A094` 注册）采样 ADC 通道 5，经双卡尔曼滤波平滑并在约 0.5–1 秒内收敛，更新全局实时旋钮音量 **`b[0x15F94]`**。
   - 变化超过去抖阈值（5 次采样）时发送按键事件 `174`，由 `0x01E3BCA6` 写入 `music_volume`（`b[0x15FC0 + 0x3E8]`）并调用 `app_audio_set_volume(1, vol)`（`0x01E39540`）设置硬件 DAC。

---

## 3. 两个 Bug 的精确根因

### 3.1 提示音音量过大且不随物理旋钮（以及为何修改 `cfg_tool.bin` 无效）

- 原先尝试修改 `cfg_tool.bin` 中的 `CFG_AUDIO_ID`（`default_vol` / `tone_vol`）均未生效。
- 反汇编证明：`app.bin` 在提示音通道 `WTONE`（`state == 3`）中完全忽略配置表，直接硬编码为 **`15`**：
  - `app_audio_set_volume`（`0x01E39540`）的 `tbb [r4]` 分支 `case 3` 跳转到 `0x01E3958A`，写死 `r5 = 15`。
  - `app_audio_get_volume`（`0x01E3961E`）的 `tbb [r3]` 分支 `case 3` 跳转到 `0x01E39658`，写死 `r0 = 15`。
  - 提示音状态切换入口 `0x01E42CC2` 写死 `r1 = 15`，且 `0x01E3B7DE` / `0x01E3B828` 等也写死 `15`。
- 此外，开机提示音 `power_on` 在 `0x01E3F5FA` 触发，而主逻辑直到播完提示音回调 `0x01E3F632` 才把 `b[0x15F94]` 同步给 `music_volume`。不过开机播音前已有 1000ms 等待，此时 `b[0x15F94]` 的 ADC 滤波已收敛到真实旋钮位置。

### 3.2 PC 模式开机音量未校准（需手动拨动系统滑块才正常）

1. 原厂 USB UAC 1.0 扬声器 Feature Unit（ID=2，`0x01E49D58`）声明为 `0a 24 06 02 01 01 01 02 02 00`，即 `bmaControls = {0x01 (Mute), 0x02 (L Vol), 0x02 (R Vol)}`。
2. Windows `usbaudio.sys` 检测到设备具备硬件音量能力（CoreAudio `HwMask = 0x3`，`Range = [-28.375, -0.941] dB`），因此不再在 PC 端对 PCM 做音量衰减，完全依赖 USB `SET_CUR` 请求控制音箱内部的 `audio_digital_vol`。
3. 然而在音箱端 `uac_init`（`0x01E3A584`）每次初始化 USB 时，会按**物理旋钮百分比**（`music_volume * 100 / 30`）查表 `0x01E48354` 并写入 `CUR_L` / `CUR_R` / `DEF`。Windows 重连或开机启用时若未重新下发 `SET_CUR`，音箱内部第一级混音器就会沿用这个由物理旋钮算出来的错误初值；直到用户手动拖动一下电脑音量滑块触发 `SET_CUR`，音箱才被“校准”。

---

## 4. 修复迭代与关键发现

### `bmaControls` 全零与 Windows 端点缓存问题
- 当尝试将 Feature Unit ID=2 的 `bmaControls` 全设为 `00 00 00` 时，Windows `usbaudio.sys` 因无法在 `OT_3 -> FU_2` 路径上建立有效控制节点，导致系统直接丢弃渲染端点（`扬声器 (OSK216)` 变为 `Unknown`，麦克风仍 `OK`）。
- 改为 **Mute-only（仅保留硬件静音位）**：`bmaControls = {0x01, 0x00, 0x00}` 后，`DeviceTopology` 已显示无硬件音量节点（`扬声器 -> DAC -> 静音 -> 采样频率转换器`）；但 Windows 对已见过的 `VID_4C4A&PID_4155` `bcdDevice=0x0100` 缓存了旧的 `HwMask = 0x3` 与 `[-28.375, -0.941]` 元数据。
- 将 USB Device Descriptor 的 `bcdDevice` 从 `0x0100` 递增到 `0x0101`（`0x01E49EC0`）后，Windows 为新修订号重建音频端点，实测切换为：
  - `HwMask = 0x2`（仅硬件静音，音量由 Windows CoreAudio 32-bit 浮点软件混音控制）
  - `Range = [-96.00, 0.00] dB`

---

## 5. 最终 6 处原子补丁汇总

| 序号 | 虚拟地址 (XIP) | Flash 偏移 | 原字节 | 新字节 | 作用 |
| :--- | :--- | :--- | :--- | :--- | :--- |
| 1A | `0x01E39559` | `0x03B559` | `1a` | `03` | `app_audio_set_volume` `tbb[3]` 复用 `MUSIC` DAC 映射与 `0` 档静音 |
| 1B | `0x01E39658` | `0x03B658` | `42 e0 ea 03 40 2f d8 ee 11 02` | `c0 ff 94 5f 01 00 54 ee 00 00` | `app_audio_get_volume` `WTONE` 改为直读旋钮 `r0 = b[0x15f94] (s)` |
| 1C | `0x01E42CC2` | `0x044CC2` | `41 2f` | `41 3e` | 提示音状态切换 `max_vol[WTONE]` 上限 `15 -> 30` |
| 2A | `0x01E49D58` | `0x04BD58` | `0a 24 06 02 01 01 01 02 02 00` | `0a 24 06 02 01 01 01 00 00 00` | UAC Feature Unit ID=2 改为 Mute-only，交出软件音量控制 |
| 2B | `0x01E3A584` | `0x03C584` | `40 21 bf ea 4a f8 e0 e1` | `c0 ff 0f ff 00 00 04 8a` | `uac_init` 固定 `CUR_L/R/DEF = 0xFF0F`（数字混音 `31/31 = 0 dB` 直通） |
| 2C | `0x01E49EC0` | `0x04BEC0` | `00 01` | `01 01` | USB `bcdDevice` `0x0100 -> 0x0101` 刷新 Windows 端点缓存 |

（同时重算 `app.bin` JLFS 头 `0x002020` 与 `app_area_head` JLFS 头 `0x002000` 的 `data_crc` 和 `head_crc`。）
