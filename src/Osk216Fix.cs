using System;
using System.Collections.Generic;
using System.IO;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using Microsoft.Win32.SafeHandles;

namespace Osk216Fix
{
    internal static class JlCrypto
    {
        // GB2312 bytes of the magic string used by JieLi CrcDecode cipher ("孟黎我爱你，玉林")
        private static readonly byte[] MengLiMagic = new byte[] {
            0xC3, 0xCF, 0xC0, 0xE8, 0xCE, 0xD2, 0xB0, 0xAE,
            0xC4, 0xE3, 0xA3, 0xAC, 0xD3, 0xF1, 0xC1, 0xD6
        };

        public static ushort JlCrc16(byte[] data, int off, int len, ushort crc)
        {
            for (int i = 0; i < len; i++)
            {
                crc ^= (ushort)(data[off + i] << 8);
                for (int b = 0; b < 8; b++)
                {
                    if ((crc & 0x8000) != 0)
                        crc = (ushort)((crc << 1) ^ 0x1021);
                    else
                        crc = (ushort)(crc << 1);
                }
            }
            return crc;
        }

        public static ushort JlCrc16(byte[] data)
        {
            return JlCrc16(data, 0, data.Length, 0);
        }

        public static ushort JlEncCipher(byte[] buf, int off, int size, ushort key)
        {
            for (int i = 0; i < size; i++)
            {
                buf[off + i] ^= (byte)(key & 0xFF);
                key = (ushort)(((key << 1) ^ ((key & 0x8000) != 0 ? 0x1021 : 0)) & 0xFFFF);
            }
            return key;
        }

        public static void JlSfcCipher(byte[] buf, int off, int size, int baseOff, ushort key)
        {
            const int blockSize = 32;
            for (int i = 0; i < size; i += blockSize)
            {
                int n = Math.Min(size - i, blockSize);
                ushort blkKey = (ushort)(key ^ ((off + i - baseOff) >> 2));
                JlEncCipher(buf, off + i, n, blkKey);
            }
        }

        public static void JlCrcCipher(byte[] buf, int off, int size, uint key)
        {
            byte[] init = new byte[] {
                (byte)((key >> 16) & 0xFF),
                (byte)((key >> 24) & 0xFF)
            };
            ushort crc = JlCrc16(init, 0, 2, (ushort)(key & 0xFFFF));
            byte[] single = new byte[1];
            for (int i = 0; i < size; i++)
            {
                single[0] = MengLiMagic[i % MengLiMagic.Length];
                crc = JlCrc16(single, 0, 1, crc);
                buf[off + i] ^= (byte)(crc & 0xFF);
            }
        }
    }

    internal sealed class ScsiException : IOException
    {
        public ScsiException(string message) : base(message) { }
    }

    internal sealed class ScsiDev : IDisposable
    {
        private const uint FILE_READ_DATA = 1;
        private const uint FILE_WRITE_DATA = 2;
        private const uint FILE_SHARE_READ = 1;
        private const uint FILE_SHARE_WRITE = 2;
        private const uint OPEN_EXISTING = 3;
        private const uint IOCTL_SCSI_PASS_THROUGH_DIRECT = 0x4D014;

        private const byte SCSI_IOCTL_DATA_OUT = 0;
        private const byte SCSI_IOCTL_DATA_IN = 1;
        private const byte SCSI_IOCTL_DATA_UNSPECIFIED = 2;

        [StructLayout(LayoutKind.Sequential)]
        private struct SCSI_PASS_THROUGH_DIRECT
        {
            public ushort Length;
            public byte ScsiStatus;
            public byte PathId;
            public byte TargetId;
            public byte Lun;
            public byte CdbLength;
            public byte SenseInfoLength;
            public byte DataIn;
            public uint DataTransferLength;
            public uint TimeOutValue;
            public IntPtr DataBuffer;
            public uint SenseInfoOffset;
            [MarshalAs(UnmanagedType.ByValArray, SizeConst = 16)]
            public byte[] Cdb;
        }

        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        private static extern SafeFileHandle CreateFileW(
            string lpFileName,
            uint dwDesiredAccess,
            uint dwShareMode,
            IntPtr lpSecurityAttributes,
            uint dwCreationDisposition,
            uint dwFlagsAndAttributes,
            IntPtr hTemplateFile);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool DeviceIoControl(
            SafeFileHandle hDevice,
            uint dwIoControlCode,
            IntPtr lpInBuffer,
            uint nInBufferSize,
            IntPtr lpOutBuffer,
            uint nOutBufferSize,
            out uint lpBytesReturned,
            IntPtr lpOverlapped);

        private SafeFileHandle _handle;

        public ScsiDev(string path)
        {
            _handle = CreateFileW(
                path,
                FILE_READ_DATA | FILE_WRITE_DATA,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                IntPtr.Zero,
                OPEN_EXISTING,
                0,
                IntPtr.Zero);
            if (_handle.IsInvalid)
            {
                int err = Marshal.GetLastWin32Error();
                _handle.Dispose();
                _handle = null;
                throw new IOException(string.Format("Failed to open {0} (Win32 error {1})", path, err));
            }
        }

        public void Execute(byte[] cdb, byte[] dataOut, byte[] dataIn)
        {
            if (_handle == null || _handle.IsClosed)
                throw new ObjectDisposedException("ScsiDev");
            if (dataOut != null && dataIn != null)
                throw new NotSupportedException("Indirect I/O is not supported");

            SCSI_PASS_THROUGH_DIRECT sptd = new SCSI_PASS_THROUGH_DIRECT();
            sptd.Length = (ushort)Marshal.SizeOf(typeof(SCSI_PASS_THROUGH_DIRECT));
            sptd.PathId = 0;
            sptd.TargetId = 1;
            sptd.Lun = 0;
            sptd.CdbLength = (byte)cdb.Length;
            sptd.SenseInfoLength = 0;
            sptd.TimeOutValue = 5;
            sptd.SenseInfoOffset = 0;
            sptd.Cdb = new byte[16];
            Array.Copy(cdb, 0, sptd.Cdb, 0, Math.Min(cdb.Length, 16));

            IntPtr dataPtr = IntPtr.Zero;
            IntPtr sptdPtr = IntPtr.Zero;
            try
            {
                if (dataOut != null)
                {
                    sptd.DataIn = SCSI_IOCTL_DATA_OUT;
                    sptd.DataTransferLength = (uint)dataOut.Length;
                    dataPtr = Marshal.AllocHGlobal(dataOut.Length);
                    Marshal.Copy(dataOut, 0, dataPtr, dataOut.Length);
                    sptd.DataBuffer = dataPtr;
                }
                else if (dataIn != null)
                {
                    sptd.DataIn = SCSI_IOCTL_DATA_IN;
                    sptd.DataTransferLength = (uint)dataIn.Length;
                    dataPtr = Marshal.AllocHGlobal(dataIn.Length);
                    for (int i = 0; i < dataIn.Length; i++)
                        Marshal.WriteByte(dataPtr, i, 0);
                    sptd.DataBuffer = dataPtr;
                }
                else
                {
                    sptd.DataIn = SCSI_IOCTL_DATA_UNSPECIFIED;
                    sptd.DataTransferLength = 0;
                    sptd.DataBuffer = IntPtr.Zero;
                }

                int structSize = Marshal.SizeOf(typeof(SCSI_PASS_THROUGH_DIRECT));
                sptdPtr = Marshal.AllocHGlobal(structSize);
                Marshal.StructureToPtr(sptd, sptdPtr, false);

                uint bytesReturned;
                bool ok = DeviceIoControl(
                    _handle,
                    IOCTL_SCSI_PASS_THROUGH_DIRECT,
                    sptdPtr,
                    (uint)structSize,
                    sptdPtr,
                    (uint)structSize,
                    out bytesReturned,
                    IntPtr.Zero);

                if (!ok)
                {
                    int err = Marshal.GetLastWin32Error();
                    throw new ScsiException(string.Format("SCSI transfer failed (Win32 error {0})", err));
                }

                if (dataIn != null)
                {
                    SCSI_PASS_THROUGH_DIRECT outSptd = (SCSI_PASS_THROUGH_DIRECT)Marshal.PtrToStructure(
                        sptdPtr, typeof(SCSI_PASS_THROUGH_DIRECT));
                    int inLen = Math.Min((int)outSptd.DataTransferLength, dataIn.Length);
                    Marshal.Copy(dataPtr, dataIn, 0, inLen);
                }
            }
            finally
            {
                if (dataPtr != IntPtr.Zero) Marshal.FreeHGlobal(dataPtr);
                if (sptdPtr != IntPtr.Zero) Marshal.FreeHGlobal(sptdPtr);
            }
        }

        public string[] Inquiry()
        {
            byte[] cdb = new byte[] { 0x12, 0x00, 0x00, 0x00, 36, 0x00 };
            byte[] data = new byte[36];
            Execute(cdb, null, data);
            string vendor = Encoding.ASCII.GetString(data, 8, 8).Trim();
            string product = Encoding.ASCII.GetString(data, 16, 16).Trim();
            string rev = Encoding.ASCII.GetString(data, 32, 4).Trim();
            return new string[] { vendor, product, rev };
        }

        public void Dispose()
        {
            if (_handle != null)
            {
                _handle.Dispose();
                _handle = null;
            }
        }
    }

    internal sealed class JlDeviceInfo
    {
        public string Path;
        public string Vendor;
        public string Product;
        public string Revision;

        public string DisplayName
        {
            get { return string.Format("{0} {1} ({2}) at {3}", Vendor, Product, Revision, Path); }
        }
    }

    internal struct OnlineDeviceInfo
    {
        public byte Type;
        public uint Id;
    }

    internal sealed class JlProtocol : IDisposable
    {
        private const uint LOADER_ADDR = 0x12000;
        private const ushort LOADER_ARG = 0x0001; // SPI NOR, default clkdiv, 3-wire SPI
        private const int LOADER_CHUNK = 512;

        private ScsiDev _dev;

        private JlProtocol(ScsiDev dev)
        {
            _dev = dev;
        }

        public static List<JlDeviceInfo> FindDevices()
        {
            List<JlDeviceInfo> list = new List<JlDeviceInfo>();
            for (int i = 0; i < 128; i++)
            {
                string path = string.Format(@"\\.\HardDiskVolume{0}", i);
                try
                {
                    using (ScsiDev dev = new ScsiDev(path))
                    {
                        string[] inq = dev.Inquiry();
                        if (inq[1].StartsWith("UBOOT") || inq[1].StartsWith("UDISK") || inq[1].StartsWith("DEVICE"))
                        {
                            JlDeviceInfo info = new JlDeviceInfo();
                            info.Path = path;
                            info.Vendor = inq[0];
                            info.Product = inq[1];
                            info.Revision = inq[2];
                            list.Add(info);
                        }
                    }
                }
                catch
                {
                    // Skip non-existent or locked volumes
                }
            }
            return list;
        }

        public static JlProtocol ConnectBr25()
        {
            List<JlDeviceInfo> devs = FindDevices();
            List<JlDeviceInfo> ubootDevs = FilterByProduct(devs, "UBOOT");

            if (ubootDevs.Count == 0)
            {
                List<JlDeviceInfo> udiskDevs = FilterByProduct(devs, "UDISK");
                if (udiskDevs.Count == 0)
                    throw new InvalidOperationException("未检测到 OSK216 (BR25 UDISK/UBOOT) 设备。请确认 USB 已连接且音箱已开机。");

                string udiskPath = udiskDevs[0].Path;
                Console.WriteLine("检测到 {0}，正在通过 0xFC0A 切入 UBOOT 模式...", udiskDevs[0].DisplayName);
                try
                {
                    using (ScsiDev sdev = new ScsiDev(udiskPath))
                    {
                        CmdExecRaw(sdev, 0xFC0A, new byte[0]);
                    }
                }
                catch
                {
                    // Expected reset exception during UDISK -> UBOOT transition
                }

                DateTime deadline = DateTime.UtcNow.AddSeconds(10.0);
                while (DateTime.UtcNow < deadline)
                {
                    Thread.Sleep(300);
                    devs = FindDevices();
                    ubootDevs = FilterByProduct(devs, "UBOOT");
                    if (ubootDevs.Count > 0)
                        break;
                }
                if (ubootDevs.Count == 0)
                    throw new TimeoutException("等待 BR25 UBOOT 设备超时。");

                Thread.Sleep(500);
            }

            string targetPath = ubootDevs[0].Path;
            Console.WriteLine("连接调试通道: {0}", ubootDevs[0].DisplayName);

            ScsiDev mscDev = null;
            DateTime openDeadline = DateTime.UtcNow.AddSeconds(8.0);
            while (DateTime.UtcNow < openDeadline)
            {
                try
                {
                    mscDev = new ScsiDev(targetPath);
                    string[] inq = mscDev.Inquiry();
                    if (!inq[0].Equals("BR25", StringComparison.OrdinalIgnoreCase))
                    {
                        mscDev.Dispose();
                        throw new InvalidOperationException("不支持的芯片型号: " + inq[0]);
                    }

                    if (inq[1] == "UBOOT1.00")
                    {
                        byte[] loaderBlob = LoadBr25LoaderBlob();
                        Console.WriteLine("正在上传 br25loader.bin ({0} 字节) 到 0x{1:X}...", loaderBlob.Length, LOADER_ADDR);
                        uint addr = LOADER_ADDR;
                        for (int off = 0; off < loaderBlob.Length; off += LOADER_CHUNK)
                        {
                            int n = Math.Min(LOADER_CHUNK, loaderBlob.Length - off);
                            byte[] chunk = new byte[n];
                            Array.Copy(loaderBlob, off, chunk, 0, n);
                            UbootMemWrite(mscDev, addr, chunk);
                            addr += (uint)n;
                        }
                        UbootMemJump(mscDev, LOADER_ADDR, LOADER_ARG);
                        Console.WriteLine("BR25 Loader 已就绪。");
                    }

                    return new JlProtocol(mscDev);
                }
                catch (ScsiException)
                {
                    if (mscDev != null) { mscDev.Dispose(); mscDev = null; }
                    Thread.Sleep(400);
                }
                catch (IOException)
                {
                    if (mscDev != null) { mscDev.Dispose(); mscDev = null; }
                    Thread.Sleep(400);
                }
            }

            throw new TimeoutException("打开 BR25 UBOOT 设备超时: " + targetPath);
        }

        private static List<JlDeviceInfo> FilterByProduct(List<JlDeviceInfo> list, string prefix)
        {
            List<JlDeviceInfo> outList = new List<JlDeviceInfo>();
            for (int i = 0; i < list.Count; i++)
            {
                if (list[i].Product.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
                    outList.Add(list[i]);
            }
            return outList;
        }

        private static byte[] LoadBr25LoaderBlob()
        {
            Assembly asm = Assembly.GetExecutingAssembly();
            using (Stream s = asm.GetManifestResourceStream("br25loader.bin"))
            {
                if (s != null)
                {
                    byte[] data = new byte[s.Length];
                    int read = 0;
                    while (read < data.Length)
                    {
                        int r = s.Read(data, read, data.Length - read);
                        if (r <= 0) break;
                        read += r;
                    }
                    return data;
                }
            }

            string exeDir = Path.GetDirectoryName(asm.Location);
            string[] candidates = new string[] {
                Path.Combine(exeDir, "data", "br25loader.bin"),
                Path.Combine(exeDir, "..", "data", "br25loader.bin"),
                Path.Combine(Environment.CurrentDirectory, "data", "br25loader.bin")
            };
            for (int i = 0; i < candidates.Length; i++)
            {
                string full = Path.GetFullPath(candidates[i]);
                if (File.Exists(full))
                    return File.ReadAllBytes(full);
            }

            throw new FileNotFoundException("未找到 br25loader.bin（既未内嵌资源，也不在 data\\br25loader.bin）。");
        }

        private static byte[] PrepareCdb(ushort cmd, byte[] args)
        {
            byte[] cdb = new byte[16];
            for (int i = 0; i < 16; i++) cdb[i] = 0xFF;
            cdb[0] = (byte)(cmd >> 8);
            cdb[1] = (byte)(cmd & 0xFF);
            if (args != null && args.Length > 0)
                Array.Copy(args, 0, cdb, 2, Math.Min(args.Length, 14));
            return cdb;
        }

        private static byte[] CmdExecRaw(ScsiDev dev, ushort cmd, byte[] args)
        {
            byte[] resp = new byte[16];
            dev.Execute(PrepareCdb(cmd, args), null, resp);
            ushort rcmd = (ushort)((resp[0] << 8) | resp[1]);
            if (rcmd != cmd)
                throw new InvalidDataException(string.Format("命令回执不匹配: 发送 0x{0:X4}, 收到 0x{1:X4}", cmd, rcmd));
            byte[] payload = new byte[14];
            Array.Copy(resp, 2, payload, 0, 14);
            return payload;
        }

        private static void WriteU32BE(byte[] buf, int off, uint val)
        {
            buf[off + 0] = (byte)((val >> 24) & 0xFF);
            buf[off + 1] = (byte)((val >> 16) & 0xFF);
            buf[off + 2] = (byte)((val >> 8) & 0xFF);
            buf[off + 3] = (byte)(val & 0xFF);
        }

        private static void WriteU16BE(byte[] buf, int off, ushort val)
        {
            buf[off + 0] = (byte)((val >> 8) & 0xFF);
            buf[off + 1] = (byte)(val & 0xFF);
        }

        private static void WriteU16LE(byte[] buf, int off, ushort val)
        {
            buf[off + 0] = (byte)(val & 0xFF);
            buf[off + 1] = (byte)((val >> 8) & 0xFF);
        }

        private static void UbootMemWrite(ScsiDev dev, uint addr, byte[] data)
        {
            byte[] args = new byte[9];
            WriteU32BE(args, 0, addr);
            WriteU16BE(args, 4, (ushort)data.Length);
            args[6] = 0x00;
            WriteU16LE(args, 7, JlCrypto.JlCrc16(data));
            dev.Execute(PrepareCdb(0xFB06, args), data, null);
        }

        private static void UbootMemJump(ScsiDev dev, uint addr, ushort arg)
        {
            byte[] args = new byte[6];
            WriteU32BE(args, 0, addr);
            WriteU16BE(args, 4, arg);
            CmdExecRaw(dev, 0xFB08, args);
        }

        public ushort ReadChipKey()
        {
            byte[] args = new byte[4];
            WriteU32BE(args, 0, 0x00AC6900);
            byte[] resp = CmdExecRaw(_dev, 0xFC09, args);
            byte[] tmp = new byte[] { resp[5], resp[4] };
            JlCrypto.JlCrcCipher(tmp, 0, 2, 0xFFFFFFFF);
            return (ushort)(tmp[0] | (tmp[1] << 8));
        }

        public OnlineDeviceInfo GetOnlineDevice()
        {
            byte[] resp = CmdExecRaw(_dev, 0xFC0A, new byte[0]);
            OnlineDeviceInfo info = new OnlineDeviceInfo();
            info.Type = resp[0];
            info.Id = (uint)(resp[2] | (resp[3] << 8) | (resp[4] << 16) | (resp[5] << 24));
            return info;
        }

        public int GetUsbBufferSize()
        {
            try
            {
                byte[] resp = CmdExecRaw(_dev, 0xFC14, new byte[0]);
                int sz = (resp[0] << 24) | (resp[1] << 16) | (resp[2] << 8) | resp[3];
                return sz > 0 ? sz : 512;
            }
            catch
            {
                return 512;
            }
        }

        public byte[] FlashRead(uint addr, int len)
        {
            byte[] args = new byte[6];
            WriteU32BE(args, 0, addr);
            WriteU16BE(args, 4, (ushort)len);
            byte[] data = new byte[len];
            _dev.Execute(PrepareCdb(0xFD05, args), null, data);
            return data;
        }

        public void FlashEraseSector(uint addr)
        {
            byte[] args = new byte[4];
            WriteU32BE(args, 0, addr);
            CmdExecRaw(_dev, 0xFB01, args);
        }

        public void FlashWrite(uint addr, byte[] data)
        {
            byte[] args = new byte[9];
            WriteU32BE(args, 0, addr);
            WriteU16BE(args, 4, (ushort)data.Length);
            args[6] = 0x00;
            WriteU16LE(args, 7, JlCrypto.JlCrc16(data));
            _dev.Execute(PrepareCdb(0xFB04, args), data, null);
        }

        public void RunApp(uint arg)
        {
            byte[] args = new byte[4];
            WriteU32BE(args, 0, arg);
            CmdExecRaw(_dev, 0xFC0C, args);
        }

        public void Dispose()
        {
            if (_dev != null)
            {
                _dev.Dispose();
                _dev = null;
            }
        }
    }

    internal static class FirmwarePatcher
    {
        public const int FLASH_SIZE = 524288;
        public const int SECTOR_SIZE = 4096;
        public const ushort EXPECTED_CHIP_KEY = 0x3496;
        public const byte EXPECTED_DEV_TYPE = 0x03;
        public const uint EXPECTED_FLASH_ID = 0x00856013;

        private const int APP_BASE = 0x002000;
        private const int SFC_END = 0x068700;
        private const uint XIP_BASE = 0x01E00120;

        public static readonly uint[] PROTECTED_DEFAULT_SECTORS = new uint[] {
            0x002000, 0x03B000, 0x03C000, 0x044000, 0x04B000, 0x060000
        };

        private struct JlfsEntry
        {
            public int HdrOff;
            public bool HcrcOk;
            public ushort DataCrc;
            public uint Offset;
            public uint Size;
            public byte Flags;
            public ushort Index;
            public string Name;
            public int DataOffset;
            public int DataSize;
        }

        private struct BinaryPatch
        {
            public string Label;
            public uint Vaddr;
            public byte[] Expected;
            public byte[] Replacement;

            public BinaryPatch(string label, uint vaddr, byte[] expected, byte[] replacement)
            {
                Label = label;
                Vaddr = vaddr;
                Expected = expected;
                Replacement = replacement;
            }
        }

        private static ushort ReadU16LE(byte[] buf, int off)
        {
            return (ushort)(buf[off] | (buf[off + 1] << 8));
        }

        private static uint ReadU32LE(byte[] buf, int off)
        {
            return (uint)(buf[off] | (buf[off + 1] << 8) | (buf[off + 2] << 16) | (buf[off + 3] << 24));
        }

        private static void WriteU16LE(byte[] buf, int off, ushort val)
        {
            buf[off] = (byte)(val & 0xFF);
            buf[off + 1] = (byte)((val >> 8) & 0xFF);
        }

        private static JlfsEntry ReadJlfsEntry(byte[] buf, int off, int baseOff, bool afterHdr)
        {
            ushort hcrc = ReadU16LE(buf, off);
            bool hcrcOk = (JlCrypto.JlCrc16(buf, off + 2, 30, 0) == hcrc);
            ushort edcrc = ReadU16LE(buf, off + 2);
            uint eoff = ReadU32LE(buf, off + 4);
            uint esize = ReadU32LE(buf, off + 8);
            byte eflags = buf[off + 12];
            ushort eindex = ReadU16LE(buf, off + 14);

            int nameLen = 0;
            while (nameLen < 16 && buf[off + 16 + nameLen] != 0)
                nameLen++;
            string name = Encoding.ASCII.GetString(buf, off + 16, nameLen);

            JlfsEntry ent = new JlfsEntry();
            ent.HdrOff = off;
            ent.HcrcOk = hcrcOk;
            ent.DataCrc = edcrc;
            ent.Offset = eoff;
            ent.Size = esize;
            ent.Flags = eflags;
            ent.Index = eindex;
            ent.Name = name;
            if (afterHdr)
            {
                ent.DataOffset = off + 32;
                ent.DataSize = (off + (int)esize) - ent.DataOffset;
            }
            else
            {
                ent.DataOffset = baseOff + (int)eoff;
                ent.DataSize = (int)esize;
            }
            return ent;
        }

        public static List<string> VerifyAllJlfs(byte[] rawImg)
        {
            if (rawImg.Length != FLASH_SIZE)
                throw new InvalidDataException(string.Format("固件大小必须为 524288 字节，实际为 {0}", rawImg.Length));

            byte[] fw = new byte[rawImg.Length];
            Array.Copy(rawImg, fw, rawImg.Length);

            int off = 0x1020;
            int appBase = -1;
            List<string> verified = new List<string>();

            while (true)
            {
                JlCrypto.JlEncCipher(fw, off, 32, 0xFFFF);
                JlfsEntry ent = ReadJlfsEntry(fw, off, 0x1000, false);
                if (!ent.HcrcOk)
                    throw new InvalidDataException(string.Format("Top JLFS 头 CRC 校验失败 @0x{0:X}", off));

                if (ent.Name == "uboot.boot")
                {
                    int ubBase = ent.DataOffset;
                    int bcount = 1;
                    int idx = 0;
                    while (idx < bcount)
                    {
                        int hoff = ubBase + idx * 16;
                        JlCrypto.JlEncCipher(fw, hoff, 16, 0xFFFF);
                        ushort bhcrc = ReadU16LE(fw, hoff + 14);
                        if (JlCrypto.JlCrc16(fw, hoff, 14, 0) != bhcrc)
                            throw new InvalidDataException(string.Format("uboot bank {0} CRC 校验失败", idx));
                        ushort bid = ReadU16LE(fw, hoff + 0);
                        ushort bsz = ReadU16LE(fw, hoff + 2);
                        uint boff = ReadU32LE(fw, hoff + 8);
                        if (idx == 0) bcount = bid;
                        JlCrypto.JlEncCipher(fw, ubBase + (int)boff, bsz, 0xFFFF);
                        idx++;
                    }
                    if (JlCrypto.JlCrc16(fw, ent.DataOffset, ent.DataSize, 0) != ent.DataCrc)
                        throw new InvalidDataException("uboot.boot 数据 CRC 校验失败");
                    verified.Add("top:uboot.boot");
                }
                else if (ent.Flags == 0x81 && ent.Name == "app_dir_head")
                {
                    appBase = ent.DataOffset;
                }
                else if ((ent.Flags & 0x10) == 0)
                {
                    if (JlCrypto.JlCrc16(fw, ent.DataOffset, ent.DataSize, 0) != ent.DataCrc)
                        throw new InvalidDataException(string.Format("{0} 数据 CRC 校验失败", ent.Name));
                    verified.Add("top:" + ent.Name);
                }

                if (ent.Index != 0) break;
                off += 32;
            }

            if (appBase != APP_BASE)
                throw new InvalidDataException(string.Format("非预期的 app_base: 0x{0:X}", appBase));

            JlCrypto.JlSfcCipher(fw, APP_BASE, SFC_END - APP_BASE, APP_BASE, EXPECTED_CHIP_KEY);
            int cur = APP_BASE;
            while (true)
            {
                JlfsEntry ent = ReadJlfsEntry(fw, cur, APP_BASE, true);
                if (!ent.HcrcOk)
                    throw new InvalidDataException(string.Format("SFC JLFS 头 CRC 校验失败 @0x{0:X}", cur));

                if (ent.Name == "app_area_head")
                {
                    if (JlCrypto.JlCrc16(fw, ent.DataOffset, ent.DataSize, 0) != ent.DataCrc)
                        throw new InvalidDataException("app_area_head 数据 CRC 校验失败");
                    verified.Add("sfc:app_area_head");

                    int sub = ent.HdrOff + 32;
                    while (true)
                    {
                        JlfsEntry aent = ReadJlfsEntry(fw, sub, ent.HdrOff, false);
                        if (!aent.HcrcOk)
                            throw new InvalidDataException(string.Format("app 子项头 CRC 校验失败 @0x{0:X}", sub));
                        if ((aent.Flags & 0x10) == 0)
                        {
                            if (JlCrypto.JlCrc16(fw, aent.DataOffset, aent.DataSize, 0) != aent.DataCrc)
                                throw new InvalidDataException(string.Format("{0} 数据 CRC 校验失败", aent.Name));
                            verified.Add("app:" + aent.Name);
                        }
                        if (aent.Index != 0) break;
                        sub += 32;
                    }
                }
                else if (ent.Flags == 0x83)
                {
                    if (JlCrypto.JlCrc16(fw, ent.DataOffset, ent.DataSize, 0) != ent.DataCrc)
                        throw new InvalidDataException(string.Format("{0}/ 数据 CRC 校验失败", ent.Name));
                    verified.Add("sfc:" + ent.Name + "/");

                    int sub = ent.HdrOff + 32;
                    while (true)
                    {
                        JlfsEntry tent = ReadJlfsEntry(fw, sub, ent.HdrOff, false);
                        if (!tent.HcrcOk)
                            throw new InvalidDataException(string.Format("目录 {0} 子项头 CRC 校验失败 @0x{1:X}", ent.Name, sub));
                        if (JlCrypto.JlCrc16(fw, tent.DataOffset, tent.DataSize, 0) != tent.DataCrc)
                            throw new InvalidDataException(string.Format("{0}/{1} 数据 CRC 校验失败", ent.Name, tent.Name));
                        verified.Add(string.Format("dir:{0}:{1}", ent.Name, tent.Name));
                        if (tent.Index != 0) break;
                        sub += 32;
                    }
                }
                else
                {
                    if (JlCrypto.JlCrc16(fw, ent.DataOffset, ent.DataSize, 0) != ent.DataCrc)
                        throw new InvalidDataException(string.Format("{0} 数据 CRC 校验失败", ent.Name));
                    verified.Add("sfc:" + ent.Name);
                }

                if (ent.Index != 0) break;
                cur += (int)ent.Size;
            }

            return verified;
        }

        public static List<uint> PatchImage(string inPath, string outPath)
        {
            byte[] raw = File.ReadAllBytes(inPath);
            if (raw.Length != FLASH_SIZE)
                throw new InvalidDataException(string.Format("预期 512 KiB 固件镜像，实际为 {0} 字节", raw.Length));

            byte[] fw = new byte[raw.Length];
            Array.Copy(raw, fw, raw.Length);
            JlCrypto.JlSfcCipher(fw, APP_BASE, SFC_END - APP_BASE, APP_BASE, EXPECTED_CHIP_KEY);

            JlfsEntry areaEnt = ReadJlfsEntry(fw, APP_BASE, APP_BASE, true);
            if (!areaEnt.HcrcOk || areaEnt.Name != "app_area_head")
                throw new InvalidDataException("app_area_head 头校验失败");
            if (JlCrypto.JlCrc16(fw, areaEnt.DataOffset, areaEnt.DataSize, 0) != areaEnt.DataCrc)
                throw new InvalidDataException("原始 app_area_head CRC 校验失败");

            bool foundApp = false;
            JlfsEntry appEnt = new JlfsEntry();
            int sub = APP_BASE + 32;
            while (true)
            {
                JlfsEntry aent = ReadJlfsEntry(fw, sub, APP_BASE, false);
                if (!aent.HcrcOk)
                    throw new InvalidDataException(string.Format("子项头 CRC 校验失败 @0x{0:X}", sub));
                if (aent.Name == "app.bin")
                {
                    appEnt = aent;
                    foundApp = true;
                    break;
                }
                if (aent.Index != 0) break;
                sub += 32;
            }

            if (!foundApp)
                throw new InvalidDataException("未找到 app.bin 分区入口");
            if (appEnt.DataOffset != 0x2120 || appEnt.DataSize != 388438)
                throw new InvalidDataException(string.Format("app.bin 偏移/大小不匹配: 0x{0:X} / {1}", appEnt.DataOffset, appEnt.DataSize));
            if (JlCrypto.JlCrc16(fw, appEnt.DataOffset, appEnt.DataSize, 0) != appEnt.DataCrc)
                throw new InvalidDataException("原始 app.bin CRC 校验失败");

            BinaryPatch[] patches = new BinaryPatch[] {
                new BinaryPatch(
                    "Patch 1A: app_audio_set_volume tbb[3] WTONE->MUSIC",
                    0x01E39559,
                    new byte[] { 0x1A },
                    new byte[] { 0x03 }
                ),
                new BinaryPatch(
                    "Patch 1B: app_audio_get_volume WTONE reads knob b[0x15f94]",
                    0x01E39658,
                    new byte[] { 0x42, 0xE0, 0xEA, 0x03, 0x40, 0x2F, 0xD8, 0xEE, 0x11, 0x02 },
                    new byte[] { 0xC0, 0xFF, 0x94, 0x5F, 0x01, 0x00, 0x54, 0xEE, 0x00, 0x00 }
                ),
                new BinaryPatch(
                    "Patch 1C: tone switch max_vol[WTONE] 15->30",
                    0x01E42CC2,
                    new byte[] { 0x41, 0x2F },
                    new byte[] { 0x41, 0x3E }
                ),
                new BinaryPatch(
                    "Patch 2A: UAC Speaker Feature Unit ID=2 Mute-only (01 00 00)",
                    0x01E49D58,
                    new byte[] { 0x0A, 0x24, 0x06, 0x02, 0x01, 0x01, 0x01, 0x02, 0x02, 0x00 },
                    new byte[] { 0x0A, 0x24, 0x06, 0x02, 0x01, 0x01, 0x01, 0x00, 0x00, 0x00 }
                ),
                new BinaryPatch(
                    "Patch 2B: uac_init CUR_L/R/DEF = 0xFF0F (31/31 = 0 dB)",
                    0x01E3A584,
                    new byte[] { 0x40, 0x21, 0xBF, 0xEA, 0x4A, 0xF8, 0xE0, 0xE1 },
                    new byte[] { 0xC0, 0xFF, 0x0F, 0xFF, 0x00, 0x00, 0x04, 0x8A }
                ),
                new BinaryPatch(
                    "Patch 2C: USB Device Descriptor bcdDevice 0x0100 -> 0x0101",
                    0x01E49EC0,
                    new byte[] { 0x00, 0x01 },
                    new byte[] { 0x01, 0x01 }
                )
            };

            for (int i = 0; i < patches.Length; i++)
            {
                BinaryPatch p = patches[i];
                int foff = appEnt.DataOffset + (int)(p.Vaddr - XIP_BASE);
                for (int j = 0; j < p.Expected.Length; j++)
                {
                    if (fw[foff + j] != p.Expected[j])
                    {
                        throw new InvalidDataException(string.Format(
                            "{0} 原厂字节校验失败 @0x{1:X8} (flash 0x{2:X6}): 固件版本不一致或已打过补丁。",
                            p.Label, p.Vaddr, foff));
                    }
                }
                Array.Copy(p.Replacement, 0, fw, foff, p.Replacement.Length);
                Console.WriteLine("  [OK] {0} @ 0x{1:X8}", p.Label, p.Vaddr);
            }

            ushort newAppDataCrc = JlCrypto.JlCrc16(fw, appEnt.DataOffset, appEnt.DataSize, 0);
            WriteU16LE(fw, appEnt.HdrOff + 2, newAppDataCrc);
            ushort newAppHeadCrc = JlCrypto.JlCrc16(fw, appEnt.HdrOff + 2, 30, 0);
            WriteU16LE(fw, appEnt.HdrOff, newAppHeadCrc);

            ushort newAreaDataCrc = JlCrypto.JlCrc16(fw, APP_BASE + 32, (int)areaEnt.Size - 32, 0);
            WriteU16LE(fw, APP_BASE + 2, newAreaDataCrc);
            ushort newAreaHeadCrc = JlCrypto.JlCrc16(fw, APP_BASE + 2, 30, 0);
            WriteU16LE(fw, APP_BASE, newAreaHeadCrc);

            JlCrypto.JlSfcCipher(fw, APP_BASE, SFC_END - APP_BASE, APP_BASE, EXPECTED_CHIP_KEY);

            string outDir = Path.GetDirectoryName(Path.GetFullPath(outPath));
            if (!string.IsNullOrEmpty(outDir))
                Directory.CreateDirectory(outDir);
            File.WriteAllBytes(outPath, fw);

            byte[] readback = File.ReadAllBytes(outPath);
            for (int i = 0; i < 0x002000; i++)
            {
                if (readback[i] != raw[i])
                    throw new InvalidOperationException("内部校验失败：引导区被意外修改！");
            }
            for (int i = 0x060E76; i < FLASH_SIZE; i++)
            {
                if (readback[i] != raw[i])
                    throw new InvalidOperationException("内部校验失败：cfg_tool/tone/VM/BTIF 区域被意外修改！");
            }

            List<string> verified = VerifyAllJlfs(readback);
            Console.WriteLine("全部 {0} 个 JLFS 分区项 CRC 校验通过！", verified.Count);

            List<uint> diffSectors = new List<uint>();
            for (uint s = 0; s < FLASH_SIZE; s += SECTOR_SIZE)
            {
                bool same = true;
                for (int k = 0; k < SECTOR_SIZE; k++)
                {
                    if (readback[s + k] != raw[s + k]) { same = false; break; }
                }
                if (!same) diffSectors.Add(s);
            }

            Console.Write("改动扇区: ");
            for (int i = 0; i < diffSectors.Count; i++)
            {
                if (i > 0) Console.Write(", ");
                Console.Write("0x{0:X6}", diffSectors[i]);
            }
            Console.WriteLine();
            return diffSectors;
        }
    }

    internal static class WindowsAudioCheck
    {
        [ComImport, Guid("A95664D2-9614-4F35-A746-DE8DB63617E6"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
        private interface IMMDeviceEnumerator
        {
            int EnumAudioEndpoints(int dataFlow, int dwStateMask, out IMMDeviceCollection ppDevices);
            int GetDefaultAudioEndpoint(int dataFlow, int role, out IMMDevice ppEndpoint);
        }

        [ComImport, Guid("0BD7A1BE-7A1A-44DB-8397-CC5392387B5E"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
        private interface IMMDeviceCollection
        {
            int GetCount(out uint pcDevices);
            int Item(uint nDevice, out IMMDevice ppDevice);
        }

        [ComImport, Guid("D666063F-1587-4E43-81F1-B948E807363F"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
        private interface IMMDevice
        {
            int Activate(ref Guid iid, int dwClsCtx, IntPtr pActivationParams, [MarshalAs(UnmanagedType.IUnknown)] out object ppInterface);
            int OpenPropertyStore(int stgmAccess, out IPropertyStore ppProperties);
            int GetId([MarshalAs(UnmanagedType.LPWStr)] out string ppstrId);
        }

        [ComImport, Guid("886d8eeb-8cf2-4446-8d02-cdba1dbdcf99"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
        private interface IPropertyStore
        {
            int GetCount(out uint cProps);
            int GetAt(uint iProp, out PROPERTYKEY pkey);
            int GetValue(ref PROPERTYKEY key, out PROPVARIANT pv);
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct PROPERTYKEY
        {
            public Guid fmtid;
            public uint pid;
        }

        [StructLayout(LayoutKind.Explicit)]
        private struct PROPVARIANT
        {
            [FieldOffset(0)] public ushort vt;
            [FieldOffset(8)] public IntPtr ptr;
        }

        [ComImport, Guid("5CDF2C82-841E-4546-9722-0CF74078229A"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
        private interface IAudioEndpointVolume
        {
            int RegisterControlChangeNotify(IntPtr pNotify);
            int UnregisterControlChangeNotify(IntPtr pNotify);
            int GetChannelCount(out uint pnChannelCount);
            int SetMasterVolumeLevel(float fLevelDB, ref Guid pguidEventContext);
            int SetMasterVolumeLevelScalar(float fLevel, ref Guid pguidEventContext);
            int GetMasterVolumeLevel(out float pfLevelDB);
            int GetMasterVolumeLevelScalar(out float pfLevel);
            int SetChannelVolumeLevel(uint nChannel, float fLevelDB, ref Guid pguidEventContext);
            int SetChannelVolumeLevelScalar(uint nChannel, float fLevel, ref Guid pguidEventContext);
            int GetChannelVolumeLevel(uint nChannel, out float pfLevelDB);
            int GetChannelVolumeLevelScalar(uint nChannel, out float pfLevel);
            int SetMute(bool bMute, ref Guid pguidEventContext);
            int GetMute(out bool pbMute);
            int GetVolumeStepInfo(out uint pnStep, out uint pnStepCount);
            int VolumeStepUp(ref Guid pguidEventContext);
            int VolumeStepDown(ref Guid pguidEventContext);
            int QueryHardwareSupport(out uint pdwHardwareSupportMask);
            int GetVolumeRange(out float pflVolumeMindB, out float pflVolumeMaxdB, out float pflVolumeIncrementdB);
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct SP_DEVICE_INTERFACE_DATA
        {
            public uint cbSize;
            public Guid InterfaceClassGuid;
            public uint Flags;
            public IntPtr Reserved;
        }

        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        private static extern SafeFileHandle CreateFileW(
            string lpFileName, uint dwDesiredAccess, uint dwShareMode,
            IntPtr lpSecurityAttributes, uint dwCreationDisposition, uint dwFlagsAndAttributes, IntPtr hTemplateFile);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool DeviceIoControl(
            SafeFileHandle hDevice, uint dwIoControlCode,
            IntPtr lpInBuffer, uint nInBufferSize, IntPtr lpOutBuffer, uint nOutBufferSize,
            out uint lpBytesReturned, IntPtr lpOverlapped);

        [DllImport("setupapi.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        private static extern IntPtr SetupDiGetClassDevsW(
            ref Guid ClassGuid, IntPtr Enumerator, IntPtr hwndParent, uint Flags);

        [DllImport("setupapi.dll", SetLastError = true)]
        private static extern bool SetupDiEnumDeviceInterfaces(
            IntPtr DeviceInfoSet, IntPtr DeviceInfoData, ref Guid InterfaceClassGuid,
            uint MemberIndex, ref SP_DEVICE_INTERFACE_DATA DeviceInterfaceData);

        [DllImport("setupapi.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        private static extern bool SetupDiGetDeviceInterfaceDetailW(
            IntPtr DeviceInfoSet, ref SP_DEVICE_INTERFACE_DATA DeviceInterfaceData,
            IntPtr DeviceInterfaceDetailData, uint DeviceInterfaceDetailDataSize,
            out uint RequiredSize, IntPtr DeviceInfoData);

        [DllImport("setupapi.dll", SetLastError = true)]
        private static extern bool SetupDiDestroyDeviceInfoList(IntPtr DeviceInfoSet);

        private const uint IOCTL_USB_GET_NODE_INFORMATION = 0x00220408;
        private const uint IOCTL_USB_GET_NODE_CONNECTION_INFORMATION_EX = 0x00220448;
        private const uint IOCTL_USB_GET_DESCRIPTOR_FROM_NODE_CONNECTION = 0x00220410;

        public static void RunCheck()
        {
            Console.WriteLine("=== 1. 杰理 USB SCSI 设备扫描 ===");
            List<JlDeviceInfo> jlDevs = JlProtocol.FindDevices();
            if (jlDevs.Count == 0)
                Console.WriteLine("  未检测到 BR25 UDISK / UBOOT 设备（请检查 USB 线或开机状态）。");
            for (int i = 0; i < jlDevs.Count; i++)
                Console.WriteLine("  [OK] {0}", jlDevs[i].DisplayName);

            Console.WriteLine();
            Console.WriteLine("=== 2. Windows CoreAudio 扬声器端点状态 ===");
            try
            {
                Type enumType = Type.GetTypeFromCLSID(new Guid("BCDE0395-E52F-467C-8E3D-C4579291692E"));
                IMMDeviceEnumerator enumerator = (IMMDeviceEnumerator)Activator.CreateInstance(enumType);
                IMMDeviceCollection col;
                enumerator.EnumAudioEndpoints(0, 1, out col);
                uint count;
                col.GetCount(out count);
                PROPERTYKEY pkeyName = new PROPERTYKEY();
                pkeyName.fmtid = new Guid("a45c254e-df1c-4efd-8020-67d146a850e0");
                pkeyName.pid = 14;
                Guid iidVol = new Guid("5CDF2C82-841E-4546-9722-0CF74078229A");
                int found = 0;
                for (uint i = 0; i < count; i++)
                {
                    IMMDevice dev;
                    col.Item(i, out dev);
                    IPropertyStore ps;
                    dev.OpenPropertyStore(0, out ps);
                    PROPVARIANT pv;
                    ps.GetValue(ref pkeyName, out pv);
                    string name = Marshal.PtrToStringUni(pv.ptr);
                    if (name != null && name.IndexOf("OSK", StringComparison.OrdinalIgnoreCase) >= 0)
                    {
                        found++;
                        object obj;
                        dev.Activate(ref iidVol, 23, IntPtr.Zero, out obj);
                        IAudioEndpointVolume vol = (IAudioEndpointVolume)obj;
                        float scalar, db, minDb, maxDb, incDb;
                        bool mute;
                        uint hw;
                        vol.GetMasterVolumeLevelScalar(out scalar);
                        vol.GetMasterVolumeLevel(out db);
                        vol.GetVolumeRange(out minDb, out maxDb, out incDb);
                        vol.GetMute(out mute);
                        vol.QueryHardwareSupport(out hw);
                        Console.WriteLine("  Endpoint: {0}", name);
                        Console.WriteLine("    Scalar={0:F1}%  dB={1:F2}  Range=[{2:F2}, {3:F2}]  Mute={4}  HwMask=0x{5:X}",
                            scalar * 100.0f, db, minDb, maxDb, mute, hw);
                    }
                }
                if (found == 0)
                    Console.WriteLine("  未找到名称包含 OSK 的活动音频播放端点。");
            }
            catch (Exception ex)
            {
                Console.WriteLine("  CoreAudio 查询失败: {0}", ex.Message);
            }

            Console.WriteLine();
            Console.WriteLine("=== 3. 实时 USB UAC Feature Unit 描述符 ===");
            CheckUsbFeatureUnits();
        }

        private static void CheckUsbFeatureUnits()
        {
            Guid hubGuid = new Guid("f18a0e88-c30c-11d0-8815-00a0c906bed8");
            IntPtr hInfo = SetupDiGetClassDevsW(ref hubGuid, IntPtr.Zero, IntPtr.Zero, 0x12);
            if (hInfo == IntPtr.Zero || hInfo == new IntPtr(-1))
                return;

            try
            {
                SP_DEVICE_INTERFACE_DATA ifData = new SP_DEVICE_INTERFACE_DATA();
                ifData.cbSize = (uint)Marshal.SizeOf(typeof(SP_DEVICE_INTERFACE_DATA));
                int foundUsb = 0;

                for (uint i = 0; SetupDiEnumDeviceInterfaces(hInfo, IntPtr.Zero, ref hubGuid, i, ref ifData); i++)
                {
                    uint req;
                    SetupDiGetDeviceInterfaceDetailW(hInfo, ref ifData, IntPtr.Zero, 0, out req, IntPtr.Zero);
                    if (req == 0) continue;

                    IntPtr det = Marshal.AllocHGlobal((int)req);
                    try
                    {
                        Marshal.WriteInt32(det, IntPtr.Size == 8 ? 8 : 6);
                        if (!SetupDiGetDeviceInterfaceDetailW(hInfo, ref ifData, det, req, out req, IntPtr.Zero))
                            continue;
                        string hubPath = Marshal.PtrToStringUni(IntPtr.Add(det, 4));
                        using (SafeFileHandle hHub = CreateFileW(hubPath, 0x40000000, 3, IntPtr.Zero, 3, 0, IntPtr.Zero))
                        {
                            if (hHub.IsInvalid) continue;
                            IntPtr nodeInfo = Marshal.AllocHGlobal(76);
                            IntPtr connBuf = Marshal.AllocHGlobal(1024);
                            IntPtr descBuf = Marshal.AllocHGlobal(512);
                            try
                            {
                                uint ret;
                                if (!DeviceIoControl(hHub, IOCTL_USB_GET_NODE_INFORMATION, nodeInfo, 76, nodeInfo, 76, out ret, IntPtr.Zero))
                                    continue;
                                byte numPorts = Marshal.ReadByte(nodeInfo, 6);
                                for (uint port = 1; port <= numPorts; port++)
                                {
                                    for (int k = 0; k < 1024; k++) Marshal.WriteByte(connBuf, k, 0);
                                    Marshal.WriteInt32(connBuf, 0, (int)port);
                                    if (!DeviceIoControl(hHub, IOCTL_USB_GET_NODE_CONNECTION_INFORMATION_EX, connBuf, 1024, connBuf, 1024, out ret, IntPtr.Zero))
                                        continue;
                                    ushort vid = (ushort)Marshal.ReadInt16(connBuf, 12);
                                    ushort pid = (ushort)Marshal.ReadInt16(connBuf, 14);
                                    ushort bcd = (ushort)Marshal.ReadInt16(connBuf, 16);
                                    if (vid == 0x4C4A && pid == 0x4155)
                                    {
                                        foundUsb++;
                                        Console.WriteLine("  USB 设备: VID=0x{0:X4} PID=0x{1:X4} bcdDevice=0x{2:X4}", vid, pid, bcd);
                                        for (int k = 0; k < 512; k++) Marshal.WriteByte(descBuf, k, 0);
                                        Marshal.WriteInt32(descBuf, 0, (int)port);
                                        Marshal.WriteByte(descBuf, 4, 0x80);
                                        Marshal.WriteByte(descBuf, 5, 0x06);
                                        Marshal.WriteInt16(descBuf, 6, 0x0200);
                                        Marshal.WriteInt16(descBuf, 10, 400);
                                        if (DeviceIoControl(hHub, IOCTL_USB_GET_DESCRIPTOR_FROM_NODE_CONNECTION, descBuf, 512, descBuf, 512, out ret, IntPtr.Zero) && ret > 12)
                                        {
                                            int len = (int)ret - 12;
                                            byte[] raw = new byte[len];
                                            Marshal.Copy(IntPtr.Add(descBuf, 12), raw, 0, len);
                                            int pos = 0;
                                            while (pos + 2 <= len)
                                            {
                                                int dl = raw[pos];
                                                if (dl == 0 || pos + dl > len) break;
                                                if (raw[pos + 1] == 0x24 && raw[pos + 2] == 0x06)
                                                {
                                                    StringBuilder sb = new StringBuilder();
                                                    for (int b = 0; b < dl; b++)
                                                    {
                                                        if (b > 0) sb.Append(' ');
                                                        sb.AppendFormat("{0:X2}", raw[pos + b]);
                                                    }
                                                    Console.WriteLine("    Feature Unit ID={0}: {1}", raw[pos + 3], sb.ToString());
                                                }
                                                pos += dl;
                                            }
                                        }
                                    }
                                }
                            }
                            finally
                            {
                                Marshal.FreeHGlobal(nodeInfo);
                                Marshal.FreeHGlobal(connBuf);
                                Marshal.FreeHGlobal(descBuf);
                            }
                        }
                    }
                    finally
                    {
                        Marshal.FreeHGlobal(det);
                    }
                }
                if (foundUsb == 0)
                    Console.WriteLine("  未在 USB Root Hub 上检测到 VID=0x4C4A PID=0x4155。");
            }
            finally
            {
                SetupDiDestroyDeviceInfoList(hInfo);
            }
        }
    }

    internal static class Program
    {
        private static string GetWorkDir()
        {
            string exeDir = Path.GetDirectoryName(Path.GetFullPath(Assembly.GetExecutingAssembly().Location));
            if (Path.GetFileName(exeDir).Equals("work", StringComparison.OrdinalIgnoreCase))
                return exeDir;
            return Path.Combine(exeDir, "work");
        }

        private static string ComputeSha256(byte[] data)
        {
            using (SHA256 sha = SHA256.Create())
            {
                byte[] hash = sha.ComputeHash(data);
                StringBuilder sb = new StringBuilder();
                for (int i = 0; i < hash.Length; i++)
                    sb.AppendFormat("{0:X2}", hash[i]);
                return sb.ToString();
            }
        }

        private static void DumpFlash(string outPath)
        {
            using (JlProtocol dev = JlProtocol.ConnectBr25())
            {
                ushort chipKey = dev.ReadChipKey();
                Console.WriteLine("Chip Key: 0x{0:X4}", chipKey);
                OnlineDeviceInfo ondev = dev.GetOnlineDevice();
                Console.WriteLine("Online Device: type=0x{0:X2}, id=0x{1:X8}", ondev.Type, ondev.Id);
                if (ondev.Type != FirmwarePatcher.EXPECTED_DEV_TYPE || (ondev.Id & 0xFFFFFF) != FirmwarePatcher.EXPECTED_FLASH_ID)
                {
                    throw new InvalidOperationException(string.Format(
                        "硬件标识不匹配：期望 type=0x03 id=0x00856013，实际 type=0x{0:X2} id=0x{1:X8}",
                        ondev.Type, ondev.Id));
                }

                int ioMax = dev.GetUsbBufferSize();
                Console.WriteLine("USB 缓冲区大小: {0} 字节", ioMax);

                byte[] dump = new byte[FirmwarePatcher.FLASH_SIZE];
                int addr = 0;
                int rem = FirmwarePatcher.FLASH_SIZE;
                while (rem > 0)
                {
                    int n = Math.Min(rem, ioMax);
                    byte[] chunk = dev.FlashRead((uint)addr, n);
                    Array.Copy(chunk, 0, dump, addr, n);
                    addr += n;
                    rem -= n;
                    Console.Write("\r正在读取原厂固件: {0}% ({1}/{2} B)   ",
                        (addr * 100) / FirmwarePatcher.FLASH_SIZE, addr, FirmwarePatcher.FLASH_SIZE);
                }
                Console.WriteLine();

                string outDir = Path.GetDirectoryName(Path.GetFullPath(outPath));
                if (!string.IsNullOrEmpty(outDir))
                    Directory.CreateDirectory(outDir);
                File.WriteAllBytes(outPath, dump);
                Console.WriteLine("[OK] 备份已保存到: {0}", outPath);
                Console.WriteLine("     SHA-256: {0}", ComputeSha256(dump));

                Console.WriteLine("正在重启音箱回到正常模式...");
                try { dev.RunApp(1); } catch { }
            }
        }

        private static void FlashSectors(string targetPath, uint[] sectors)
        {
            byte[] targetData = File.ReadAllBytes(targetPath);
            if (targetData.Length != FirmwarePatcher.FLASH_SIZE)
                throw new InvalidDataException("目标镜像不是 512 KiB。");

            for (int i = 0; i < sectors.Length; i++)
            {
                uint s = sectors[i];
                if (s < 0x002000 || s >= FirmwarePatcher.FLASH_SIZE || (s % FirmwarePatcher.SECTOR_SIZE) != 0)
                    throw new InvalidOperationException(string.Format("安全拦截：禁止擦写受保护或未对齐扇区 0x{0:X6}", s));
            }

            using (JlProtocol dev = JlProtocol.ConnectBr25())
            {
                ushort chipKey = dev.ReadChipKey();
                Console.WriteLine("Chip Key: 0x{0:X4}", chipKey);
                if (chipKey != FirmwarePatcher.EXPECTED_CHIP_KEY)
                    throw new InvalidOperationException(string.Format("Chip Key 校验失败: 0x{0:X4}", chipKey));

                OnlineDeviceInfo ondev = dev.GetOnlineDevice();
                Console.WriteLine("Online Device: type=0x{0:X2}, id=0x{1:X8}", ondev.Type, ondev.Id);
                if (ondev.Type != FirmwarePatcher.EXPECTED_DEV_TYPE || (ondev.Id & 0xFFFFFF) != FirmwarePatcher.EXPECTED_FLASH_ID)
                    throw new InvalidOperationException("Flash ID 校验失败，已中止刷写。");

                for (int i = 0; i < sectors.Length; i++)
                {
                    uint saddr = sectors[i];
                    byte[] targetSector = new byte[FirmwarePatcher.SECTOR_SIZE];
                    Array.Copy(targetData, (int)saddr, targetSector, 0, FirmwarePatcher.SECTOR_SIZE);

                    byte[] curSector = dev.FlashRead(saddr, FirmwarePatcher.SECTOR_SIZE);
                    bool same = true;
                    for (int k = 0; k < FirmwarePatcher.SECTOR_SIZE; k++)
                    {
                        if (curSector[k] != targetSector[k]) { same = false; break; }
                    }
                    if (same)
                    {
                        Console.WriteLine("  扇区 0x{0:X6}: 内容一致，跳过。", saddr);
                        continue;
                    }

                    Console.Write("  扇区 0x{0:X6}: 擦除 -> 写入 -> 回读校验... ", saddr);
                    dev.FlashEraseSector(saddr);
                    for (int off = 0; off < FirmwarePatcher.SECTOR_SIZE; off += 512)
                    {
                        byte[] chunk = new byte[512];
                        Array.Copy(targetSector, off, chunk, 0, 512);
                        dev.FlashWrite(saddr + (uint)off, chunk);
                    }

                    byte[] readback = dev.FlashRead(saddr, FirmwarePatcher.SECTOR_SIZE);
                    for (int k = 0; k < FirmwarePatcher.SECTOR_SIZE; k++)
                    {
                        if (readback[k] != targetSector[k])
                            throw new InvalidDataException(string.Format("扇区 0x{0:X6} 回读校验失败！", saddr));
                    }
                    Console.WriteLine("OK!");
                }

                Console.WriteLine("全部目标扇区回读校验通过！正在重启音箱...");
                try { dev.RunApp(1); } catch { }
            }
        }

        private static void WaitRebootAndCheck()
        {
            Console.WriteLine();
            Console.WriteLine("等待音箱重启并重新连接 Windows（约 10 秒）...");
            for (int i = 10; i >= 1; i--)
            {
                Console.Write("\r  倒计时: {0} 秒   ", i);
                Thread.Sleep(1000);
            }
            Console.WriteLine("\r  等待完成。        ");
            Console.WriteLine();
            WindowsAudioCheck.RunCheck();
        }

        private static void RunInteractiveFix()
        {
            string workDir = GetWorkDir();
            Directory.CreateDirectory(workDir);
            string backupPath = Path.Combine(workDir, "osk216_br25_flash.bin");
            string patchedPath = Path.Combine(workDir, "osk216_br25_flash_patched.bin");

            Console.WriteLine();
            Console.WriteLine("=== 步骤 1/4：提取/读取原厂固件备份 ===");
            if (File.Exists(backupPath) && new FileInfo(backupPath).Length == FirmwarePatcher.FLASH_SIZE)
            {
                Console.WriteLine("[OK] 检测到已存在的 512 KiB 原厂备份：{0}", backupPath);
                Console.WriteLine("     （为保护原厂备份，将直接使用该文件生成补丁）");
            }
            else
            {
                while (true)
                {
                    Console.WriteLine("请确保 OSK216 音箱已通过 USB 数据线连接电脑并已开机。");
                    Console.Write("按回车键开始从音箱读取原厂固件...");
                    Console.ReadLine();
                    try
                    {
                        DumpFlash(backupPath);
                        string tsPath = Path.Combine(workDir,
                            string.Format("backup_{0}_osk216_br25_flash.bin", DateTime.Now.ToString("yyyyMMdd_HHmmss")));
                        File.Copy(backupPath, tsPath, true);
                        Console.WriteLine("[OK] 已额外保留时间戳备份: {0}", tsPath);
                        Console.WriteLine("等待音箱重启恢复 USB（约 6 秒）...");
                        Thread.Sleep(6000);
                        break;
                    }
                    catch (Exception ex)
                    {
                        Console.WriteLine("[!] 读取失败: {0}", ex.Message);
                        Console.Write("输入 Y 重试，其他键返回主菜单: ");
                        string retry = Console.ReadLine();
                        if (retry == null || !retry.Trim().Equals("Y", StringComparison.OrdinalIgnoreCase))
                            return;
                    }
                }
            }

            Console.WriteLine();
            Console.WriteLine("=== 步骤 2/4：校验固件版本并生成补丁 ===");
            try
            {
                FirmwarePatcher.PatchImage(backupPath, patchedPath);
            }
            catch (Exception ex)
            {
                Console.WriteLine("[!] {0}", ex.Message);
                Console.WriteLine("    出于安全考虑已自动停止，未对音箱做任何写入改动。");
                return;
            }

            Console.WriteLine();
            Console.WriteLine("=== 步骤 3/4：刷入修复补丁 ===");
            Console.Write("输入 Y 并回车开始写入音箱（约 5 秒，期间请勿拔掉 USB 线）: ");
            string confirm = Console.ReadLine();
            if (confirm == null || !confirm.Trim().Equals("Y", StringComparison.OrdinalIgnoreCase))
            {
                Console.WriteLine("已取消刷写，音箱未被修改。");
                return;
            }

            FlashSectors(patchedPath, FirmwarePatcher.PROTECTED_DEFAULT_SECTORS);

            Console.WriteLine();
            Console.WriteLine("=== 步骤 4/4：自动校验 Windows 音频状态 ===");
            WaitRebootAndCheck();

            Console.WriteLine();
            Console.WriteLine("=====================================================");
            Console.WriteLine(" 修复完成！请按下面方式验证效果：");
            Console.WriteLine(" 1. 提示音大小：拧动音箱物理旋钮并切换蓝牙/PC模式或重启，");
            Console.WriteLine("    提示音会实时跟随物理旋钮大小变化。");
            Console.WriteLine(" 2. PC 开机音量：先将 Windows 音量调到习惯百分比，");
            Console.WriteLine("    重新插拔或重启电脑后音量会直接生效，无需再手动校准。");
            Console.WriteLine("=====================================================");
        }

        private static void RunInteractiveRestore()
        {
            string backupPath = Path.Combine(GetWorkDir(), "osk216_br25_flash.bin");
            if (!File.Exists(backupPath) || new FileInfo(backupPath).Length != FirmwarePatcher.FLASH_SIZE)
            {
                Console.WriteLine("[!] 未找到原厂备份文件: {0}", backupPath);
                return;
            }

            Console.WriteLine();
            Console.WriteLine("即将使用原厂备份恢复音箱：{0}", backupPath);
            Console.Write("输入 Y 并回车确认还原原厂固件: ");
            string confirm = Console.ReadLine();
            if (confirm == null || !confirm.Trim().Equals("Y", StringComparison.OrdinalIgnoreCase))
            {
                Console.WriteLine("已取消还原。");
                return;
            }

            FlashSectors(backupPath, FirmwarePatcher.PROTECTED_DEFAULT_SECTORS);
            WaitRebootAndCheck();
            Console.WriteLine("[OK] 已成功还原为原厂固件！");
        }

        private static void RunInteractiveMenu()
        {
            while (true)
            {
                try { Console.Clear(); } catch { }
                Console.WriteLine("=========================================================");
                Console.WriteLine("      OSK216 USB 音箱固件零依赖一键修复工具 (BR25)");
                Console.WriteLine("=========================================================");
                Console.WriteLine();
                Console.WriteLine("  [1] 一键修复（备份原厂固件 -> 校验打补丁 -> 刷入 -> 验证）");
                Console.WriteLine("  [2] 一键还原原厂固件（需已有备份）");
                Console.WriteLine("  [3] 查看当前音箱与 Windows 音量状态（只读检测）");
                Console.WriteLine("  [0] 退出");
                Console.WriteLine();
                Console.Write("请输入数字 [1/2/3/0] 后按回车: ");
                string choice = Console.ReadLine();
                if (choice == null) break;
                choice = choice.Trim();

                try
                {
                    if (choice == "1") { RunInteractiveFix(); }
                    else if (choice == "2") { RunInteractiveRestore(); }
                    else if (choice == "3") { Console.WriteLine(); WindowsAudioCheck.RunCheck(); }
                    else if (choice == "0") { break; }
                    else { Console.WriteLine("无效选项。"); Thread.Sleep(800); continue; }
                }
                catch (Exception ex)
                {
                    Console.WriteLine();
                    Console.WriteLine("[错误] {0}", ex.Message);
                }

                Console.WriteLine();
                Console.Write("按回车键返回主菜单...");
                Console.ReadLine();
            }
        }

        [STAThread]
        private static int Main(string[] args)
        {
            try { Console.OutputEncoding = Encoding.UTF8; } catch { }
            try { Console.InputEncoding = Encoding.UTF8; } catch { }

            try
            {
                if (args.Length == 0)
                {
                    RunInteractiveMenu();
                    return 0;
                }

                string cmd = args[0].ToLowerInvariant();
                if (cmd == "--check")
                {
                    WindowsAudioCheck.RunCheck();
                    return 0;
                }
                if (cmd == "--patch" && args.Length >= 3)
                {
                    FirmwarePatcher.PatchImage(args[1], args[2]);
                    return 0;
                }
                if (cmd == "--dump" && args.Length >= 2)
                {
                    DumpFlash(args[1]);
                    return 0;
                }
                if (cmd == "--flash" && args.Length >= 2)
                {
                    FlashSectors(args[1], FirmwarePatcher.PROTECTED_DEFAULT_SECTORS);
                    return 0;
                }
                if (cmd == "--restore" && args.Length >= 2)
                {
                    FlashSectors(args[1], FirmwarePatcher.PROTECTED_DEFAULT_SECTORS);
                    return 0;
                }

                Console.WriteLine("用法:");
                Console.WriteLine("  Osk216Fix.exe                       启动交互式一键向导");
                Console.WriteLine("  Osk216Fix.exe --check               只读检测 USB 与 Windows 音量状态");
                Console.WriteLine("  Osk216Fix.exe --dump <out.bin>      提取 512 KiB 原厂固件");
                Console.WriteLine("  Osk216Fix.exe --patch <in> <out>    离线生成并校验补丁镜像");
                Console.WriteLine("  Osk216Fix.exe --flash <in.bin>      安全刷写改动扇区");
                Console.WriteLine("  Osk216Fix.exe --restore <orig.bin>  还原原厂固件");
                return 1;
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine("[ERROR] {0}", ex.Message);
                return 1;
            }
        }
    }
}
