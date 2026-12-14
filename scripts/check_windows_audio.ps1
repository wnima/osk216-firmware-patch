param(
    [string]$DeviceFilter = "OSK216"
)

$ErrorActionPreference = "Stop"

Write-Host "=== 1. PnP AudioEndpoint Status ($DeviceFilter) ==="
Get-PnpDevice -Class AudioEndpoint |
    Where-Object { $_.FriendlyName -match $DeviceFilter } |
    Select-Object Status, FriendlyName, InstanceId |
    Format-Table -AutoSize

Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

[Guid("A95664D2-9614-4F35-A746-DE8DB63617E6"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
interface IMMDeviceEnumerator {
    int EnumAudioEndpoints(int dataFlow, int dwStateMask, out IMMDeviceCollection ppDevices);
    int GetDefaultAudioEndpoint(int dataFlow, int role, out IMMDevice ppEndpoint);
}
[Guid("0BD7A1BE-7A1A-44DB-8397-CC5392387B5E"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
interface IMMDeviceCollection {
    int GetCount(out uint pcDevices);
    int Item(uint nDevice, out IMMDevice ppDevice);
}
[Guid("D666063F-1587-4E43-81F1-B948E807363F"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
interface IMMDevice {
    int Activate(ref Guid iid, int dwClsCtx, IntPtr pActivationParams, [MarshalAs(UnmanagedType.IUnknown)] out object ppInterface);
    int OpenPropertyStore(int stgmAccess, out IPropertyStore ppProperties);
    int GetId([MarshalAs(UnmanagedType.LPWStr)] out string ppstrId);
}
[Guid("886d8eeb-8cf2-4446-8d02-cdba1dbdcf99"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
interface IPropertyStore {
    int GetCount(out uint cProps);
    int GetAt(uint iProp, out PROPERTYKEY pkey);
    int GetValue(ref PROPERTYKEY key, out PROPVARIANT pv);
}
[StructLayout(LayoutKind.Sequential)] struct PROPERTYKEY { public Guid fmtid; public uint pid; }
[StructLayout(LayoutKind.Explicit)] struct PROPVARIANT {
    [FieldOffset(0)] public ushort vt;
    [FieldOffset(8)] public IntPtr ptr;
}
[Guid("5CDF2C82-841E-4546-9722-0CF74078229A"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
interface IAudioEndpointVolume {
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

public class OskAudioProbe {
    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Auto)]
    static extern SafeFileHandle CreateFile(string lpFileName, uint dwDesiredAccess, uint dwShareMode, IntPtr lpSecurityAttributes, uint dwCreationDisposition, uint dwFlagsAndAttributes, IntPtr hTemplateFile);

    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool DeviceIoControl(SafeFileHandle hDevice, uint dwIoControlCode, IntPtr lpInBuffer, uint nInBufferSize, IntPtr lpOutBuffer, uint nOutBufferSize, out uint lpBytesReturned, IntPtr lpOverlapped);

    [DllImport("setupapi.dll", SetLastError = true, CharSet = CharSet.Auto)]
    static extern IntPtr SetupDiGetClassDevs(ref Guid ClassGuid, IntPtr Enumerator, IntPtr hwndParent, uint Flags);

    [DllImport("setupapi.dll", SetLastError = true)]
    static extern bool SetupDiEnumDeviceInterfaces(IntPtr DeviceInfoSet, IntPtr DeviceInfoData, ref Guid InterfaceClassGuid, uint MemberIndex, ref SP_DEVICE_INTERFACE_DATA DeviceInterfaceData);

    [DllImport("setupapi.dll", SetLastError = true, CharSet = CharSet.Auto)]
    static extern bool SetupDiGetDeviceInterfaceDetail(IntPtr DeviceInfoSet, ref SP_DEVICE_INTERFACE_DATA DeviceInterfaceData, IntPtr DeviceInterfaceDetailData, uint DeviceInterfaceDetailDataSize, out uint RequiredSize, IntPtr DeviceInfoData);

    [DllImport("setupapi.dll", SetLastError = true)]
    static extern bool SetupDiDestroyDeviceInfoList(IntPtr DeviceInfoSet);

    [StructLayout(LayoutKind.Sequential)]
    struct SP_DEVICE_INTERFACE_DATA {
        public uint cbSize;
        public Guid InterfaceClassGuid;
        public uint Flags;
        public IntPtr Reserved;
    }

    const uint IOCTL_USB_GET_NODE_INFORMATION = 0x00220408;
    const uint IOCTL_USB_GET_NODE_CONNECTION_INFORMATION_EX = 0x00220448;
    const uint IOCTL_USB_GET_DESCRIPTOR_FROM_NODE_CONNECTION = 0x00220410;

    public static void CheckCoreAudio(string filter) {
        var enumType = Type.GetTypeFromCLSID(new Guid("BCDE0395-E52F-467C-8E3D-C4579291692E"));
        var enumerator = (IMMDeviceEnumerator)Activator.CreateInstance(enumType);
        IMMDeviceCollection col;
        enumerator.EnumAudioEndpoints(0, 1, out col);
        uint count; col.GetCount(out count);
        var pkeyName = new PROPERTYKEY { fmtid = new Guid("a45c254e-df1c-4efd-8020-67d146a850e0"), pid = 14 };
        var iidVol = new Guid("5CDF2C82-841E-4546-9722-0CF74078229A");
        int found = 0;
        for (uint i = 0; i < count; i++) {
            IMMDevice dev; col.Item(i, out dev);
            IPropertyStore ps; dev.OpenPropertyStore(0, out ps);
            PROPVARIANT pv; ps.GetValue(ref pkeyName, out pv);
            string name = Marshal.PtrToStringUni(pv.ptr);
            if (name != null && name.IndexOf(filter, StringComparison.OrdinalIgnoreCase) >= 0) {
                found++;
                object obj; dev.Activate(ref iidVol, 23, IntPtr.Zero, out obj);
                var vol = (IAudioEndpointVolume)obj;
                float scalar, db, minDb, maxDb, incDb, ch0, ch1;
                bool mute; uint hw;
                vol.GetMasterVolumeLevelScalar(out scalar);
                vol.GetMasterVolumeLevel(out db);
                vol.GetVolumeRange(out minDb, out maxDb, out incDb);
                vol.GetMute(out mute);
                vol.QueryHardwareSupport(out hw);
                vol.GetChannelVolumeLevel(0, out ch0);
                vol.GetChannelVolumeLevel(1, out ch1);
                Console.WriteLine("Endpoint: " + name);
                Console.WriteLine("  Scalar=" + (scalar * 100).ToString("F1") + "%  dB=" + db.ToString("F2") +
                    "  Range=[" + minDb.ToString("F2") + ", " + maxDb.ToString("F2") + "]  inc=" + incDb.ToString("F3") +
                    "  Mute=" + mute + "  HwMask=0x" + hw.ToString("X") + "  Ch0=" + ch0.ToString("F2") + "dB  Ch1=" + ch1.ToString("F2") + "dB");
            }
        }
        if (found == 0) Console.WriteLine("No active render audio endpoint matching '" + filter + "' found.");
    }

    public static void CheckUsbFeatureUnits() {
        Guid hubGuid = new Guid("f18a0e88-c30c-11d0-8815-00a0c906bed8");
        IntPtr hInfo = SetupDiGetClassDevs(ref hubGuid, IntPtr.Zero, IntPtr.Zero, 0x12);
        var ifData = new SP_DEVICE_INTERFACE_DATA();
        ifData.cbSize = (uint)Marshal.SizeOf(ifData);
        for (uint i = 0; SetupDiEnumDeviceInterfaces(hInfo, IntPtr.Zero, ref hubGuid, i, ref ifData); i++) {
            uint req = 0;
            SetupDiGetDeviceInterfaceDetail(hInfo, ref ifData, IntPtr.Zero, 0, out req, IntPtr.Zero);
            IntPtr det = Marshal.AllocHGlobal((int)req);
            Marshal.WriteInt32(det, IntPtr.Size == 8 ? 8 : 6);
            if (SetupDiGetDeviceInterfaceDetail(hInfo, ref ifData, det, req, out req, IntPtr.Zero)) {
                string hubPath = Marshal.PtrToStringAuto(IntPtr.Add(det, 4));
                using (var hHub = CreateFile(hubPath, 0x40000000, 3, IntPtr.Zero, 3, 0, IntPtr.Zero)) {
                    if (!hHub.IsInvalid) {
                        IntPtr nodeInfo = Marshal.AllocHGlobal(76);
                        uint ret = 0;
                        if (DeviceIoControl(hHub, IOCTL_USB_GET_NODE_INFORMATION, nodeInfo, 76, nodeInfo, 76, out ret, IntPtr.Zero)) {
                            byte numPorts = Marshal.ReadByte(nodeInfo, 6);
                            for (uint port = 1; port <= numPorts; port++) {
                                IntPtr connBuf = Marshal.AllocHGlobal(1024);
                                for (int k = 0; k < 1024; k++) Marshal.WriteByte(connBuf, k, 0);
                                Marshal.WriteInt32(connBuf, 0, (int)port);
                                if (DeviceIoControl(hHub, IOCTL_USB_GET_NODE_CONNECTION_INFORMATION_EX, connBuf, 1024, connBuf, 1024, out ret, IntPtr.Zero)) {
                                    ushort vid = (ushort)Marshal.ReadInt16(connBuf, 12);
                                    ushort pid = (ushort)Marshal.ReadInt16(connBuf, 14);
                                    ushort bcd = (ushort)Marshal.ReadInt16(connBuf, 16);
                                    if (vid == 0x4C4A && pid == 0x4155) {
                                        Console.WriteLine("USB Device: VID=0x" + vid.ToString("X4") + " PID=0x" + pid.ToString("X4") + " bcdDevice=0x" + bcd.ToString("X4"));
                                        IntPtr descBuf = Marshal.AllocHGlobal(512);
                                        for (int k = 0; k < 512; k++) Marshal.WriteByte(descBuf, k, 0);
                                        Marshal.WriteInt32(descBuf, 0, (int)port);
                                        Marshal.WriteByte(descBuf, 4, 0x80);
                                        Marshal.WriteByte(descBuf, 5, 0x06);
                                        Marshal.WriteInt16(descBuf, 6, 0x0200);
                                        Marshal.WriteInt16(descBuf, 10, 400);
                                        if (DeviceIoControl(hHub, IOCTL_USB_GET_DESCRIPTOR_FROM_NODE_CONNECTION, descBuf, 512, descBuf, 512, out ret, IntPtr.Zero)) {
                                            int len = (int)ret - 12;
                                            byte[] raw = new byte[len];
                                            Marshal.Copy(IntPtr.Add(descBuf, 12), raw, 0, len);
                                            int pos = 0;
                                            while (pos + 2 <= len) {
                                                int dl = raw[pos];
                                                if (dl == 0 || pos + dl > len) break;
                                                if (raw[pos + 1] == 0x24 && raw[pos + 2] == 0x06) {
                                                    string hex = BitConverter.ToString(raw, pos, dl).Replace("-", " ");
                                                    Console.WriteLine("  Feature Unit ID=" + raw[pos + 3] + ": " + hex);
                                                }
                                                pos += dl;
                                            }
                                        }
                                        Marshal.FreeHGlobal(descBuf);
                                    }
                                }
                                Marshal.FreeHGlobal(connBuf);
                            }
                        }
                        Marshal.FreeHGlobal(nodeInfo);
                    }
                }
            }
            Marshal.FreeHGlobal(det);
        }
        SetupDiDestroyDeviceInfoList(hInfo);
    }
}
'@

Write-Host "=== 2. CoreAudio IAudioEndpointVolume ==="
[OskAudioProbe]::CheckCoreAudio($DeviceFilter)

Write-Host ""
Write-Host "=== 3. Live USB Configuration Descriptor (Feature Units) ==="
[OskAudioProbe]::CheckUsbFeatureUnits()
