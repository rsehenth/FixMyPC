# =====================================================================
# FIX MY PC - SmartNative.ps1
# Hash-pinned C# interop shim for consultative (read-only) Windows
# storage queries. Compiled in memory via Add-Type on first use.
#
# Policy contract (enforced by src\security\ReadOnlyPolicy.ps1):
#   - The embedded C# below is pinned by SHA-256. Any edit to it fails
#     the compliance scan (native_shim_digest_mismatch) until the pin
#     in ReadOnlyPolicy.ps1 is updated on purpose, after review.
#   - Handles open \\.\<PhysicalDriveN> with desiredAccess = 0 (no
#     read/write access to the device object itself, queries only).
#   - The only IOCTL codes implemented are IOCTL_STORAGE_QUERY_PROPERTY
#     (0x2D1400) and IOCTL_STORAGE_PREDICT_FAILURE (0x2D1100); both are
#     buffered read-only device queries. There is no write path.
#   - Every call is bounded by a 2 s overlapped wait plus CancelIoEx.
#   - No elevation, no network, no service, no driver install.
# Method set is deliberately minimal; all parsing happens in
# src\collectors\StorageSmart.ps1 over the returned bytes.
# =====================================================================

$script:FmpNativeShimSource = @'
namespace FmpStorage
{
    using System;
    using System.Globalization;
    using System.Runtime.InteropServices;
    using Microsoft.Win32.SafeHandles;

    // FIX MY PC native SMART probe. Consultative Windows storage queries
    // only: every method opens the physical drive with zero desired access
    // and issues buffered read-only IOCTLs. The two implemented codes are
    // IOCTL_STORAGE_QUERY_PROPERTY and IOCTL_STORAGE_PREDICT_FAILURE;
    // anything else is refused before it reaches the device.
    public static class SmartProbe
    {
        private const uint IoctlStorageQueryProperty = 0x2D1400u;
        private const uint IoctlStoragePredictFailure = 0x2D1100u;
        private const uint ShareReadWrite = 0x3u;
        private const uint OpenExisting = 0x3u;
        private const uint OverlappedFlag = 0x40000000u;
        private const uint WaitTimeoutMs = 2000u;
        private const uint WaitTimeout = 258u;
        private const int ErrorIoPending = 997;
        private const int ErrorInvalidParameter = 87;
        private const int ErrorInsufficientBuffer = 122;
        private const int MaxOutputBytes = 65536;
        private const int MaxDiskNumber = 1023;

        public static int LastStatus { get; private set; }

        [StructLayout(LayoutKind.Sequential)]
        private struct Overlapped
        {
            public IntPtr Internal;
            public IntPtr InternalHigh;
            public uint OffsetLow;
            public uint OffsetHigh;
            public IntPtr EventHandle;
        }

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern SafeFileHandle CreateFileW(string fileName, uint desiredAccess, uint shareMode,
            IntPtr securityAttributes, uint creationDisposition, uint flagsAndAttributes, IntPtr templateFile);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool DeviceIoControl(SafeFileHandle device, uint ioControlCode, byte[] inBuffer,
            uint inBufferSize, byte[] outBuffer, uint outBufferSize, out uint bytesReturned, ref Overlapped overlapped);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern IntPtr CreateEventW(IntPtr attributes, bool manualReset, bool initialState, string name);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool CloseHandle(IntPtr handle);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern uint WaitForSingleObject(IntPtr handle, uint milliseconds);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool GetOverlappedResult(SafeFileHandle device, ref Overlapped overlapped,
            out uint bytesReturned, bool wait);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool CancelIoEx(SafeFileHandle device, ref Overlapped overlapped);

        // STORAGE_DEVICE_DESCRIPTOR via StorageDeviceProperty (0), standard query.
        public static byte[] DeviceDescriptor(int diskNumber)
        {
            return Invoke(diskNumber, IoctlStorageQueryProperty, BuildPropertyQuery(0, null), 36, 4096);
        }

        // NVMe protocol-specific query (StorageDeviceProtocolSpecificProperty=50
        // or StorageAdapterProtocolSpecificProperty=49). dataType 2 = log page,
        // requestValue = log identifier; dataType 1 = identify, requestValue = CNS.
        public static byte[] NvmeQuery(int diskNumber, int propertyId, int dataType, int requestValue, int dataLength)
        {
            if (dataLength < 1 || dataLength > 8192)
            {
                LastStatus = ErrorInvalidParameter;
                return null;
            }
            byte[] block = BuildProtocolBlock(3u, (uint)dataType, (uint)requestValue, 0u, (uint)dataLength);
            byte[] input = BuildPropertyQuery(propertyId, block);
            return Invoke(diskNumber, IoctlStorageQueryProperty, input, 48 + dataLength, 48 + dataLength);
        }

        // ATA register pass-through of one log page (ProtocolTypeAta=2,
        // ATADataTypeLogPage=2): logAddress is the ATA log address (e.g. 0xE0
        // SCT status, 0x04 device statistics) and subValue the subpage. The
        // drive stays a target: this maps to the read-only SMART READ LOG
        // command, never to a data transfer or a state-changing command.
        public static byte[] AtaLogPage(int diskNumber, int propertyId, int logAddress, int subValue)
        {
            byte[] block = BuildProtocolBlock(2u, 2u, (uint)logAddress, (uint)subValue, 512u);
            byte[] input = BuildPropertyQuery(propertyId, block);
            return Invoke(diskNumber, IoctlStorageQueryProperty, input, 48 + 512, 48 + 512);
        }

        // Legacy ATA SMART status + attribute sector (SMART READ DATA).
        public static byte[] AtaPredictFailure(int diskNumber)
        {
            return Invoke(diskNumber, IoctlStoragePredictFailure, null, 4, 516);
        }

        // Pure request builders, exposed for offline layout tests. They touch
        // no device: the same construction feeds the real query methods.
        public static byte[] BuildQueryInput(int propertyId, byte[] additional)
        {
            return BuildPropertyQuery(propertyId, additional);
        }

        public static byte[] BuildProtocolQueryInput(int propertyId, uint protocolType, uint dataType,
            uint requestValue, uint requestSubValue, uint dataLength)
        {
            return BuildPropertyQuery(propertyId, BuildProtocolBlock(protocolType, dataType, requestValue, requestSubValue, dataLength));
        }

        private static byte[] BuildPropertyQuery(int propertyId, byte[] additional)
        {
            // STORAGE_PROPERTY_QUERY layout: PropertyId (0..4), QueryType (4..8)
            // and the AdditionalParameters overlay, which STARTS at offset 8
            // (the declared [1] array only pads the struct size to 12 bytes).
            // Protocol queries therefore carry their 40-byte
            // STORAGE_PROTOCOL_SPECIFIC_DATA at offset 8 and total 48 bytes
            // (8 + 40); standard queries keep the 12-byte form that drivers
            // already accept. Placing the block at offset 12 makes drivers
            // read ProtocolType as 0 (unknown) and fail with
            // ERROR_INVALID_PARAMETER (87).
            int extra = additional == null ? 0 : additional.Length;
            byte[] input = new byte[(additional == null ? 12 : 8) + extra];
            WriteUInt32(input, 0, (uint)propertyId); // StorageDeviceProperty or a protocol property id
            // QueryType stays 0 (PropertyStandardQuery).
            if (additional != null) { Array.Copy(additional, 0, input, 8, extra); }
            return input;
        }

        private static byte[] BuildProtocolBlock(uint protocolType, uint dataType, uint requestValue,
            uint requestSubValue, uint dataLength)
        {
            byte[] block = new byte[40]; // STORAGE_PROTOCOL_SPECIFIC_DATA
            WriteUInt32(block, 0, protocolType);
            WriteUInt32(block, 4, dataType);
            WriteUInt32(block, 8, requestValue);
            WriteUInt32(block, 12, requestSubValue);
            WriteUInt32(block, 16, 40);  // ProtocolDataOffset, relative to this block
            WriteUInt32(block, 20, dataLength);
            return block;
        }

        private static void WriteUInt32(byte[] buffer, int offset, uint value)
        {
            buffer[offset] = (byte)(value & 0xFFu);
            buffer[offset + 1] = (byte)((value >> 8) & 0xFFu);
            buffer[offset + 2] = (byte)((value >> 16) & 0xFFu);
            buffer[offset + 3] = (byte)((value >> 24) & 0xFFu);
        }

        private static byte[] Invoke(int diskNumber, uint ioctl, byte[] input, int minimumOutput, int outputBytes)
        {
            LastStatus = 0;
            if (diskNumber < 0 || diskNumber > MaxDiskNumber || minimumOutput < 1 || outputBytes < minimumOutput ||
                outputBytes > MaxOutputBytes ||
                (ioctl != IoctlStorageQueryProperty && ioctl != IoctlStoragePredictFailure))
            {
                LastStatus = ErrorInvalidParameter;
                return null;
            }
            byte[] output = new byte[outputBytes];
            string path = "\\\\.\\PhysicalDrive" + diskNumber.ToString(CultureInfo.InvariantCulture);
            using (SafeFileHandle handle = CreateFileW(path, 0u, ShareReadWrite, IntPtr.Zero, OpenExisting, OverlappedFlag, IntPtr.Zero))
            {
                if (handle.IsInvalid)
                {
                    LastStatus = Marshal.GetLastWin32Error();
                    return null;
                }
                IntPtr signal = CreateEventW(IntPtr.Zero, true, false, null);
                if (signal == IntPtr.Zero)
                {
                    LastStatus = Marshal.GetLastWin32Error();
                    return null;
                }
                try
                {
                    Overlapped overlapped = new Overlapped();
                    overlapped.EventHandle = signal;
                    uint returned;
                    uint inSize = input == null ? 0u : (uint)input.Length;
                    if (!DeviceIoControl(handle, ioctl, input, inSize, output, (uint)output.Length, out returned, ref overlapped))
                    {
                        int error = Marshal.GetLastWin32Error();
                        if (error != ErrorIoPending)
                        {
                            LastStatus = error;
                            return null;
                        }
                        uint wait = WaitForSingleObject(signal, WaitTimeoutMs);
                        if (wait == WaitTimeout)
                        {
                            // Keep the kernel buffer alive until the cancelled operation drains.
                            CancelIoEx(handle, ref overlapped);
                            GetOverlappedResult(handle, ref overlapped, out returned, true);
                            LastStatus = (int)WaitTimeout;
                            return null;
                        }
                        if (wait != 0 || !GetOverlappedResult(handle, ref overlapped, out returned, false))
                        {
                            LastStatus = Marshal.GetLastWin32Error();
                            return null;
                        }
                    }
                    if (returned < (uint)minimumOutput || returned > (uint)output.Length)
                    {
                        LastStatus = ErrorInsufficientBuffer;
                        return null;
                    }
                    byte[] result = new byte[returned];
                    Array.Copy(output, result, (long)returned);
                    return result;
                }
                finally
                {
                    CloseHandle(signal);
                }
            }
        }
    }
}
'@

$script:FmpSmartNativeReady = $false

function Add-FmpSmartNativeType {
    # Compiles the pinned shim once per process. Fails closed: the source is
    # hashed and verified against the digest pinned in ReadOnlyPolicy.ps1
    # before compilation; a mismatch (or a missing policy) refuses to load.
    if ($script:FmpSmartNativeReady) { return }
    $bytes = [System.Text.UTF8Encoding]::new($false).GetBytes($script:FmpNativeShimSource)
    $digest = (([System.Security.Cryptography.SHA256]::Create().ComputeHash($bytes)) | ForEach-Object { $_.ToString('x2') }) -join ''
    if (-not (Test-FmpNativeShimDigest -Digest $digest)) {
        throw 'Native SMART shim digest does not match the pinned policy digest; refusing to compile.'
    }
    Add-Type -TypeDefinition $script:FmpNativeShimSource
    $script:FmpSmartNativeReady = $true
}

function Get-FmpSmartNativeStateFromWin32 {
    # Maps a Win32 error from the probe layer to a per-source state. The
    # distinction matters for diagnosis: denied vs unsupported vs a request
    # the driver refused vs a query that never completed vs a short answer.
    param([Parameter(Mandatory)][int]$Code)
    if ($Code -eq 0) { return 'ok' }
    if ($Code -in @(5, 1314)) { return 'access_denied' }
    if ($Code -eq 87) { return 'invalid_parameter' }
    if ($Code -eq 258) { return 'timeout' }
    if ($Code -eq 122) { return 'no_data' }
    if ($Code -in @(1, 50, 121)) { return 'unsupported' }
    return 'error'
}

function Get-FmpSmartNativeDescriptor {
    param([Parameter(Mandatory)][int]$DiskNumber)
    try {
        Add-FmpSmartNativeType
        $bytes = [FmpStorage.SmartProbe]::DeviceDescriptor($DiskNumber)
        return [ordered]@{ state = (Get-FmpSmartNativeStateFromWin32 -Code ([FmpStorage.SmartProbe]::LastStatus)); bytes = $bytes; win32 = [FmpStorage.SmartProbe]::LastStatus }
    }
    catch {
        return [ordered]@{ state = 'error'; bytes = $null; win32 = 0; error = $_.Exception.Message }
    }
}

function Get-FmpSmartNativeNvmeLog {
    param([Parameter(Mandatory)][int]$DiskNumber, [Parameter(Mandatory)][int]$PropertyId,
          [Parameter(Mandatory)][int]$DataType, [Parameter(Mandatory)][int]$RequestValue)
    $length = 512
    if ($DataType -eq 1) { $length = 4096 }
    try {
        Add-FmpSmartNativeType
        $bytes = [FmpStorage.SmartProbe]::NvmeQuery($DiskNumber, $PropertyId, $DataType, $RequestValue, $length)
        return [ordered]@{ state = (Get-FmpSmartNativeStateFromWin32 -Code ([FmpStorage.SmartProbe]::LastStatus)); bytes = $bytes; win32 = [FmpStorage.SmartProbe]::LastStatus }
    }
    catch {
        return [ordered]@{ state = 'error'; bytes = $null; win32 = 0; error = $_.Exception.Message }
    }
}

function Get-FmpSmartNativeAtaLog {
    param([Parameter(Mandatory)][int]$DiskNumber, [Parameter(Mandatory)][int]$PropertyId,
          [Parameter(Mandatory)][int]$LogAddress, [Parameter(Mandatory)][int]$SubValue)
    try {
        Add-FmpSmartNativeType
        $bytes = [FmpStorage.SmartProbe]::AtaLogPage($DiskNumber, $PropertyId, $LogAddress, $SubValue)
        return [ordered]@{ state = (Get-FmpSmartNativeStateFromWin32 -Code ([FmpStorage.SmartProbe]::LastStatus)); bytes = $bytes; win32 = [FmpStorage.SmartProbe]::LastStatus }
    }
    catch {
        return [ordered]@{ state = 'error'; bytes = $null; win32 = 0; error = $_.Exception.Message }
    }
}

function Get-FmpSmartNativeAtaPredict {
    param([Parameter(Mandatory)][int]$DiskNumber)
    try {
        Add-FmpSmartNativeType
        $bytes = [FmpStorage.SmartProbe]::AtaPredictFailure($DiskNumber)
        return [ordered]@{ state = (Get-FmpSmartNativeStateFromWin32 -Code ([FmpStorage.SmartProbe]::LastStatus)); bytes = $bytes; win32 = [FmpStorage.SmartProbe]::LastStatus }
    }
    catch {
        return [ordered]@{ state = 'error'; bytes = $null; win32 = 0; error = $_.Exception.Message }
    }
}
