// WinTriage native helpers
//   - FileOps     : share-friendly Win32 copy (backup semantics, long paths, last-access preservation)
//   - Privilege   : enable SeBackupPrivilege for the current process token
//   - NtfsVolume  : read-only raw NTFS reader (boot sector -> $MFT -> data runs)
//
// Compiled at runtime by Add-Type on Windows PowerShell 5.1, i.e. the .NET Framework C# 5 compiler.
// Keep this file C# 5 compatible: no string interpolation, no "?.", no expression-bodied members,
// no "out var", no nameof. Do not use System.Core types (HashSet, LINQ): Add-Type does not reference it.
//
// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Parviz Yahyayev <parvizyahyayev@gmail.com>

using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace WinTriage
{
    internal static class NativeMethods
    {
        internal const uint GENERIC_READ = 0x80000000;
        internal const uint GENERIC_WRITE = 0x40000000;
        internal const uint FILE_READ_ATTRIBUTES = 0x0080;
        internal const uint FILE_WRITE_ATTRIBUTES = 0x0100;
        internal const uint FILE_SHARE_READ = 0x1;
        internal const uint FILE_SHARE_WRITE = 0x2;
        internal const uint FILE_SHARE_DELETE = 0x4;
        internal const uint CREATE_NEW = 1;
        internal const uint OPEN_EXISTING = 3;
        internal const uint FILE_ATTRIBUTE_NORMAL = 0x80;
        internal const uint FILE_FLAG_BACKUP_SEMANTICS = 0x02000000;
        internal const uint FILE_FLAG_SEQUENTIAL_SCAN = 0x08000000;
        internal const uint FILE_BEGIN = 0;
        internal const int FileBasicInfo = 0;
        internal const uint TOKEN_ADJUST_PRIVILEGES = 0x0020;
        internal const uint TOKEN_QUERY = 0x0008;
        internal const uint SE_PRIVILEGE_ENABLED = 0x00000002;

        [StructLayout(LayoutKind.Sequential)]
        internal struct FILE_BASIC_INFO
        {
            public long CreationTime;
            public long LastAccessTime;
            public long LastWriteTime;
            public long ChangeTime;
            public uint FileAttributes;
            public uint Padding; // native struct is 40 bytes (8-byte aligned)
        }

        [StructLayout(LayoutKind.Sequential)]
        internal struct LUID
        {
            public uint LowPart;
            public int HighPart;
        }

        [StructLayout(LayoutKind.Sequential)]
        internal struct TOKEN_PRIVILEGES
        {
            public uint PrivilegeCount;
            public LUID Luid;
            public uint Attributes;
        }

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        internal static extern SafeFileHandle CreateFileW(string lpFileName, uint dwDesiredAccess, uint dwShareMode,
            IntPtr lpSecurityAttributes, uint dwCreationDisposition, uint dwFlagsAndAttributes, IntPtr hTemplateFile);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static extern bool SetFileTime(SafeFileHandle hFile, IntPtr lpCreationTime, ref long lpLastAccessTime, IntPtr lpLastWriteTime);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static extern bool GetFileInformationByHandleEx(SafeFileHandle hFile, int fileInformationClass,
            out FILE_BASIC_INFO lpFileInformation, uint dwBufferSize);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static extern bool SetFilePointerEx(SafeFileHandle hFile, long liDistanceToMove, out long lpNewFilePointer, uint dwMoveMethod);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static extern bool ReadFile(SafeFileHandle hFile, byte[] lpBuffer, int nNumberOfBytesToRead,
            out int lpNumberOfBytesRead, IntPtr lpOverlapped);

        [DllImport("kernel32.dll")]
        internal static extern IntPtr GetCurrentProcess();

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static extern bool CloseHandle(IntPtr hObject);

        [DllImport("advapi32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static extern bool OpenProcessToken(IntPtr processHandle, uint desiredAccess, out IntPtr tokenHandle);

        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static extern bool LookupPrivilegeValueW(string lpSystemName, string lpName, out LUID lpLuid);

        [DllImport("advapi32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static extern bool AdjustTokenPrivileges(IntPtr tokenHandle, [MarshalAs(UnmanagedType.Bool)] bool disableAllPrivileges,
            ref TOKEN_PRIVILEGES newState, uint bufferLength, IntPtr previousState, IntPtr returnLength);
    }

    /// <summary>Thrown when a stream is larger than the configured limit. Nothing is written in that case.</summary>
    public class SizeLimitException : IOException
    {
        public SizeLimitException(string message) : base(message) { }
    }

    public static class Privilege
    {
        /// <summary>Enables a privilege (e.g. SeBackupPrivilege) on the process token. Returns false if not held.</summary>
        public static bool Enable(string name)
        {
            IntPtr token;
            if (!NativeMethods.OpenProcessToken(NativeMethods.GetCurrentProcess(),
                    NativeMethods.TOKEN_ADJUST_PRIVILEGES | NativeMethods.TOKEN_QUERY, out token))
            {
                return false;
            }
            try
            {
                NativeMethods.LUID luid;
                if (!NativeMethods.LookupPrivilegeValueW(null, name, out luid)) return false;
                NativeMethods.TOKEN_PRIVILEGES tp = new NativeMethods.TOKEN_PRIVILEGES();
                tp.PrivilegeCount = 1;
                tp.Luid = luid;
                tp.Attributes = NativeMethods.SE_PRIVILEGE_ENABLED;
                if (!NativeMethods.AdjustTokenPrivileges(token, false, ref tp, 0, IntPtr.Zero, IntPtr.Zero)) return false;
                // ERROR_NOT_ALL_ASSIGNED (1300) means the token does not hold the privilege.
                return Marshal.GetLastWin32Error() == 0;
            }
            finally
            {
                NativeMethods.CloseHandle(token);
            }
        }
    }

    public static class FileOps
    {
        private const int CopyBufferSize = 1 << 20;

        public static string ToLongPath(string path)
        {
            if (string.IsNullOrEmpty(path)) return path;
            if (path.StartsWith(@"\\?\", StringComparison.Ordinal) || path.StartsWith(@"\\.\", StringComparison.Ordinal)) return path;
            if (path.StartsWith(@"\\", StringComparison.Ordinal)) return @"\\?\UNC\" + path.Substring(2);
            return @"\\?\" + path;
        }

        private static Win32Exception LastError(string what, string path)
        {
            int err = Marshal.GetLastWin32Error();
            string text = new Win32Exception(err).Message;
            return new Win32Exception(err, what + " failed (win32 " + err + ": " + text + "): " + path);
        }

        internal static SafeFileHandle OpenSource(string source, bool preserveAccessTime)
        {
            string p = ToLongPath(source);
            uint share = NativeMethods.FILE_SHARE_READ | NativeMethods.FILE_SHARE_WRITE | NativeMethods.FILE_SHARE_DELETE;
            uint flags = NativeMethods.FILE_FLAG_BACKUP_SEMANTICS | NativeMethods.FILE_FLAG_SEQUENTIAL_SCAN;
            SafeFileHandle h;
            if (preserveAccessTime)
            {
                h = NativeMethods.CreateFileW(p, NativeMethods.GENERIC_READ | NativeMethods.FILE_WRITE_ATTRIBUTES, share,
                    IntPtr.Zero, NativeMethods.OPEN_EXISTING, flags, IntPtr.Zero);
                if (!h.IsInvalid)
                {
                    // FILETIME 0xFFFFFFFF:FFFFFFFF = "do not update last-access time for I/O on this handle".
                    // Nothing is written to the file; this only suppresses the implicit atime update.
                    long keep = -1;
                    NativeMethods.SetFileTime(h, IntPtr.Zero, ref keep, IntPtr.Zero);
                    return h;
                }
                h.Dispose();
            }
            h = NativeMethods.CreateFileW(p, NativeMethods.GENERIC_READ, share, IntPtr.Zero, NativeMethods.OPEN_EXISTING, flags, IntPtr.Zero);
            if (h.IsInvalid)
            {
                Win32Exception ex = LastError("Open source", source);
                h.Dispose();
                throw ex;
            }
            return h;
        }

        internal static FileStream CreateDestination(string dest)
        {
            SafeFileHandle h = NativeMethods.CreateFileW(ToLongPath(dest), NativeMethods.GENERIC_WRITE, NativeMethods.FILE_SHARE_READ,
                IntPtr.Zero, NativeMethods.CREATE_NEW, NativeMethods.FILE_ATTRIBUTE_NORMAL, IntPtr.Zero);
            if (h.IsInvalid)
            {
                Win32Exception ex = LastError("Create destination", dest);
                h.Dispose();
                throw ex;
            }
            return new FileStream(h, FileAccess.Write, CopyBufferSize, false);
        }

        /// <summary>Copies a file that may be open by other processes. Never overwrites the destination.</summary>
        public static long Copy(string source, string dest, bool preserveAccessTime)
        {
            using (SafeFileHandle hs = OpenSource(source, preserveAccessTime))
            using (FileStream src = new FileStream(hs, FileAccess.Read, CopyBufferSize, false))
            using (FileStream dst = CreateDestination(dest))
            {
                byte[] buf = new byte[CopyBufferSize];
                long total = 0;
                int n;
                while ((n = src.Read(buf, 0, buf.Length)) > 0)
                {
                    dst.Write(buf, 0, n);
                    total += n;
                }
                dst.Flush();
                return total;
            }
        }

        /// <summary>
        /// Returns { created, modified, accessed, entry_modified } as UTC FILETIME values, read through a handle
        /// opened with FILE_READ_ATTRIBUTES only (works on locked files, does not touch timestamps). Null on failure.
        /// </summary>
        public static long[] GetTimes(string path)
        {
            using (SafeFileHandle h = NativeMethods.CreateFileW(ToLongPath(path), NativeMethods.FILE_READ_ATTRIBUTES,
                NativeMethods.FILE_SHARE_READ | NativeMethods.FILE_SHARE_WRITE | NativeMethods.FILE_SHARE_DELETE,
                IntPtr.Zero, NativeMethods.OPEN_EXISTING, NativeMethods.FILE_FLAG_BACKUP_SEMANTICS, IntPtr.Zero))
            {
                if (h.IsInvalid) return null;
                NativeMethods.FILE_BASIC_INFO info;
                uint size = (uint)Marshal.SizeOf(typeof(NativeMethods.FILE_BASIC_INFO));
                if (!NativeMethods.GetFileInformationByHandleEx(h, NativeMethods.FileBasicInfo, out info, size)) return null;
                return new long[] { info.CreationTime, info.LastWriteTime, info.LastAccessTime, info.ChangeTime };
            }
        }
    }

    public sealed class RawCopyResult
    {
        public long BytesWritten;
        public long LogicalSize;
        public long SparseBytesSkipped;
        public long FirstDataOffset = -1;
        public bool Resident;
        /// <summary>$STANDARD_INFORMATION { created, modified, accessed, mft_changed } as UTC FILETIME; may be null.</summary>
        public long[] SiTimes;
        public string Notes = "";
    }

    internal sealed class DataRun
    {
        public long Vcn;
        public long Lcn;
        public long Length;
        public bool Sparse;

        public DataRun(long vcn, long lcn, long length, bool sparse)
        {
            Vcn = vcn; Lcn = lcn; Length = length; Sparse = sparse;
        }
    }

    internal sealed class NtfsAttribute
    {
        public uint Type;
        public string Name = "";
        public bool NonResident;
        public ushort Flags;
        public byte[] ResidentData;
        public long StartVcn;
        public long LastVcn;
        public long AllocatedSize;
        public long RealSize;
        public long InitializedSize;
        public List<DataRun> Runs;
    }

    internal sealed class StreamInfo
    {
        public bool NonResident;
        public byte[] Resident;
        public List<DataRun> Runs;
        public long RealSize;
        public long InitializedSize;
        public ushort Flags;
        public long[] SiTimes;
    }

    /// <summary>
    /// Read-only raw NTFS reader. Opens \\.\X: with GENERIC_READ and never writes to the volume.
    /// All on-disk structures are treated as untrusted: every offset/length is bounds-checked and all
    /// allocations are capped so a corrupted or hostile MFT cannot trigger unbounded memory use.
    /// </summary>
    public sealed class NtfsVolume : IDisposable
    {
        private const uint AttrStandardInformation = 0x10;
        private const uint AttrAttributeList = 0x20;
        private const uint AttrData = 0x80;
        private const uint AttrIndexRoot = 0x90;
        private const uint AttrIndexAllocation = 0xA0;
        private const uint AttrEnd = 0xFFFFFFFF;

        private const int MaxRecordSize = 65536;
        private const int MaxAttributesPerRecord = 512;
        private const int MaxRunsPerStream = 2000000;
        private const int MaxExtensionRecords = 8192;
        private const int MaxAttributeListSize = 16 * 1024 * 1024;
        private const int MaxIndexBlockSize = 65536;
        private const int MaxPathDepth = 64;
        private const long MaxDirectoryAllocation = 1L << 30;
        private const long MaxVcn = 1L << 52;
        private const int CopyChunk = 4 * 1024 * 1024;
        private const long RefMask = 0x0000FFFFFFFFFFFFL;

        private readonly object _sync = new object();
        private SafeFileHandle _handle;
        private List<DataRun> _mftRuns;

        public string Drive { get; private set; }
        public int BytesPerSector { get; private set; }
        public int BytesPerCluster { get; private set; }
        public int MftRecordSize { get; private set; }
        public long TotalClusters { get; private set; }
        public long MftStartLcn { get; private set; }

        public NtfsVolume(string drive)
        {
            if (string.IsNullOrEmpty(drive)) throw new ArgumentException("drive is empty");
            string letter = drive.Substring(0, 1).ToUpperInvariant();
            if (letter[0] < 'A' || letter[0] > 'Z') throw new ArgumentException("Invalid drive letter: " + drive);
            Drive = letter;

            _handle = NativeMethods.CreateFileW(@"\\.\" + letter + ":", NativeMethods.GENERIC_READ,
                NativeMethods.FILE_SHARE_READ | NativeMethods.FILE_SHARE_WRITE, IntPtr.Zero, NativeMethods.OPEN_EXISTING, 0, IntPtr.Zero);
            if (_handle.IsInvalid)
            {
                int e = Marshal.GetLastWin32Error();
                throw new Win32Exception(e, "Cannot open volume " + letter + ": for raw read (win32 " + e + ")");
            }

            try
            {
                ParseBootSector(ReadDirect(0, 4096));

                // Bootstrap: read MFT record 0 straight from the boot sector location.
                byte[] rec0 = ReadAligned(MftStartLcn * BytesPerCluster, MftRecordSize);
                CheckSignature(rec0, "FILE", 0);
                ApplyFixup(rec0);
                NtfsAttribute data0 = null;
                foreach (NtfsAttribute a in ParseAttributes(rec0, 0))
                {
                    if (a.Type == AttrData && a.Name.Length == 0 && a.NonResident) { data0 = a; break; }
                }
                if (data0 == null || data0.StartVcn != 0) throw new InvalidDataException("$MFT has no usable non-resident $DATA attribute");
                _mftRuns = data0.Runs;

                // Full run list (covers an $MFT whose $DATA is split across extension records).
                _mftRuns = GetStream(0, "").Runs;
            }
            catch
            {
                _handle.Dispose();
                throw;
            }
        }

        private void ParseBootSector(byte[] boot)
        {
            if (Encoding.ASCII.GetString(boot, 3, 8) != "NTFS    ") throw new InvalidDataException("Volume " + Drive + ": is not NTFS");
            int bps = BitConverter.ToUInt16(boot, 0x0B);
            if (bps < 256 || bps > 4096 || (bps & (bps - 1)) != 0) throw new InvalidDataException("Bad bytes per sector: " + bps);
            int spcRaw = boot[0x0D];
            long spc = spcRaw <= 0x80 ? spcRaw : (1L << (256 - spcRaw));
            if (spc <= 0 || spc > 65536) throw new InvalidDataException("Bad sectors per cluster: " + spcRaw);
            long bpc = bps * spc;
            if (bpc > 2 * 1024 * 1024) throw new InvalidDataException("Cluster size too large: " + bpc);
            long totalSectors = BitConverter.ToInt64(boot, 0x28);
            long mftLcn = BitConverter.ToInt64(boot, 0x30);
            int cpr = unchecked((sbyte)boot[0x40]);
            long recSize = cpr > 0 ? cpr * bpc : (cpr >= -31 ? (1L << (-cpr)) : 0);
            if (recSize < 256 || recSize > MaxRecordSize || (recSize % 512) != 0) throw new InvalidDataException("Bad MFT record size: " + recSize);
            if (totalSectors <= 0) throw new InvalidDataException("Bad total sector count");

            BytesPerSector = bps;
            BytesPerCluster = (int)bpc;
            MftRecordSize = (int)recSize;
            TotalClusters = totalSectors / spc;
            if (mftLcn <= 0 || mftLcn >= TotalClusters) throw new InvalidDataException("Bad $MFT start cluster: " + mftLcn);
            MftStartLcn = mftLcn;
        }

        // ------------------------------------------------------------------ low level I/O

        private byte[] ReadDirect(long offset, int count)
        {
            if (offset < 0 || count <= 0) throw new ArgumentOutOfRangeException("offset");
            byte[] buf = new byte[count];
            lock (_sync)
            {
                long newPos;
                if (!NativeMethods.SetFilePointerEx(_handle, offset, out newPos, NativeMethods.FILE_BEGIN))
                    throw new Win32Exception(Marshal.GetLastWin32Error(), "Seek failed at volume offset " + offset);
                int read;
                if (!NativeMethods.ReadFile(_handle, buf, count, out read, IntPtr.Zero))
                    throw new Win32Exception(Marshal.GetLastWin32Error(), "Read failed at volume offset " + offset);
                if (read != count) throw new EndOfStreamException("Short read at volume offset " + offset);
            }
            return buf;
        }

        private byte[] ReadAligned(long offset, int count)
        {
            if (offset < 0 || count < 0) throw new ArgumentOutOfRangeException("offset");
            if (count == 0) return new byte[0];
            int bps = BytesPerSector > 0 ? BytesPerSector : 4096;
            long start = offset - (offset % bps);
            long end = offset + count;
            long alignedEnd = ((end + bps - 1) / bps) * bps;
            long len = alignedEnd - start;
            if (len > int.MaxValue) throw new ArgumentOutOfRangeException("count");
            byte[] raw = ReadDirect(start, (int)len);
            if (start == offset && len == count) return raw;
            byte[] result = new byte[count];
            Buffer.BlockCopy(raw, (int)(offset - start), result, 0, count);
            return result;
        }

        private static DataRun FindRun(List<DataRun> runs, long vcn)
        {
            int lo = 0, hi = runs.Count - 1;
            while (lo <= hi)
            {
                int mid = lo + ((hi - lo) / 2);
                DataRun r = runs[mid];
                if (vcn < r.Vcn) hi = mid - 1;
                else if (vcn >= r.Vcn + r.Length) lo = mid + 1;
                else return r;
            }
            return null;
        }

        /// <summary>Reads 'count' bytes at virtual offset of a non-resident stream; bytes beyond validLength are zero.</summary>
        private byte[] ReadVirtual(List<DataRun> runs, long offset, int count, long validLength)
        {
            byte[] result = new byte[count];
            long bpc = BytesPerCluster;
            int done = 0;
            while (done < count)
            {
                long pos = offset + done;
                if (pos >= validLength) break;
                long vcn = pos / bpc;
                DataRun run = FindRun(runs, vcn);
                if (run == null) throw new InvalidDataException("VCN " + vcn + " is not mapped by the data runs");
                long runEndByte = (run.Vcn + run.Length) * bpc;
                long chunkL = Math.Min((long)(count - done), runEndByte - pos);
                chunkL = Math.Min(chunkL, validLength - pos);
                int chunk = (int)chunkL;
                if (chunk <= 0) break;
                if (!run.Sparse)
                {
                    long diskOffset = run.Lcn * bpc + (pos - run.Vcn * bpc);
                    byte[] part = ReadAligned(diskOffset, chunk);
                    Buffer.BlockCopy(part, 0, result, done, chunk);
                }
                done += chunk;
            }
            return result;
        }

        // ------------------------------------------------------------------ record parsing

        private static void CheckSignature(byte[] buf, string sig, long where)
        {
            if (buf.Length < 4 || buf[0] != (byte)sig[0] || buf[1] != (byte)sig[1] || buf[2] != (byte)sig[2] || buf[3] != (byte)sig[3])
                throw new InvalidDataException("Missing '" + sig + "' signature at " + where);
        }

        /// <summary>Applies the NTFS update sequence array (512-byte stride). Throws on torn writes.</summary>
        private static void ApplyFixup(byte[] buf)
        {
            if (buf.Length < 48) throw new InvalidDataException("Record too short");
            int usaOffset = BitConverter.ToUInt16(buf, 4);
            int usaCount = BitConverter.ToUInt16(buf, 6);
            if (usaCount < 2 || usaOffset < 8 || usaOffset + usaCount * 2 > buf.Length || (usaCount - 1) * 512 > buf.Length)
                throw new InvalidDataException("Invalid update sequence array");
            byte u0 = buf[usaOffset];
            byte u1 = buf[usaOffset + 1];
            for (int i = 1; i < usaCount; i++)
            {
                int pos = i * 512 - 2;
                if (buf[pos] != u0 || buf[pos + 1] != u1)
                    throw new InvalidDataException("Update sequence mismatch (torn write) in sector " + i);
                buf[pos] = buf[usaOffset + 2 * i];
                buf[pos + 1] = buf[usaOffset + 2 * i + 1];
            }
        }

        private byte[] ReadMftRecord(long recordNumber)
        {
            if (recordNumber < 0 || recordNumber > RefMask) throw new ArgumentOutOfRangeException("recordNumber");
            byte[] rec = ReadVirtual(_mftRuns, recordNumber * MftRecordSize, MftRecordSize, long.MaxValue);
            CheckSignature(rec, "FILE", recordNumber);
            ApplyFixup(rec);
            return rec;
        }

        private List<DataRun> DecodeRuns(byte[] rec, int start, int end, long startVcn)
        {
            List<DataRun> runs = new List<DataRun>();
            long vcn = startVcn;
            long lcn = 0;
            int p = start;
            if (end > rec.Length) end = rec.Length;
            while (p < end)
            {
                byte header = rec[p];
                if (header == 0) break;
                int lenSize = header & 0x0F;
                int offSize = (header >> 4) & 0x0F;
                if (lenSize == 0 || lenSize > 8 || offSize > 8 || p + 1 + lenSize + offSize > end)
                    throw new InvalidDataException("Malformed data run header at offset " + p);

                long length = 0;
                for (int i = 0; i < lenSize; i++) length |= ((long)rec[p + 1 + i]) << (8 * i);
                if (length <= 0 || length > MaxVcn) throw new InvalidDataException("Bad data run length " + length);

                bool sparse = offSize == 0;
                if (!sparse)
                {
                    long delta = 0;
                    for (int i = 0; i < offSize; i++) delta |= ((long)rec[p + 1 + lenSize + i]) << (8 * i);
                    if (offSize < 8 && (rec[p + lenSize + offSize] & 0x80) != 0) delta |= -1L << (8 * offSize);
                    lcn += delta;
                    if (lcn < 0 || lcn + length > TotalClusters)
                        throw new InvalidDataException("Data run points outside the volume (lcn " + lcn + ", length " + length + ")");
                }
                runs.Add(new DataRun(vcn, sparse ? -1 : lcn, length, sparse));
                vcn += length;
                if (vcn > MaxVcn) throw new InvalidDataException("VCN overflow in data runs");
                if (runs.Count > MaxRunsPerStream) throw new InvalidDataException("Too many data runs");
                p += 1 + lenSize + offSize;
            }
            return runs;
        }

        private List<NtfsAttribute> ParseAttributes(byte[] rec, long recNo)
        {
            List<NtfsAttribute> list = new List<NtfsAttribute>();
            int firstAttr = BitConverter.ToUInt16(rec, 0x14);
            long usedL = BitConverter.ToUInt32(rec, 0x18);
            int used = (int)Math.Min(usedL, (long)rec.Length);
            int p = firstAttr;
            int guard = 0;
            while (p >= 0 && p + 8 <= used)
            {
                if (++guard > MaxAttributesPerRecord) throw new InvalidDataException("Too many attributes in record " + recNo);
                uint type = BitConverter.ToUInt32(rec, p);
                if (type == AttrEnd) break;
                long lenL = BitConverter.ToUInt32(rec, p + 4);
                if (lenL < 16 || lenL > used - p) throw new InvalidDataException("Bad attribute length in record " + recNo);
                int len = (int)lenL;

                NtfsAttribute a = new NtfsAttribute();
                a.Type = type;
                a.NonResident = rec[p + 8] != 0;
                int nameLen = rec[p + 9];
                int nameOff = BitConverter.ToUInt16(rec, p + 10);
                a.Flags = BitConverter.ToUInt16(rec, p + 12);
                if (nameLen > 0)
                {
                    if (nameOff + nameLen * 2 > len) throw new InvalidDataException("Bad attribute name in record " + recNo);
                    a.Name = Encoding.Unicode.GetString(rec, p + nameOff, nameLen * 2);
                }

                if (!a.NonResident)
                {
                    if (len < 24) throw new InvalidDataException("Short resident attribute in record " + recNo);
                    long cLen = BitConverter.ToUInt32(rec, p + 16);
                    int cOff = BitConverter.ToUInt16(rec, p + 20);
                    if (cOff + cLen > len) throw new InvalidDataException("Resident attribute overruns record " + recNo);
                    a.ResidentData = new byte[cLen];
                    Buffer.BlockCopy(rec, p + cOff, a.ResidentData, 0, (int)cLen);
                    a.RealSize = cLen;
                    a.InitializedSize = cLen;
                    a.AllocatedSize = cLen;
                }
                else
                {
                    if (len < 64) throw new InvalidDataException("Short non-resident attribute in record " + recNo);
                    a.StartVcn = BitConverter.ToInt64(rec, p + 16);
                    a.LastVcn = BitConverter.ToInt64(rec, p + 24);
                    int runOff = BitConverter.ToUInt16(rec, p + 32);
                    a.AllocatedSize = BitConverter.ToInt64(rec, p + 40);
                    a.RealSize = BitConverter.ToInt64(rec, p + 48);
                    a.InitializedSize = BitConverter.ToInt64(rec, p + 56);
                    if (a.StartVcn < 0 || a.StartVcn > MaxVcn || a.RealSize < 0 || a.InitializedSize < 0 || a.AllocatedSize < 0)
                        throw new InvalidDataException("Bad non-resident header in record " + recNo);
                    if (runOff < 64 || runOff >= len) throw new InvalidDataException("Bad run list offset in record " + recNo);
                    a.Runs = DecodeRuns(rec, p + runOff, p + len, a.StartVcn);
                }
                list.Add(a);
                p += len;
            }
            return list;
        }

        /// <summary>Attributes of a file record including those stored in extension records ($ATTRIBUTE_LIST).</summary>
        private List<NtfsAttribute> GetAllAttributes(long recNo)
        {
            byte[] rec = ReadMftRecord(recNo);
            List<NtfsAttribute> attrs = ParseAttributes(rec, recNo);
            NtfsAttribute attrList = null;
            foreach (NtfsAttribute a in attrs)
            {
                if (a.Type == AttrAttributeList) { attrList = a; break; }
            }
            if (attrList == null) return attrs;

            byte[] listData;
            if (!attrList.NonResident)
            {
                listData = attrList.ResidentData;
            }
            else
            {
                if (attrList.RealSize > MaxAttributeListSize) throw new InvalidDataException("Attribute list too large in record " + recNo);
                listData = ReadVirtual(attrList.Runs, 0, (int)attrList.RealSize, attrList.InitializedSize);
            }

            Dictionary<long, bool> ext = new Dictionary<long, bool>();
            List<long> order = new List<long>();
            int p = 0;
            while (p + 26 <= listData.Length)
            {
                int entryLen = BitConverter.ToUInt16(listData, p + 4);
                if (entryLen < 26 || p + entryLen > listData.Length) break;
                long refNo = BitConverter.ToInt64(listData, p + 16) & RefMask;
                if (refNo != recNo && !ext.ContainsKey(refNo))
                {
                    ext[refNo] = true;
                    order.Add(refNo);
                    if (order.Count > MaxExtensionRecords) throw new InvalidDataException("Too many extension records for " + recNo);
                }
                p += entryLen;
            }

            List<NtfsAttribute> result = new List<NtfsAttribute>(attrs);
            foreach (long extNo in order)
            {
                byte[] er = ReadMftRecord(extNo);
                long baseRef = BitConverter.ToInt64(er, 0x20) & RefMask;
                if (baseRef != recNo) continue; // stale list entry
                result.AddRange(ParseAttributes(er, extNo));
            }
            return result;
        }

        private static List<DataRun> MergeExtents(List<NtfsAttribute> parts)
        {
            parts.Sort(delegate(NtfsAttribute x, NtfsAttribute y) { return x.StartVcn.CompareTo(y.StartVcn); });
            if (parts.Count == 0 || parts[0].StartVcn != 0) throw new InvalidDataException("First extent of non-resident attribute is missing");
            List<DataRun> runs = new List<DataRun>();
            long expected = 0;
            foreach (NtfsAttribute part in parts)
            {
                if (!part.NonResident || part.Runs == null) continue;
                foreach (DataRun r in part.Runs)
                {
                    if (r.Vcn != expected) throw new InvalidDataException("Non-contiguous VCNs in data runs");
                    runs.Add(r);
                    expected = r.Vcn + r.Length;
                    if (runs.Count > MaxRunsPerStream) throw new InvalidDataException("Too many data runs");
                }
            }
            return runs;
        }

        private StreamInfo GetStream(long recNo, string streamName)
        {
            string wanted = streamName == null ? "" : streamName;
            List<NtfsAttribute> attrs = GetAllAttributes(recNo);
            StreamInfo si = new StreamInfo();
            List<NtfsAttribute> parts = new List<NtfsAttribute>();
            foreach (NtfsAttribute a in attrs)
            {
                if (a.Type == AttrStandardInformation && a.ResidentData != null && a.ResidentData.Length >= 32 && si.SiTimes == null)
                {
                    byte[] d = a.ResidentData;
                    // on-disk order: created, modified, mft_changed, accessed
                    si.SiTimes = new long[] { BitConverter.ToInt64(d, 0), BitConverter.ToInt64(d, 8), BitConverter.ToInt64(d, 24), BitConverter.ToInt64(d, 16) };
                }
                if (a.Type == AttrData && string.Equals(a.Name, wanted, StringComparison.OrdinalIgnoreCase)) parts.Add(a);
            }
            if (parts.Count == 0) throw new FileNotFoundException("Stream '" + wanted + "' not found in MFT record " + recNo);

            if (!parts[0].NonResident)
            {
                si.NonResident = false;
                si.Resident = parts[0].ResidentData;
                si.RealSize = si.Resident.Length;
                si.InitializedSize = si.RealSize;
                si.Flags = parts[0].Flags;
                return si;
            }

            si.Runs = MergeExtents(parts);
            NtfsAttribute first = parts[0];
            si.NonResident = true;
            si.RealSize = first.RealSize;
            si.InitializedSize = Math.Min(first.InitializedSize, first.RealSize);
            si.Flags = first.Flags;
            return si;
        }

        // ------------------------------------------------------------------ directory lookup

        private bool IsLiveRecord(long recNo, int seq)
        {
            try
            {
                byte[] rec = ReadMftRecord(recNo);
                int flags = BitConverter.ToUInt16(rec, 0x16);
                int recSeq = BitConverter.ToUInt16(rec, 0x10);
                return (flags & 0x01) != 0 && (seq == 0 || recSeq == seq);
            }
            catch (InvalidDataException)
            {
                return false;
            }
        }

        private long ScanIndexEntries(byte[] buf, int headerOff, int limit, string name, long dirRec)
        {
            if (headerOff + 16 > buf.Length) return -1;
            long entriesOff = BitConverter.ToUInt32(buf, headerOff);
            long totalSize = BitConverter.ToUInt32(buf, headerOff + 4);
            long pL = headerOff + entriesOff;
            long endL = Math.Min(Math.Min(headerOff + totalSize, (long)limit), (long)buf.Length);
            if (pL < 0 || pL >= endL) return -1;
            int p = (int)pL;
            int end = (int)endL;
            int guard = 0;
            while (p + 16 <= end && guard++ < 100000)
            {
                long fileRef = BitConverter.ToInt64(buf, p);
                int entryLen = BitConverter.ToUInt16(buf, p + 8);
                int keyLen = BitConverter.ToUInt16(buf, p + 10);
                int flags = BitConverter.ToUInt16(buf, p + 12);
                if (entryLen < 16 || p + entryLen > end) break;
                if ((flags & 0x02) != 0) break; // last entry carries no key
                if (keyLen >= 0x42 && p + 16 + keyLen <= end)
                {
                    int fn = p + 16;
                    int nlen = buf[fn + 0x40];
                    if (fn + 0x42 + nlen * 2 <= end)
                    {
                        string entryName = Encoding.Unicode.GetString(buf, fn + 0x42, nlen * 2);
                        if (string.Equals(entryName, name, StringComparison.OrdinalIgnoreCase))
                        {
                            long recNo = fileRef & RefMask;
                            int seq = (int)((fileRef >> 48) & 0xFFFF);
                            long parent = BitConverter.ToInt64(buf, fn) & RefMask;
                            if (parent == dirRec && IsLiveRecord(recNo, seq)) return recNo;
                        }
                    }
                }
                p += entryLen;
            }
            return -1;
        }

        private long FindInDirectory(long dirRec, string name)
        {
            List<NtfsAttribute> attrs = GetAllAttributes(dirRec);
            NtfsAttribute root = null;
            List<NtfsAttribute> alloc = new List<NtfsAttribute>();
            foreach (NtfsAttribute a in attrs)
            {
                if (a.Type == AttrIndexRoot && a.Name == "$I30") root = a;
                else if (a.Type == AttrIndexAllocation && a.Name == "$I30" && a.NonResident) alloc.Add(a);
            }
            if (root == null || root.ResidentData == null || root.ResidentData.Length < 32)
                throw new InvalidDataException("MFT record " + dirRec + " is not a directory");

            byte[] ir = root.ResidentData;
            long blockSizeL = BitConverter.ToUInt32(ir, 8);
            long hit = ScanIndexEntries(ir, 16, ir.Length, name, dirRec);
            if (hit >= 0) return hit;
            if (alloc.Count == 0) return -1;
            if (blockSizeL < 512 || blockSizeL > MaxIndexBlockSize) throw new InvalidDataException("Bad index block size " + blockSizeL);
            int blockSize = (int)blockSizeL;

            List<DataRun> runs = MergeExtents(alloc);
            long realSize = alloc[0].RealSize;
            if (realSize > MaxDirectoryAllocation) throw new InvalidDataException("Directory index too large");

            // Linear scan of every INDX block; stale entries are rejected by the parent/sequence/in-use checks.
            for (long off = 0; off + blockSize <= realSize; off += blockSize)
            {
                byte[] blk;
                try
                {
                    blk = ReadVirtual(runs, off, blockSize, realSize);
                    CheckSignature(blk, "INDX", off);
                    ApplyFixup(blk);
                }
                catch (InvalidDataException)
                {
                    continue;
                }
                long h = ScanIndexEntries(blk, 0x18, blockSize, name, dirRec);
                if (h >= 0) return h;
            }
            return -1;
        }

        /// <summary>Resolves "\Windows\System32\config\SAM" (drive prefix optional) to an MFT record number.</summary>
        public long ResolvePath(string path)
        {
            if (path == null) throw new ArgumentNullException("path");
            string p = path.Replace('/', '\\').Trim();
            if (p.Length >= 2 && p[1] == ':') p = p.Substring(2);
            string[] parts = p.Split(new char[] { '\\' }, StringSplitOptions.RemoveEmptyEntries);
            if (parts.Length == 0) return 5;
            if (parts.Length > MaxPathDepth) throw new ArgumentException("Path too deep: " + path);
            if (parts.Length == 1)
            {
                string top = parts[0].ToUpperInvariant();
                if (top == "$MFT") return 0;
                if (top == "$MFTMIRR") return 1;
                if (top == "$LOGFILE") return 2;
                if (top == "$VOLUME") return 3;
                if (top == "$ATTRDEF") return 4;
                if (top == "$BITMAP") return 6;
                if (top == "$BOOT") return 7;
                if (top == "$BADCLUS") return 8;
                if (top == "$SECURE") return 9;
                if (top == "$UPCASE") return 10;
                if (top == "$EXTEND") return 11;
            }
            long current = 5; // root directory
            for (int i = 0; i < parts.Length; i++)
            {
                if (parts[i] == "." || parts[i] == "..") throw new ArgumentException("Relative path components are not allowed");
                long next = (i == 0 && string.Equals(parts[i], "$Extend", StringComparison.OrdinalIgnoreCase)) ? 11 : FindInDirectory(current, parts[i]);
                if (next < 0) throw new FileNotFoundException("Not found on raw volume: " + path);
                current = next;
            }
            return current;
        }

        // ------------------------------------------------------------------ copy

        /// <summary>
        /// Copies a $DATA stream ("" = unnamed) of an MFT record to destPath (created new, never overwritten).
        /// skipSparse=true omits sparse ranges (e.g. the leading hole of $UsnJrnl:$J) instead of writing zeros;
        /// USN records carry their own absolute offsets, so parsers are unaffected.
        /// maxBytes &gt; 0 aborts with SizeLimitException before anything is written.
        /// </summary>
        public RawCopyResult CopyStream(long recordNumber, string streamName, string destPath, bool skipSparse, long maxBytes)
        {
            StreamInfo si = GetStream(recordNumber, streamName);
            RawCopyResult res = new RawCopyResult();
            res.SiTimes = si.SiTimes;
            res.LogicalSize = si.RealSize;
            if ((si.Flags & 0x00FF) != 0) throw new NotSupportedException("Stream is NTFS-compressed; raw copy of compressed data is not supported");
            if ((si.Flags & 0x4000) != 0) res.Notes += "EFS-encrypted: raw ciphertext copied; ";

            if (!si.NonResident)
            {
                if (maxBytes > 0 && si.Resident.Length > maxBytes) throw new SizeLimitException("Resident stream exceeds size limit");
                using (FileStream dstR = FileOps.CreateDestination(destPath))
                {
                    dstR.Write(si.Resident, 0, si.Resident.Length);
                }
                res.BytesWritten = si.Resident.Length;
                res.Resident = true;
                res.FirstDataOffset = 0;
                return res;
            }

            long bpc = BytesPerCluster;
            long toWrite = 0;
            long sparseBytes = 0;
            foreach (DataRun r in si.Runs)
            {
                long s = r.Vcn * bpc;
                if (s >= si.RealSize) break;
                long e = Math.Min((r.Vcn + r.Length) * bpc, si.RealSize);
                if (r.Sparse && skipSparse) sparseBytes += e - s; else toWrite += e - s;
            }
            if (maxBytes > 0 && toWrite > maxBytes)
                throw new SizeLimitException("Stream data size " + toWrite + " exceeds limit " + maxBytes);

            using (FileStream dst = FileOps.CreateDestination(destPath))
            {
                byte[] zeros = null;
                foreach (DataRun r in si.Runs)
                {
                    long s = r.Vcn * bpc;
                    if (s >= si.RealSize) break;
                    long e = Math.Min((r.Vcn + r.Length) * bpc, si.RealSize);
                    if (r.Sparse)
                    {
                        if (skipSparse) continue;
                        if (zeros == null) zeros = new byte[CopyChunk];
                        long left = e - s;
                        while (left > 0)
                        {
                            int n = (int)Math.Min((long)CopyChunk, left);
                            dst.Write(zeros, 0, n);
                            left -= n;
                            res.BytesWritten += n;
                        }
                        continue;
                    }
                    if (res.FirstDataOffset < 0) res.FirstDataOffset = s;
                    long pos = s;
                    while (pos < e)
                    {
                        int n = (int)Math.Min((long)CopyChunk, e - pos);
                        byte[] data;
                        if (pos >= si.InitializedSize)
                        {
                            data = new byte[n]; // beyond valid data length: defined as zero
                        }
                        else
                        {
                            data = ReadAligned(r.Lcn * bpc + (pos - s), n);
                            if (pos + n > si.InitializedSize)
                            {
                                int keep = (int)(si.InitializedSize - pos);
                                Array.Clear(data, keep, n - keep);
                            }
                        }
                        dst.Write(data, 0, n);
                        res.BytesWritten += n;
                        pos += n;
                    }
                }
                dst.Flush();
            }
            res.SparseBytesSkipped = sparseBytes;
            if (sparseBytes > 0) res.Notes += "sparse ranges omitted (" + sparseBytes + " bytes); ";
            return res;
        }

        public void Dispose()
        {
            if (_handle != null) _handle.Dispose();
        }
    }
}
