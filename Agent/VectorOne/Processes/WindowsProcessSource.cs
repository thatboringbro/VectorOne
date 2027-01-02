using System.Collections.Concurrent;
using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.Principal;
using System.Text;

namespace VectorOne.Processes;

/// <summary>Reads processes through Win32 so it works without administrator rights.</summary>
[SupportedOSPlatform("windows")]
public sealed class WindowsProcessSource : IProcessSource
{
    private const uint SnapshotProcesses = 0x2;
    private const uint QueryLimitedInformation = 0x1000;
    private const uint TokenQuery = 0x8;
    private const int CommandLineInformation = 60;
    private const int MaxCachedVersions = 2000;
    private const int MaxVersionText = 512;
    private static readonly IntPtr InvalidHandle = new(-1);
    private readonly ConcurrentDictionary<string, ProgramVersion> _versions = new(StringComparer.OrdinalIgnoreCase);

    public IReadOnlyList<ProcessEntry> List()
    {
        var snapshot = CreateToolhelp32Snapshot(SnapshotProcesses, 0);
        if (snapshot == InvalidHandle)
        {
            throw new Win32Exception();
        }
        try
        {
            var entries = new List<ProcessEntry>(400);
            var native = new ProcessEntry32 { Size = (uint)Marshal.SizeOf<ProcessEntry32>() };
            for (var found = Process32First(snapshot, ref native); found; found = Process32Next(snapshot, ref native))
            {
                // PID 0 is the idle pseudo-process.
                if (native.ProcessId != 0)
                {
                    entries.Add(new ProcessEntry(
                        (int)native.ProcessId,
                        (int)native.ParentProcessId,
                        native.ExeFile,
                        native.ParentProcessId.ToString()));
                }
            }
            return entries;
        }
        finally
        {
            CloseHandle(snapshot);
        }
    }

    public ProcessDetails? Describe(int pid)
    {
        var handle = OpenProcess(QueryLimitedInformation, false, (uint)pid);
        if (handle == IntPtr.Zero)
        {
            return null;
        }
        try
        {
            if (!GetProcessTimes(handle, out var created, out _, out _, out _) || created <= 0)
            {
                return null;
            }
            var imagePath = ReadImagePath(handle);
            return new ProcessDetails(
                DateTime.FromFileTimeUtc(created),
                imagePath,
                ReadCommandLine(handle),
                ReadUserName(handle),
                ReadVersion(imagePath));
        }
        finally
        {
            CloseHandle(handle);
        }
    }

    private ProgramVersion? ReadVersion(string imagePath)
    {
        // Opening a file on a network share would sign this computer in to that server.
        if (imagePath.Length == 0 || imagePath.StartsWith(@"\\", StringComparison.Ordinal))
        {
            return null;
        }
        try
        {
            // The size and time tell apart two programs that used the same path.
            var file = new FileInfo(imagePath);
            var key = $"{imagePath}|{file.Length}|{file.LastWriteTimeUtc.Ticks}";
            if (_versions.Count > MaxCachedVersions)
            {
                _versions.Clear();
            }
            return _versions.GetOrAdd(key, _ =>
            {
                var info = FileVersionInfo.GetVersionInfo(imagePath);
                return new ProgramVersion(
                    Clean(info.OriginalFilename), Clean(info.FileDescription), Clean(info.ProductName), Clean(info.CompanyName));
            });
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException)
        {
            return null;
        }
    }

    // Windows reports the original name of a translated program as "cmd.exe.mui".
    private static string? Clean(string? value)
    {
        value = value?.Trim();
        if (string.IsNullOrEmpty(value))
        {
            return null;
        }
        value = value.EndsWith(".mui", StringComparison.OrdinalIgnoreCase) ? value[..^4] : value;
        return value.Length <= MaxVersionText ? value : value[..MaxVersionText];
    }

    private static string ReadImagePath(IntPtr handle)
    {
        var buffer = new StringBuilder(32768);
        var size = (uint)buffer.Capacity;
        return QueryFullProcessImageName(handle, 0, buffer, ref size) ? buffer.ToString() : string.Empty;
    }

    private static string ReadCommandLine(IntPtr handle)
    {
        NtQueryInformationProcess(handle, CommandLineInformation, IntPtr.Zero, 0, out var length);
        if (length <= 0)
        {
            return string.Empty;
        }
        var buffer = Marshal.AllocHGlobal(length);
        try
        {
            if (NtQueryInformationProcess(handle, CommandLineInformation, buffer, length, out _) != 0)
            {
                return string.Empty;
            }
            // The buffer starts with a UNICODE_STRING: byte length, capacity, then a text pointer.
            var bytes = (ushort)Marshal.ReadInt16(buffer);
            var text = Marshal.ReadIntPtr(buffer, IntPtr.Size);
            return text == IntPtr.Zero ? string.Empty : Marshal.PtrToStringUni(text, bytes / 2);
        }
        finally
        {
            Marshal.FreeHGlobal(buffer);
        }
    }

    private static string ReadUserName(IntPtr handle)
    {
        if (!OpenProcessToken(handle, TokenQuery, out var token))
        {
            return string.Empty;
        }
        try
        {
            using var identity = new WindowsIdentity(token);
            return identity.Name;
        }
        catch (Exception ex) when (ex is ArgumentException or SystemException)
        {
            return string.Empty;
        }
        finally
        {
            CloseHandle(token);
        }
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct ProcessEntry32
    {
        public uint Size;
        public uint Usage;
        public uint ProcessId;
        public IntPtr DefaultHeapId;
        public uint ModuleId;
        public uint Threads;
        public uint ParentProcessId;
        public int BasePriority;
        public uint Flags;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)]
        public string ExeFile;
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr CreateToolhelp32Snapshot(uint flags, uint processId);

    [DllImport("kernel32.dll", EntryPoint = "Process32FirstW", CharSet = CharSet.Unicode)]
    private static extern bool Process32First(IntPtr snapshot, ref ProcessEntry32 entry);

    [DllImport("kernel32.dll", EntryPoint = "Process32NextW", CharSet = CharSet.Unicode)]
    private static extern bool Process32Next(IntPtr snapshot, ref ProcessEntry32 entry);

    [DllImport("kernel32.dll")]
    private static extern IntPtr OpenProcess(uint access, bool inherit, uint processId);

    [DllImport("kernel32.dll")]
    private static extern bool CloseHandle(IntPtr handle);

    [DllImport("kernel32.dll")]
    private static extern bool GetProcessTimes(IntPtr process, out long created, out long exited, out long kernel, out long user);

    [DllImport("kernel32.dll", EntryPoint = "QueryFullProcessImageNameW", CharSet = CharSet.Unicode)]
    private static extern bool QueryFullProcessImageName(IntPtr process, uint flags, StringBuilder name, ref uint size);

    [DllImport("ntdll.dll")]
    private static extern int NtQueryInformationProcess(IntPtr process, int kind, IntPtr buffer, int length, out int returned);

    [DllImport("advapi32.dll")]
    private static extern bool OpenProcessToken(IntPtr process, uint access, out IntPtr token);
}
