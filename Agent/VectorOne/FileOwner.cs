using System.Buffers.Binary;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;
using VectorOne.Processes;

namespace VectorOne;

/// <summary>Finds which account owns a file, which is rarely the account the Agent runs as.</summary>
public static class FileOwner
{
    private const int CurrentDirectory = -100;
    private const uint StatxUid = 0x8;
    private const int StatxSize = 256;
    private const int StatxUidOffset = 20;

    /// <summary>Returns the owner's name without its domain, or an empty string if it cannot be read.</summary>
    /// <remarks>
    /// Windows makes the Administrators group the owner of files created by an elevated program,
    /// so those are reported as "Administrators".
    /// </remarks>
    public static string Read(string path)
    {
        try
        {
            if (OperatingSystem.IsWindows())
            {
                return ReadWindows(path);
            }
            return OperatingSystem.IsLinux() ? ReadLinux(path) : string.Empty;
        }
        catch (Exception)
        {
            // A missing owner must never stop the file itself from being reported.
            return string.Empty;
        }
    }

    [SupportedOSPlatform("windows")]
    private static string ReadWindows(string path)
    {
        var security = new FileInfo(path).GetAccessControl(AccessControlSections.Owner);
        if (security.GetOwner(typeof(SecurityIdentifier)) is not { } owner)
        {
            return string.Empty;
        }
        try
        {
            return owner.Translate(typeof(NTAccount)).Value.Split('\\')[^1];
        }
        catch (IdentityNotMappedException)
        {
            // The account was deleted or its domain is unreachable; the SID still identifies it.
            return owner.Value;
        }
    }

    private static string ReadLinux(string path)
    {
        // statx has the same memory layout on every architecture, unlike stat.
        var buffer = new byte[StatxSize];
        if (Statx(CurrentDirectory, path, 0, StatxUid, buffer) != 0)
        {
            return string.Empty;
        }
        var uid = BinaryPrimitives.ReadUInt32LittleEndian(buffer.AsSpan(StatxUidOffset)).ToString();
        return LinuxProcessSource.ReadUserNames().GetValueOrDefault(uid, uid);
    }

    [DllImport("libc", EntryPoint = "statx")]
    private static extern int Statx(
        int directory, [MarshalAs(UnmanagedType.LPUTF8Str)] string path, int flags, uint mask, [Out] byte[] buffer);
}
