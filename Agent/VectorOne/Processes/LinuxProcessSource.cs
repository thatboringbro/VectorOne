namespace VectorOne.Processes;

/// <summary>Reads processes from /proc.</summary>
public sealed class LinuxProcessSource : IProcessSource
{
    // Linux reports process start times in 1/100 second units on every mainstream architecture.
    private const double ClockTicksPerSecond = 100;
    private const int KernelThreadDaemon = 2;
    private readonly Lazy<DateTime> _bootTime = new(ReadBootTime);
    private readonly Lazy<Dictionary<string, string>> _userNames = new(ReadUserNames);

    public IReadOnlyList<ProcessEntry> List()
    {
        var entries = new List<ProcessEntry>(400);
        foreach (var directory in Directory.EnumerateDirectories("/proc"))
        {
            if (!int.TryParse(Path.GetFileName(directory), out var pid) || ReadStat(pid) is not { } stat)
            {
                continue;
            }
            if (pid != KernelThreadDaemon && stat.ParentPid != KernelThreadDaemon)
            {
                entries.Add(new ProcessEntry(pid, stat.ParentPid, stat.Name, stat.StartTicks.ToString()));
            }
        }
        return entries;
    }

    public ProcessDetails? Describe(int pid)
    {
        if (ReadStat(pid) is not { } stat)
        {
            return null;
        }
        return new ProcessDetails(
            _bootTime.Value.AddSeconds(stat.StartTicks / ClockTicksPerSecond),
            TryRead(() => new FileInfo($"/proc/{pid}/exe").LinkTarget) ?? string.Empty,
            TryRead(() => File.ReadAllText($"/proc/{pid}/cmdline"))?.Replace('\0', ' ').Trim() ?? string.Empty,
            ReadUser(pid));
    }

    public readonly record struct Stat(string Name, int ParentPid, long StartTicks);

    /// <summary>Parses /proc/[pid]/stat, whose name field may itself contain spaces and parentheses.</summary>
    public static Stat? ParseStat(string text)
    {
        var open = text.IndexOf('(');
        var close = text.LastIndexOf(')');
        if (open < 0 || close < open)
        {
            return null;
        }
        // Fields after the name start at field 3 (state); ppid is field 4 and starttime is field 22.
        var fields = text[(close + 1)..].Split(' ', StringSplitOptions.RemoveEmptyEntries);
        return fields.Length > 19 && int.TryParse(fields[1], out var parent) && long.TryParse(fields[19], out var ticks)
            ? new Stat(text[(open + 1)..close], parent, ticks)
            : null;
    }

    private static Stat? ReadStat(int pid) =>
        TryRead(() => File.ReadAllText($"/proc/{pid}/stat")) is { } text ? ParseStat(text) : null;

    private string ReadUser(int pid)
    {
        var line = TryRead(() => File.ReadLines($"/proc/{pid}/status").FirstOrDefault(value => value.StartsWith("Uid:")));
        var uid = line?.Split('\t', ' ', StringSplitOptions.RemoveEmptyEntries).ElementAtOrDefault(1);
        return uid is null ? string.Empty : _userNames.Value.GetValueOrDefault(uid, uid);
    }

    internal static Dictionary<string, string> ReadUserNames()
    {
        var names = new Dictionary<string, string>();
        foreach (var line in TryRead(() => File.ReadAllLines("/etc/passwd")) ?? [])
        {
            var parts = line.Split(':');
            if (parts.Length > 2)
            {
                names.TryAdd(parts[2], parts[0]);
            }
        }
        return names;
    }

    private static DateTime ReadBootTime()
    {
        var line = TryRead(() => File.ReadLines("/proc/stat").FirstOrDefault(value => value.StartsWith("btime ")));
        return long.TryParse(line?.Split(' ').ElementAtOrDefault(1), out var seconds)
            ? DateTimeOffset.FromUnixTimeSeconds(seconds).UtcDateTime
            : DateTime.UnixEpoch;
    }

    private static T? TryRead<T>(Func<T?> read) where T : class
    {
        try
        {
            return read();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // Processes routinely exit while they are being read.
            return null;
        }
    }
}
