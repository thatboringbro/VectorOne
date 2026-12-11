using System.Security.Cryptography;
using System.Text;

namespace VectorOne.Processes;

public sealed record TrackedProcess(
    string Guid,
    string? ParentGuid,
    int Pid,
    int ParentPid,
    string Name,
    string Identity,
    ProcessDetails Details);

public sealed record ProcessEvent(string Type, TrackedProcess Process, DateTime ObservedAtUtc);

/// <summary>Turns process listings into start and exit events with stable identities.</summary>
public sealed class ProcessTracker(string agentId, IProcessSource source)
{
    private static readonly TimeSpan ExitedRetention = TimeSpan.FromMinutes(1);
    private static readonly TimeSpan SameStartTolerance = TimeSpan.FromSeconds(2);
    private readonly object _lock = new();
    private readonly Dictionary<int, TrackedProcess> _running = new();
    private readonly Dictionary<int, (TrackedProcess Process, DateTime ExitedAt)> _exited = new();
    private bool _hasBaseline;

    /// <summary>Compares running processes with the last call. The first call reports them all as the baseline.</summary>
    public IReadOnlyList<ProcessEvent> Poll(DateTime utcNow)
    {
        lock (_lock)
        {
            var events = new List<ProcessEvent>();
            var current = source.List().ToDictionary(entry => entry.Pid);

            foreach (var process in _running.Values.ToList())
            {
                if (!current.TryGetValue(process.Pid, out var entry) || entry.Identity != process.Identity)
                {
                    _running.Remove(process.Pid);
                    _exited[process.Pid] = (process, utcNow);
                    events.Add(new ProcessEvent("exit", process, utcNow));
                }
            }
            foreach (var (pid, exited) in _exited.ToList())
            {
                if (utcNow - exited.ExitedAt > ExitedRetention)
                {
                    _exited.Remove(pid);
                }
            }

            // Oldest first, so a parent is always known before its children.
            var started = current.Values
                .Where(entry => !_running.ContainsKey(entry.Pid))
                .Select(entry => (entry, details: source.Describe(entry.Pid)))
                .OrderBy(item => item.details?.StartedAtUtc ?? DateTime.MinValue)
                .ToList();
            foreach (var (entry, details) in started)
            {
                events.Add(new ProcessEvent(_hasBaseline ? "start" : "baseline", Add(entry, details, utcNow), utcNow));
            }
            _hasBaseline = true;
            return events;
        }
    }

    /// <summary>Records a start reported by the operating system. Returns null when polling already saw it.</summary>
    public ProcessEvent? ObserveStart(ProcessEntry entry, ProcessDetails reported, DateTime utcNow)
    {
        lock (_lock)
        {
            if (!_hasBaseline || IsSame(_running.GetValueOrDefault(entry.Pid), reported) ||
                (_exited.TryGetValue(entry.Pid, out var exited) && IsSame(exited.Process, reported)))
            {
                return null;
            }
            // Prefer live details: their start time matches what polling reads after an Agent restart.
            var live = source.Describe(entry.Pid);
            var details = live is not null && (live.StartedAtUtc - reported.StartedAtUtc).Duration() < SameStartTolerance
                ? live
                : reported;
            return new ProcessEvent("start", Add(entry, details, utcNow), utcNow);
        }
    }

    public TrackedProcess? Find(string guid)
    {
        lock (_lock)
        {
            return _running.Values.FirstOrDefault(process => process.Guid == guid);
        }
    }

    private static bool IsSame(TrackedProcess? known, ProcessDetails reported) =>
        known is not null && (known.Details.StartedAtUtc - reported.StartedAtUtc).Duration() < SameStartTolerance;

    private TrackedProcess Add(ProcessEntry entry, ProcessDetails? details, DateTime utcNow)
    {
        // Protected processes hide their start time. Baseline ones keep a stable identity across Agent restarts.
        var startKey = details?.StartedAtUtc.Ticks.ToString()
            ?? (_hasBaseline ? utcNow.Ticks.ToString() : $"baseline:{entry.Name}");
        details ??= new ProcessDetails(utcNow, string.Empty, string.Empty, string.Empty);
        var hash = SHA256.HashData(Encoding.UTF8.GetBytes($"{agentId}|{entry.Pid}|{startKey}"));
        var process = new TrackedProcess(
            Convert.ToHexString(hash, 0, 16).ToLowerInvariant(),
            FindParent(entry, details)?.Guid,
            entry.Pid,
            entry.ParentPid,
            entry.Name,
            entry.Identity,
            details);
        _running[entry.Pid] = process;
        return process;
    }

    private TrackedProcess? FindParent(ProcessEntry entry, ProcessDetails details)
    {
        if (entry.ParentPid == entry.Pid)
        {
            return null;
        }
        var parent = _running.GetValueOrDefault(entry.ParentPid)
            ?? (_exited.TryGetValue(entry.ParentPid, out var exited) ? exited.Process : null);
        // A "parent" that started later is an unrelated process that received a reused PID.
        return parent is not null && parent.Details.StartedAtUtc <= details.StartedAtUtc + TimeSpan.FromSeconds(1)
            ? parent
            : null;
    }
}
