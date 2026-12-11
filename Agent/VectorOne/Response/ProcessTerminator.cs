using System.ComponentModel;
using System.Diagnostics;
using VectorOne.Processes;

namespace VectorOne.Response;

public sealed record ResponseResult(string Status, string Details);

public static class ProcessTerminator
{
    private static readonly TimeSpan StartTimeTolerance = TimeSpan.FromSeconds(2);

    // Ending any of these crashes or locks the operating system.
    private static readonly HashSet<string> ProtectedNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "System", "Registry", "Secure System", "Memory Compression", "smss", "csrss", "wininit", "winlogon",
        "services", "lsass", "lsaiso", "svchost", "fontdrvhost", "dwm", "init", "systemd", "launchd"
    };

    public static bool IsProtected(int pid, string name)
    {
        var bareName = name.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) ? name[..^4] : name;
        var systemPid = OperatingSystem.IsWindows() ? pid <= 4 : pid <= 2;
        return systemPid || pid == Environment.ProcessId || ProtectedNames.Contains(bareName);
    }

    public static ResponseResult Terminate(TrackedProcess? target, bool includeChildren)
    {
        if (target is null)
        {
            return new ResponseResult("already_exited", "The process is no longer running.");
        }
        if (IsProtected(target.Pid, target.Name))
        {
            return new ResponseResult("failed", $"{target.Name} is protected because ending it would disrupt the endpoint or the Agent.");
        }

        try
        {
            using var process = Process.GetProcessById(target.Pid);
            // The PID may have been reused since the analyst clicked.
            if ((process.StartTime.ToUniversalTime() - target.Details.StartedAtUtc).Duration() > StartTimeTolerance)
            {
                return new ResponseResult("already_exited", "The process exited and its PID now belongs to another program.");
            }
            process.Kill(includeChildren);
            return process.WaitForExit(5000)
                ? new ResponseResult("killed", includeChildren
                    ? $"Ended {target.Name} (PID {target.Pid}) and its child processes."
                    : $"Ended {target.Name} (PID {target.Pid}).")
                : new ResponseResult("failed", $"{target.Name} did not exit within five seconds.");
        }
        catch (ArgumentException)
        {
            return new ResponseResult("already_exited", "The process is no longer running.");
        }
        catch (Win32Exception)
        {
            return new ResponseResult("failed", $"Access denied ending {target.Name}. The Agent needs administrator rights.");
        }
        catch (Exception ex) when (ex is InvalidOperationException or NotSupportedException or AggregateException)
        {
            return new ResponseResult("failed", ex.Message);
        }
    }
}
