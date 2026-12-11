using System.Buffers.Binary;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Reflection;

namespace VectorOne.Response;

public interface ICommandRunner
{
    int Run(string fileName, params string[] arguments);
}

public sealed class CommandRunner : ICommandRunner
{
    public int Run(string fileName, params string[] arguments)
    {
        var startInfo = new ProcessStartInfo(fileName)
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true
        };
        foreach (var argument in arguments)
        {
            startInfo.ArgumentList.Add(argument);
        }
        using var process = Process.Start(startInfo)
            ?? throw new InvalidOperationException($"Could not start {fileName}.");
        // Drain both streams so a chatty tool cannot block on a full pipe.
        process.OutputDataReceived += (_, _) => { };
        process.ErrorDataReceived += (_, _) => { };
        process.BeginOutputReadLine();
        process.BeginErrorReadLine();
        if (!process.WaitForExit(15000))
        {
            process.Kill(true);
            throw new TimeoutException($"{fileName} did not finish.");
        }
        return process.ExitCode;
    }
}

/// <summary>
/// Cuts an endpoint off from everything except the Brain. It only adds its own firewall rules,
/// so releasing the host restores the previous configuration exactly.
/// </summary>
public sealed class HostIsolationService(ICommandRunner runner, ILogger<HostIsolationService> logger)
{
    private const string RulePrefix = "VectorOne Host Isolation";
    private static readonly string[] Directions = ["out", "in"];
    private static readonly (string Parent, string Chain)[] Chains =
        [("INPUT", "VECTORONE_IN"), ("OUTPUT", "VECTORONE_OUT"), ("FORWARD", "VECTORONE_FWD")];

    /// <summary>Returns null when the state cannot be read.</summary>
    public bool? IsIsolated()
    {
        try
        {
            if (OperatingSystem.IsWindows())
            {
                return runner.Run("netsh", "advfirewall", "firewall", "show", "rule", $"name={RuleName("out")}") == 0;
            }
            if (OperatingSystem.IsLinux() && Environment.IsPrivilegedProcess)
            {
                return runner.Run("iptables", "-C", "OUTPUT", "-j", "VECTORONE_OUT") == 0;
            }
        }
        catch (Exception ex)
        {
            logger.LogDebug(ex, "Could not read isolation state.");
        }
        return null;
    }

    /// <param name="canReachBrain">Checked afterwards; isolation is undone if the Brain becomes unreachable.</param>
    public async Task<ResponseResult> IsolateAsync(Uri brainUrl, Func<Task<bool>> canReachBrain)
    {
        if (Precheck() is { } problem)
        {
            return problem;
        }
        if (!TryGetBrainAddress(brainUrl, out var brain))
        {
            // Isolation blocks DNS, so a hostname would lock the Agent out permanently.
            return new ResponseResult("failed", "Set VECTORONE_API_URL to the Brain's IPv4 address before isolating this host.");
        }

        try
        {
            Remove();
            if (OperatingSystem.IsWindows())
            {
                foreach (var direction in Directions)
                {
                    Require("netsh", "advfirewall", "firewall", "add", "rule", $"name={RuleName(direction)}",
                        $"dir={direction}", "action=block", "profile=any", "enable=yes",
                        $"remoteip={BlockedRanges(brain)}");
                }
            }
            else
            {
                foreach (var command in LinuxIsolationCommands(brain))
                {
                    Require(command[0], command[1..]);
                }
            }
        }
        catch (Exception ex)
        {
            logger.LogError(ex, "Host isolation failed; removing any rules already added.");
            Remove();
            return new ResponseResult("failed", $"The firewall rejected the isolation rules: {ex.Message}");
        }

        for (var attempt = 0; attempt < 3; attempt++)
        {
            if (await canReachBrain())
            {
                return new ResponseResult("host_isolated", "All network traffic is blocked except to the Brain.");
            }
            await Task.Delay(TimeSpan.FromSeconds(2));
        }
        Remove();
        return new ResponseResult("failed", "Isolation was undone because the Agent could no longer reach the Brain.");
    }

    public ResponseResult Release()
    {
        if (!Environment.IsPrivilegedProcess)
        {
            return NotPrivileged();
        }
        Remove();
        return IsIsolated() == true
            ? new ResponseResult("failed", "The isolation rules could not be removed.")
            : new ResponseResult("host_released", "Normal network access is restored.");
    }

    /// <summary>Every IPv4 address except loopback and the Brain, plus routable IPv6.</summary>
    public static string BlockedRanges(IPAddress brain)
    {
        var allowed = new SortedDictionary<uint, uint> { [0x7F000000] = 0x7FFFFFFF };
        if (!IPAddress.IsLoopback(brain))
        {
            var value = BinaryPrimitives.ReadUInt32BigEndian(brain.GetAddressBytes());
            allowed[value] = value;
        }

        var ranges = new List<string>();
        ulong next = 0;
        foreach (var (start, end) in allowed)
        {
            if (start > next)
            {
                ranges.Add($"{Format((uint)next)}-{Format(start - 1)}");
            }
            next = (ulong)end + 1;
        }
        if (next <= uint.MaxValue)
        {
            ranges.Add($"{Format((uint)next)}-255.255.255.255");
        }
        return string.Join(",", ranges.Concat(["2000::/3", "fc00::/7", "fe80::/10"]));
    }

    public static IEnumerable<string[]> LinuxIsolationCommands(IPAddress brain)
    {
        foreach (var tool in new[] { "iptables", "ip6tables" })
        {
            foreach (var (_, chain) in Chains)
            {
                yield return [tool, "-N", chain];
            }
            yield return [tool, "-A", "VECTORONE_IN", "-i", "lo", "-j", "ACCEPT"];
            yield return [tool, "-A", "VECTORONE_OUT", "-o", "lo", "-j", "ACCEPT"];
            if (tool == "iptables")
            {
                yield return [tool, "-A", "VECTORONE_IN", "-s", brain.ToString(), "-j", "ACCEPT"];
                yield return [tool, "-A", "VECTORONE_OUT", "-d", brain.ToString(), "-j", "ACCEPT"];
            }
            foreach (var (parent, chain) in Chains)
            {
                yield return [tool, "-A", chain, "-j", "DROP"];
                yield return [tool, "-I", parent, "1", "-j", chain];
            }
        }
    }

    public static bool TryGetBrainAddress(Uri brainUrl, out IPAddress address)
    {
        address = IPAddress.Loopback;
        if (brainUrl.IsLoopback)
        {
            return true;
        }
        return IPAddress.TryParse(brainUrl.Host, out address!) && address.AddressFamily == AddressFamily.InterNetwork;
    }

    private static ResponseResult? Precheck()
    {
        if (!OperatingSystem.IsWindows() && !OperatingSystem.IsLinux())
        {
            return new ResponseResult("failed", "Host isolation supports Windows and Linux only.");
        }
        if (!Environment.IsPrivilegedProcess)
        {
            return NotPrivileged();
        }
        return OperatingSystem.IsWindows() && !WindowsFirewallEnabled()
            ? new ResponseResult("failed", "Windows Firewall is turned off, so isolation rules would have no effect.")
            : null;
    }

    private static ResponseResult NotPrivileged() =>
        new("failed", "The Agent must run as administrator (or root) to change the firewall.");

    /// <summary>True only when the firewall is on for every active network profile.</summary>
    public static bool WindowsFirewallEnabled()
    {
        if (!OperatingSystem.IsWindows())
        {
            return false;
        }
        var type = Type.GetTypeFromProgID("HNetCfg.FwPolicy2");
        if (type is null || Activator.CreateInstance(type) is not { } policy)
        {
            return false;
        }
        var active = Convert.ToInt32(type.InvokeMember("CurrentProfileTypes", BindingFlags.GetProperty, null, policy, null));
        return new[] { 1, 2, 4 }
            .Where(profile => (active & profile) != 0)
            .All(profile => Convert.ToBoolean(
                type.InvokeMember("FirewallEnabled", BindingFlags.GetProperty, null, policy, [profile])));
    }

    private void Remove()
    {
        if (OperatingSystem.IsWindows())
        {
            foreach (var direction in Directions)
            {
                Try("netsh", "advfirewall", "firewall", "delete", "rule", $"name={RuleName(direction)}");
            }
            return;
        }
        foreach (var tool in new[] { "iptables", "ip6tables" })
        {
            foreach (var (parent, chain) in Chains)
            {
                Try(tool, "-D", parent, "-j", chain);
                Try(tool, "-F", chain);
                Try(tool, "-X", chain);
            }
        }
    }

    private void Require(string fileName, params string[] arguments)
    {
        var exitCode = runner.Run(fileName, arguments);
        if (exitCode != 0)
        {
            throw new InvalidOperationException($"{fileName} exited with code {exitCode}.");
        }
    }

    private void Try(string fileName, params string[] arguments)
    {
        try
        {
            runner.Run(fileName, arguments);
        }
        catch (Exception ex)
        {
            logger.LogDebug(ex, "Cleanup command {file} failed.", fileName);
        }
    }

    private static string RuleName(string direction) => $"{RulePrefix} ({direction})";

    private static string Format(uint value)
    {
        var bytes = new byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(bytes, value);
        return new IPAddress(bytes).ToString();
    }
}
