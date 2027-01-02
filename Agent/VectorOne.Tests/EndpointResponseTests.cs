using System.Diagnostics;
using System.Net;
using Microsoft.Extensions.Logging.Abstractions;
using VectorOne.Processes;
using VectorOne.Response;

namespace VectorOne.Tests;

public sealed class ProcessTrackerTests
{
    private static readonly DateTime Start = new(2026, 12, 11, 10, 0, 0, DateTimeKind.Utc);

    private sealed class FakeSource : IProcessSource
    {
        public readonly Dictionary<int, (ProcessEntry Entry, ProcessDetails? Details)> Processes = new();

        public void Run(int pid, int parent, string name, int second, bool hidden = false) =>
            Processes[pid] = (new ProcessEntry(pid, parent, name, parent.ToString()),
                hidden ? null : Details(second));

        public static ProcessDetails Details(double second) => new(Start.AddSeconds(second), "path", "command", "user");
        public IReadOnlyList<ProcessEntry> List() => Processes.Values.Select(item => item.Entry).ToList();
        public ProcessDetails? Describe(int pid) => Processes.TryGetValue(pid, out var item) ? item.Details : null;
    }

    private readonly FakeSource _source = new();
    private readonly ProcessTracker _tracker;

    public ProcessTrackerTests() => _tracker = new ProcessTracker("agent", _source);

    private List<ProcessEvent> Poll(int second = 0) => _tracker.Poll(Start.AddSeconds(second)).ToList();

    [Fact]
    public void ReportsBaselineThenStartsAndExits()
    {
        _source.Run(10, 1, "explorer.exe", 0);
        Assert.Equal("baseline", Assert.Single(Poll()).Type);

        _source.Run(20, 10, "cmd.exe", 5);
        var started = Assert.Single(Poll());
        Assert.Equal(("start", "cmd.exe"), (started.Type, started.Process.Name));

        _source.Processes.Remove(20);
        var exited = Assert.Single(Poll());
        Assert.Equal(("exit", started.Process.Guid), (exited.Type, exited.Process.Guid));
        Assert.Empty(Poll());
    }

    [Fact]
    public void LinksParentsEvenWhenListedAfterTheirChildren()
    {
        Poll();
        _source.Run(30, 20, "powershell.exe", 6);
        _source.Run(20, 1, "winword.exe", 5);
        var events = Poll();
        Assert.Equal(["winword.exe", "powershell.exe"], events.Select(item => item.Process.Name));
        Assert.Equal(events[0].Process.Guid, events[1].Process.ParentGuid);
    }

    [Fact]
    public void LinksChildToParentThatJustExited()
    {
        _source.Run(20, 1, "dropper.exe", 0);
        var parent = Assert.Single(Poll()).Process;
        _source.Processes.Remove(20);
        _source.Run(30, 20, "payload.exe", 2);
        Assert.Equal(parent.Guid, Poll(3).Single(item => item.Type == "start").Process.ParentGuid);
    }

    [Fact]
    public void DoesNotLinkToUnrelatedProcessThatReusedTheParentPid()
    {
        Poll();
        _source.Run(20, 1, "unrelated.exe", 100);
        _source.Run(30, 20, "orphan.exe", 5);
        Assert.Null(Poll().Single(item => item.Process.Name == "orphan.exe").Process.ParentGuid);
    }

    [Fact]
    public void IdentityIsStableAcrossAgentRestarts()
    {
        _source.Run(10, 1, "explorer.exe", 0);
        _source.Run(11, 1, "protected.exe", 0, hidden: true);
        var first = Poll().Select(item => item.Process.Guid).Order();
        var second = new ProcessTracker("agent", _source).Poll(Start.AddHours(1)).Select(item => item.Process.Guid).Order();
        Assert.Equal(first, second);
    }

    [Fact]
    public void ReusedPidBecomesADifferentProcess()
    {
        _source.Run(20, 1, "a.exe", 0);
        var first = Assert.Single(Poll()).Process;
        _source.Run(20, 9, "b.exe", 50);
        var events = Poll();
        Assert.Equal(["exit", "start"], events.Select(item => item.Type));
        Assert.NotEqual(first.Guid, events[1].Process.Guid);
    }

    [Fact]
    public void KernelAndPollingReportsAreNotDuplicated()
    {
        Poll();
        var entry = new ProcessEntry(40, 1, "whoami.exe", "1");
        _source.Run(40, 1, "whoami.exe", 10);
        Assert.NotNull(_tracker.ObserveStart(entry, FakeSource.Details(10.001), Start));
        Assert.Empty(Poll());
        Assert.Null(_tracker.ObserveStart(entry, FakeSource.Details(10.001), Start));

        _source.Processes.Remove(40);
        Assert.Equal("exit", Assert.Single(Poll(11)).Type);
        Assert.Null(_tracker.ObserveStart(entry, FakeSource.Details(10.001), Start));
    }

    [Fact]
    public void KernelReportsProcessesThatPollingNeverSaw()
    {
        Poll();
        var started = _tracker.ObserveStart(new ProcessEntry(50, 1, "fast.exe", "1"), FakeSource.Details(1), Start);
        Assert.Equal("fast.exe", started!.Process.Name);
        Assert.Equal("exit", Assert.Single(Poll(1)).Type);
    }
}

public sealed class ProgramPathTests
{
    [Theory]
    [InlineData(@"C:\Windows\System32\whoami.exe /all", "whoami.exe", @"C:\Windows\System32\whoami.exe")]
    [InlineData("\"C:\\Program Files\\App\\app.exe\" --run", "App.exe", @"C:\Program Files\App\app.exe")]
    [InlineData(@"C:\Windows\System32\whoami", "whoami.exe", @"C:\Windows\System32\whoami.exe")]
    [InlineData("whoami /all", "whoami.exe", "")]
    [InlineData(@"C:\Windows\System32\svchost.exe", "other.exe", "")]
    [InlineData(@"\\server\share\app.exe", "app.exe", "")]
    [InlineData(null, "app.exe", "")]
    public void ReadsTheProgramFromItsCommandLine(string? commandLine, string name, string expected) =>
        Assert.Equal(expected, ProgramPath.FromCommandLine(commandLine, name));
}

public sealed class LiveProcessTests
{
    private static Process StartSleeper() => Process.Start(OperatingSystem.IsWindows()
        ? new ProcessStartInfo("ping.exe", "-n 60 127.0.0.1") { CreateNoWindow = true, UseShellExecute = false, RedirectStandardOutput = true }
        : new ProcessStartInfo("sleep", "60"))!;

    private static ProcessTracker CreateTracker() => new("agent", OperatingSystem.IsWindows()
        ? new WindowsProcessSource()
        : new LinuxProcessSource());

    [Fact]
    public void ObservesAndKillsARealProcess()
    {
        var tracker = CreateTracker();
        tracker.Poll(DateTime.UtcNow);
        using var sleeper = StartSleeper();
        try
        {
            var started = tracker.Poll(DateTime.UtcNow).Single(item => item.Process.Pid == sleeper.Id);
            Assert.Equal("start", started.Type);
            Assert.Contains("60", started.Process.Details.CommandLine);
            Assert.NotEmpty(started.Process.Details.ImagePath);
            Assert.NotEmpty(started.Process.Details.UserName);
            // Lets the Brain recognize a program that was renamed.
            Assert.Equal(OperatingSystem.IsWindows() ? "ping.exe" : null, started.Process.Details.Version?.OriginalFileName?.ToLowerInvariant());
            Assert.Equal(Environment.ProcessId, started.Process.ParentPid);
            Assert.True((sleeper.StartTime.ToUniversalTime() - started.Process.Details.StartedAtUtc).Duration() < TimeSpan.FromSeconds(1));

            Assert.Equal("killed", ProcessTerminator.Terminate(tracker.Find(started.Process.Guid), false).Status);
            Assert.True(sleeper.WaitForExit(5000));
            Assert.Equal("already_exited", ProcessTerminator.Terminate(started.Process, false).Status);
        }
        finally
        {
            if (!sleeper.HasExited)
            {
                sleeper.Kill();
            }
        }
    }

    [Fact]
    public void DoesNotKillAnotherProcessThatReusedThePid()
    {
        using var sleeper = StartSleeper();
        try
        {
            var stale = new TrackedProcess("guid", null, sleeper.Id, 1, "old.exe", "1",
                new ProcessDetails(DateTime.UtcNow.AddHours(-1), "", "", ""));
            Assert.Equal("already_exited", ProcessTerminator.Terminate(stale, false).Status);
            Assert.False(sleeper.HasExited);
        }
        finally
        {
            sleeper.Kill();
        }
    }

    [Theory]
    [InlineData(5000, "lsass.exe")]
    [InlineData(5000, "CSRSS.EXE")]
    [InlineData(1, "anything")]
    public void RefusesToKillCriticalProcesses(int pid, string name)
    {
        var target = new TrackedProcess("guid", null, pid, 1, name, "1", new ProcessDetails(DateTime.UtcNow, "", "", ""));
        Assert.Equal("failed", ProcessTerminator.Terminate(target, false).Status);
    }

    [Fact]
    public void RefusesToKillTheAgentItself() => Assert.True(ProcessTerminator.IsProtected(Environment.ProcessId, "x"));

    [Fact]
    public void ParsesLinuxStatWithAwkwardNames()
    {
        var stat = LinuxProcessSource.ParseStat("42 (a) (b c) S 7 1 1 0 -1 4194304 1 0 0 0 1 2 0 0 20 0 1 0 98765 1 1");
        Assert.Equal(new LinuxProcessSource.Stat("a) (b c", 7, 98765), stat);
        Assert.Null(LinuxProcessSource.ParseStat("garbage"));
    }
}

public sealed class HostIsolationTests
{
    private sealed class FakeRunner : ICommandRunner
    {
        public readonly List<string> Commands = [];

        public int Run(string fileName, params string[] arguments)
        {
            Commands.Add($"{fileName} {string.Join(' ', arguments)}");
            return 0;
        }
    }

    [Theory]
    [InlineData("192.168.1.10", "0.0.0.0-126.255.255.255,128.0.0.0-192.168.1.9,192.168.1.11-255.255.255.255")]
    [InlineData("10.0.0.5", "0.0.0.0-10.0.0.4,10.0.0.6-126.255.255.255,128.0.0.0-255.255.255.255")]
    [InlineData("127.0.0.1", "0.0.0.0-126.255.255.255,128.0.0.0-255.255.255.255")]
    [InlineData("126.255.255.255", "0.0.0.0-126.255.255.254,128.0.0.0-255.255.255.255")]
    [InlineData("255.255.255.255", "0.0.0.0-126.255.255.255,128.0.0.0-255.255.255.254")]
    public void BlocksEverythingExceptLoopbackAndTheBrain(string brain, string expected) =>
        Assert.StartsWith(expected + ",2000::/3", HostIsolationService.BlockedRanges(IPAddress.Parse(brain)));

    [Theory]
    [InlineData("http://127.0.0.1:8000", true)]
    [InlineData("http://localhost:8000", true)]
    [InlineData("http://192.168.1.10:8000", true)]
    [InlineData("http://brain.lab:8000", false)]
    [InlineData("http://[2001:db8::1]:8000", false)]
    public void RequiresABrainAddressThatSurvivesIsolation(string url, bool expected) =>
        Assert.Equal(expected, HostIsolationService.TryGetBrainAddress(new Uri(url), out _));

    [Fact]
    public void LinuxRulesAllowTheBrainBeforeDroppingTraffic()
    {
        var commands = HostIsolationService.LinuxIsolationCommands(IPAddress.Parse("10.0.0.5"))
            .Select(command => string.Join(' ', command)).ToList();
        var allow = commands.IndexOf("iptables -A VECTORONE_OUT -d 10.0.0.5 -j ACCEPT");
        var drop = commands.IndexOf("iptables -A VECTORONE_OUT -j DROP");
        var activate = commands.IndexOf("iptables -I OUTPUT 1 -j VECTORONE_OUT");
        Assert.True(allow >= 0 && allow < drop && drop < activate);
        Assert.Contains("ip6tables -I FORWARD 1 -j VECTORONE_FWD", commands);
    }

    [Fact]
    public async Task WithoutPrivilegesNothingIsChanged()
    {
        if (Environment.IsPrivilegedProcess)
        {
            return;
        }
        var runner = new FakeRunner();
        var service = new HostIsolationService(runner, NullLogger<HostIsolationService>.Instance);
        var result = await service.IsolateAsync(new Uri("http://127.0.0.1:8000"), () => Task.FromResult(true));
        Assert.Equal("failed", result.Status);
        Assert.Contains("administrator", result.Details);
        Assert.Equal("failed", service.Release().Status);
        Assert.Empty(runner.Commands);
    }

    [Fact]
    public void ReadsRealFirewallStateWithoutThrowing()
    {
        _ = HostIsolationService.WindowsFirewallEnabled();
        var service = new HostIsolationService(new CommandRunner(), NullLogger<HostIsolationService>.Instance);
        Assert.NotEqual(true, service.IsIsolated());
    }
}

public sealed class FileCompletionTests
{
    [Fact]
    public async Task WaitsForAWriterToFinish()
    {
        var path = Path.Combine(Path.GetTempPath(), $"vectorone-writer-{Guid.NewGuid():N}.bin");
        try
        {
            var writer = new FileStream(path, FileMode.Create, FileAccess.Write, FileShare.Read);
            var waiting = Worker.WaitUntilCompleteAsync(path, TimeSpan.FromSeconds(20), CancellationToken.None);
            await Task.Delay(800);
            writer.Write([1, 2, 3]);
            await writer.DisposeAsync();
            Assert.True(await waiting);
        }
        finally
        {
            File.Delete(path);
        }
    }

    [Fact]
    public async Task IgnoresDirectoriesAndMissingFiles()
    {
        Assert.False(await Worker.WaitUntilCompleteAsync(Path.GetTempPath(), TimeSpan.FromSeconds(5), CancellationToken.None));
        Assert.False(await Worker.WaitUntilCompleteAsync(Path.Combine(Path.GetTempPath(), $"{Guid.NewGuid():N}"), TimeSpan.FromSeconds(5), CancellationToken.None));
    }

    [Fact]
    public void RetriedIsolationReplacesAnInterruptedVaultCopy()
    {
        var root = Directory.CreateTempSubdirectory("vectorone-retry-").FullName;
        try
        {
            var source = Path.Combine(root, "payload.bin");
            File.WriteAllText(source, "payload");
            var vault = Path.Combine(root, "vault");
            var id = Guid.NewGuid().ToString("D");
            using var service = new QuarantineService(vault);
            File.WriteAllText(Path.Combine(vault, $"{id}.v1q"), "partial");
            Assert.Equal("isolated", service.IsolateFile(source, id).Status);
        }
        finally
        {
            Directory.Delete(root, true);
        }
    }
}
