namespace VectorOne.Processes;

/// <param name="Identity">Changes when the operating system reuses a PID for another process.</param>
public readonly record struct ProcessEntry(int Pid, int ParentPid, string Name, string Identity);

public sealed record ProcessDetails(DateTime StartedAtUtc, string ImagePath, string CommandLine, string UserName);

public interface IProcessSource
{
    /// <summary>Lists running processes. Called several times a second, so it must be cheap.</summary>
    IReadOnlyList<ProcessEntry> List();

    /// <summary>Returns details, or null when the process has exited or may not be inspected.</summary>
    ProcessDetails? Describe(int pid);
}
