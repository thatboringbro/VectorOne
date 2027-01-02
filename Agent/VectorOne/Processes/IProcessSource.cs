namespace VectorOne.Processes;

/// <param name="Identity">Changes when the operating system reuses a PID for another process.</param>
public readonly record struct ProcessEntry(int Pid, int ParentPid, string Name, string Identity);

/// <param name="Version">Null on Linux and for programs without version details.</param>
public sealed record ProcessDetails(
    DateTime StartedAtUtc, string ImagePath, string CommandLine, string UserName, ProgramVersion? Version = null);

/// <summary>Details stored inside a Windows program. Unlike its file name, they survive renaming it.</summary>
public sealed record ProgramVersion(string? OriginalFileName, string? Description, string? Product, string? Company);

public interface IProcessSource
{
    /// <summary>Lists running processes. Called several times a second, so it must be cheap.</summary>
    IReadOnlyList<ProcessEntry> List();

    /// <summary>Returns details, or null when the process has exited or may not be inspected.</summary>
    ProcessDetails? Describe(int pid);
}
