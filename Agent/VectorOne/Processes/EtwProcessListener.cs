using System.Runtime.Versioning;
using Microsoft.Diagnostics.Tracing.Parsers;
using Microsoft.Diagnostics.Tracing.Session;

namespace VectorOne.Processes;

/// <summary>
/// Receives process starts from the Windows kernel, catching programs that exit between polls.
/// Requires administrator rights; polling continues alongside it and covers any failure.
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class EtwProcessListener : IDisposable
{
    private const string SessionName = "VectorOne-Process-Monitor";
    private readonly TraceEventSession _session;

    public EtwProcessListener(Action<ProcessEntry, ProcessDetails> onStart, ILogger logger)
    {
        _session = new TraceEventSession(SessionName) { StopOnDispose = true };
        try
        {
            _session.EnableKernelProvider(KernelTraceEventParser.Keywords.Process);
            _session.Source.Kernel.ProcessStart += data => onStart(
                new ProcessEntry(data.ProcessID, data.ParentID, data.ImageFileName, data.ParentID.ToString()),
                new ProcessDetails(
                    data.TimeStamp.ToUniversalTime(),
                    ProgramPath.FromCommandLine(data.CommandLine, data.ImageFileName),
                    data.CommandLine ?? string.Empty,
                    string.Empty));
        }
        catch
        {
            _session.Dispose();
            throw;
        }

        // Process() blocks until the session stops.
        new Thread(() =>
        {
            try
            {
                _session.Source.Process();
            }
            catch (Exception ex)
            {
                logger.LogWarning(ex, "Kernel process events stopped; polling continues.");
            }
        })
        { IsBackground = true, Name = "VectorOne ETW" }.Start();
    }

    public void Dispose() => _session.Dispose();
}
