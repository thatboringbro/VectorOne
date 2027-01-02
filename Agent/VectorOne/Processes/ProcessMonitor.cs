using System.Net;
using System.Text.Json;

namespace VectorOne.Processes;

/// <summary>Watches process activity and ships it to the Brain in batches.</summary>
public sealed class ProcessMonitor(ILogger<ProcessMonitor> logger) : BackgroundService
{
    private const int BatchSize = 200;
    private const int MaxPending = 5000;
    private const int MaxCommandLine = 8192;
    private static readonly TimeSpan PollInterval = TimeSpan.FromMilliseconds(250);
    private static readonly TimeSpan FlushInterval = TimeSpan.FromSeconds(1);
    private readonly LinkedList<ProcessEvent> _pending = new();
    private ProcessTracker? _tracker;

    /// <summary>"etw", "polling", or "unavailable"; reported in heartbeats.</summary>
    public string Mode { get; private set; } = "unavailable";

    public TrackedProcess? Find(string guid) => _tracker?.Find(guid);

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        IProcessSource source;
        if (OperatingSystem.IsWindows())
        {
            source = new WindowsProcessSource();
        }
        else if (OperatingSystem.IsLinux())
        {
            source = new LinuxProcessSource();
        }
        else
        {
            logger.LogWarning("Process monitoring supports Windows and Linux only.");
            return;
        }

        _tracker = new ProcessTracker(AgentConfig.AgentId, source);
        Mode = "polling";
        using var listener = StartKernelListener(_tracker);
        await Task.WhenAll(PollAsync(_tracker, stoppingToken), FlushAsync(stoppingToken));
    }

    private IDisposable? StartKernelListener(ProcessTracker tracker)
    {
        if (!OperatingSystem.IsWindows() || !Environment.IsPrivilegedProcess)
        {
            logger.LogInformation("Process monitoring is polling; programs that run for under {ms} ms may be missed.", PollInterval.TotalMilliseconds);
            return null;
        }
        try
        {
            var listener = new EtwProcessListener(
                (entry, details) =>
                {
                    if (tracker.ObserveStart(entry, details, DateTime.UtcNow) is { } started)
                    {
                        Enqueue([started]);
                    }
                },
                logger);
            Mode = "etw";
            return listener;
        }
        catch (Exception ex)
        {
            logger.LogWarning(ex, "Kernel process events are unavailable; polling instead.");
            return null;
        }
    }

    private async Task PollAsync(ProcessTracker tracker, CancellationToken stoppingToken)
    {
        // Leave the startup path immediately: the first poll inspects every running process.
        await Task.Yield();
        using var timer = new PeriodicTimer(PollInterval);
        do
        {
            try
            {
                Enqueue(tracker.Poll(DateTime.UtcNow));
            }
            catch (Exception ex)
            {
                logger.LogError(ex, "Failed to list processes.");
            }
        }
        while (await WaitAsync(timer, stoppingToken));
    }

    private void Enqueue(IReadOnlyList<ProcessEvent> events)
    {
        lock (_pending)
        {
            foreach (var item in events)
            {
                _pending.AddLast(item);
            }
            while (_pending.Count > MaxPending)
            {
                _pending.RemoveFirst();
            }
        }
    }

    private async Task FlushAsync(CancellationToken stoppingToken)
    {
        using var timer = new PeriodicTimer(FlushInterval);
        var brainReachable = true;
        while (await WaitAsync(timer, stoppingToken))
        {
            while (TakeBatch() is { Count: > 0 } batch)
            {
                try
                {
                    var status = await BrainClient.PostAsync("/api/telemetry/processes", Serialize(batch), stoppingToken);
                    if (status == HttpStatusCode.UnprocessableEntity)
                    {
                        // Retrying cannot help, and keeping the batch would block everything behind it.
                        logger.LogError("The Brain rejected {count} process events as invalid.", batch.Count);
                        continue;
                    }
                    if ((int)status >= 400)
                    {
                        throw new HttpRequestException($"Brain returned HTTP {(int)status}.");
                    }
                    brainReachable = true;
                }
                catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException)
                {
                    if (stoppingToken.IsCancellationRequested)
                    {
                        return;
                    }
                    Return(batch);
                    if (brainReachable)
                    {
                        logger.LogWarning("Process events are waiting for the Brain: {message}", ex.Message);
                    }
                    brainReachable = false;
                    break;
                }
            }
        }
    }

    private List<ProcessEvent> TakeBatch()
    {
        lock (_pending)
        {
            var batch = _pending.Take(BatchSize).ToList();
            for (var index = 0; index < batch.Count; index++)
            {
                _pending.RemoveFirst();
            }
            return batch;
        }
    }

    private void Return(List<ProcessEvent> batch)
    {
        lock (_pending)
        {
            for (var index = batch.Count - 1; index >= 0; index--)
            {
                _pending.AddFirst(batch[index]);
            }
        }
    }

    private static string Serialize(IEnumerable<ProcessEvent> batch) => JsonSerializer.Serialize(new
    {
        agent_id = AgentConfig.AgentId,
        hostname = AgentConfig.DeviceName,
        os_product = OperatingSystem.IsWindows() ? "windows" : "linux",
        events = batch.Select(item => new
        {
            event_type = item.Type,
            process_guid = item.Process.Guid,
            parent_guid = item.Process.ParentGuid,
            pid = item.Process.Pid,
            ppid = item.Process.ParentPid,
            name = item.Process.Name,
            image_path = item.Process.Details.ImagePath,
            command_line = Truncate(item.Process.Details.CommandLine),
            username = item.Process.Details.UserName,
            original_file_name = item.Process.Details.Version?.OriginalFileName,
            file_description = item.Process.Details.Version?.Description,
            file_product = item.Process.Details.Version?.Product,
            file_company = item.Process.Details.Version?.Company,
            started_at = item.Process.Details.StartedAtUtc.ToString("o"),
            ended_at = item.Type == "exit" ? item.ObservedAtUtc.ToString("o") : null
        })
    });

    private static string Truncate(string value) => value.Length <= MaxCommandLine ? value : value[..MaxCommandLine];

    private static async Task<bool> WaitAsync(PeriodicTimer timer, CancellationToken stoppingToken)
    {
        try
        {
            return await timer.WaitForNextTickAsync(stoppingToken);
        }
        catch (OperationCanceledException)
        {
            return false;
        }
    }
}
