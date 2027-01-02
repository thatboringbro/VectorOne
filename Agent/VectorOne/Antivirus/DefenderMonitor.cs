using System.Diagnostics.Eventing.Reader;
using System.Net;
using System.Runtime.Versioning;
using System.Text.Json;
using System.Threading.Channels;

namespace VectorOne.Antivirus;

/// <summary>Forwards Microsoft Defender detections from the Windows event log to the Brain.</summary>
public sealed class DefenderMonitor(ILogger<DefenderMonitor> logger) : BackgroundService
{
    // Re-read after every start, to cover the time the Agent was off. The Brain ignores repeats.
    private static readonly TimeSpan Lookback = TimeSpan.FromDays(7);
    private static readonly TimeSpan RetryDelay = TimeSpan.FromSeconds(5);
    private readonly Channel<DefenderEvent> _queue = Channel.CreateBounded<DefenderEvent>(
        new BoundedChannelOptions(2000) { FullMode = BoundedChannelFullMode.DropOldest });

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        // Leave the startup path: enabling the watcher reads the existing entries first.
        await Task.Yield();
        using var watcher = StartWatcher();
        if (watcher is null)
        {
            return;
        }
        try
        {
            await foreach (var item in _queue.Reader.ReadAllAsync(stoppingToken))
            {
                await SendAsync(item, stoppingToken);
            }
        }
        catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
        {
            // Expected during shutdown.
        }
    }

    [SupportedOSPlatform("windows")]
    private EventLogWatcher? StartWatcher()
    {
        var ids = string.Join(" or ", DefenderEvent.EventIds.Select(id => $"EventID={id}"));
        var query = $"*[System[({ids}) and TimeCreated[timediff(@SystemTime) <= {(long)Lookback.TotalMilliseconds}]]]";
        EventLogWatcher? watcher = null;
        try
        {
            watcher = new EventLogWatcher(
                new EventLogQuery(DefenderEvent.LogName, PathType.LogName, query), bookmark: null, readExistingEvents: true);
            watcher.EventRecordWritten += (_, args) => Enqueue(args);
            watcher.Enabled = true;
            logger.LogInformation("Forwarding Microsoft Defender detections.");
            return watcher;
        }
        catch (Exception ex) when (ex is EventLogException or UnauthorizedAccessException)
        {
            watcher?.Dispose();
            logger.LogInformation("Microsoft Defender detections are unavailable: {message}", ex.Message);
            return null;
        }
    }

    [SupportedOSPlatform("windows")]
    private void Enqueue(EventRecordWrittenEventArgs args)
    {
        // An exception here would end the Agent, because Windows calls this on its own thread.
        try
        {
            using var record = args.EventRecord;
            if (record is not null && DefenderEvent.Parse(record.ToXml()) is { } item)
            {
                _queue.Writer.TryWrite(item);
            }
            else if (args.EventException is not null)
            {
                logger.LogWarning("Microsoft Defender's log could not be read: {message}", args.EventException.Message);
            }
        }
        catch (Exception ex)
        {
            logger.LogWarning(ex, "A Microsoft Defender log entry could not be read.");
        }
    }

    private async Task SendAsync(DefenderEvent item, CancellationToken stoppingToken)
    {
        var json = Serialize(item);
        for (var attempt = 0; ; attempt++)
        {
            string problem;
            try
            {
                var status = await BrainClient.PostAsync("/api/telemetry/antivirus", json, stoppingToken);
                if ((int)status < 400)
                {
                    return;
                }
                if (status is HttpStatusCode.UnprocessableEntity or HttpStatusCode.NotFound)
                {
                    // Retrying cannot help, and would block every detection behind this one.
                    logger.LogError("The Brain did not accept a Microsoft Defender detection (HTTP {status}).", (int)status);
                    return;
                }
                problem = $"HTTP {(int)status}";
            }
            catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException && !stoppingToken.IsCancellationRequested)
            {
                problem = ex.Message;
            }
            if (attempt == 0)
            {
                logger.LogWarning("Microsoft Defender detections are waiting for the Brain: {problem}", problem);
            }
            await Task.Delay(RetryDelay, stoppingToken);
        }
    }

    private static string Serialize(DefenderEvent item) => JsonSerializer.Serialize(new
    {
        agent_id = AgentConfig.AgentId,
        hostname = AgentConfig.DeviceName,
        product = "Microsoft Defender",
        event_key = item.EventKey,
        status = item.Status,
        threat_name = item.ThreatName,
        category = item.Category,
        severity = item.Severity,
        resource = item.Resource,
        process_name = item.ProcessName,
        username = item.UserName,
        occurred_at = item.OccurredAtUtc.ToString("o")
    });
}
