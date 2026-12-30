using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Collections.Concurrent;
using System.Threading.Channels;
using VectorOne.Processes;
using VectorOne.Response;

namespace VectorOne;

public class Worker : BackgroundService
{
    private readonly ILogger<Worker> _logger;
    public const int MaxContentPreviewBytes = 256 * 1024;
    private static readonly HashSet<string> ExcludedDirectoryNames = new(StringComparer.OrdinalIgnoreCase)
    {
        ".git",
        ".idea",
        ".cache",
        ".gradle",
        ".nuget",
        ".vscode",
        ".vs",
        "__pycache__",
        "bin",
        "node_modules",
        "obj",
        "packages",
        "target"
    };
    private readonly List<FileSystemWatcher> _watchers = new();
    private readonly QuarantineService _quarantineService;
    private readonly ProcessMonitor _processMonitor;
    private readonly HostIsolationService _hostIsolation;
    private readonly ConcurrentDictionary<string, byte> _filesInProgress = new(StringComparer.OrdinalIgnoreCase);
    private readonly SemaphoreSlim _hashing = new(4);
    private readonly Channel<string> _telemetry = Channel.CreateBounded<string>(
        new BoundedChannelOptions(500) { FullMode = BoundedChannelFullMode.DropOldest, SingleReader = true });

    public Worker(
        ILogger<Worker> logger,
        QuarantineService quarantineService,
        ProcessMonitor processMonitor,
        HostIsolationService hostIsolation)
    {
        _logger = logger;
        _quarantineService = quarantineService;
        _processMonitor = processMonitor;
        _hostIsolation = hostIsolation;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        if (string.IsNullOrWhiteSpace(AgentConfig.AgentToken))
        {
            throw new InvalidOperationException(
                $"VECTORONE_AGENT_TOKEN is missing from the shared Brain .env file ({AgentConfig.DotEnvPath ?? "file not found"}).");
        }

        var commandPollingTask = PollCommandsAsync(stoppingToken);
        var endpointHeartbeatTask = SendEndpointHeartbeatsAsync(stoppingToken);
        var telemetryTask = SendTelemetryAsync(stoppingToken);
        var watchPaths = GetWatchDirectories();

        if (watchPaths.Count == 0)
        {
            _logger.LogWarning("No valid watch directories were found for this user profile. VectorOne will stay idle.");
            await Task.WhenAll(commandPollingTask, endpointHeartbeatTask, telemetryTask);
            return;
        }

        foreach (var watchPath in watchPaths)
        {
            if (!Directory.Exists(watchPath))
            {
                _logger.LogInformation("Skipping missing watch directory: {path}", watchPath);
                continue;
            }

            try
            {
                var watcher = new FileSystemWatcher(watchPath)
                {
                    NotifyFilter = NotifyFilters.FileName | NotifyFilters.CreationTime | NotifyFilters.LastWrite,
                    Filter = "*",
                    IncludeSubdirectories = false
                };

                watcher.InternalBufferSize = 64 * 1024;
                watcher.Created += (_, e) => OnFileAppeared(e.FullPath, stoppingToken);
                // Browsers download to a temporary name and rename it when the download completes.
                watcher.Renamed += (_, e) => OnFileAppeared(e.FullPath, stoppingToken);
                watcher.Error += (_, e) =>
                {
                    _logger.LogError(e.GetException(), "Watcher for {path} lost events; restarting it.", watchPath);
                    try
                    {
                        watcher.EnableRaisingEvents = false;
                        watcher.EnableRaisingEvents = true;
                    }
                    catch (Exception ex)
                    {
                        _logger.LogError(ex, "Watcher for {path} could not be restarted.", watchPath);
                    }
                };

                watcher.EnableRaisingEvents = true;
                _watchers.Add(watcher);
                _logger.LogInformation("VectorOne watcher active on: {path}", watchPath);
            }
            catch (Exception ex)
            {
                _logger.LogWarning("Cannot watch {path}: {message}", watchPath, ex.Message);
            }
        }

        await Task.WhenAll(commandPollingTask, endpointHeartbeatTask, telemetryTask);
    }

    public static IReadOnlyList<string> GetWatchDirectories()
    {
        var discovered = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        void TryAdd(string? directory)
        {
            if (string.IsNullOrWhiteSpace(directory))
            {
                return;
            }

            try
            {
                var fullPath = Path.TrimEndingDirectorySeparator(Path.GetFullPath(directory));
                if (Directory.Exists(fullPath))
                {
                    discovered.Add(fullPath);
                }
            }
            catch
            {
                // Ignore invalid paths on non-standard systems.
            }
        }

        var userProfile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        if (!string.IsNullOrWhiteSpace(userProfile))
        {
            TryAdd(Path.Combine(userProfile, "Downloads"));
        }

        string? documents = Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments);
        if (string.IsNullOrWhiteSpace(documents) ||
            (!string.IsNullOrWhiteSpace(userProfile) &&
             string.Equals(Path.GetFullPath(documents), Path.GetFullPath(userProfile), StringComparison.OrdinalIgnoreCase)))
        {
            documents = string.IsNullOrWhiteSpace(userProfile)
                ? null
                : Path.Combine(userProfile, "Documents");
        }
        TryAdd(documents);

        TryAdd(Path.GetTempPath());
        if (OperatingSystem.IsLinux())
        {
            TryAdd(Path.Combine(Path.DirectorySeparatorChar.ToString(), "tmp"));
        }

        var localApplicationData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        if (!string.IsNullOrWhiteSpace(localApplicationData))
        {
            TryAdd(Path.Combine(localApplicationData, "Temp"));
        }

        var windowsDirectory = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        if (!string.IsNullOrWhiteSpace(windowsDirectory))
        {
            TryAdd(Path.Combine(windowsDirectory, "Temp"));
        }

        var commonApplicationData = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
        if (!string.IsNullOrWhiteSpace(commonApplicationData))
        {
            TryAdd(Path.Combine(commonApplicationData, "Microsoft", "Windows", "Start Menu", "Programs", "Startup"));
        }

        var startMenu = Environment.GetFolderPath(Environment.SpecialFolder.StartMenu);
        if (!string.IsNullOrWhiteSpace(startMenu))
        {
            TryAdd(Path.Combine(startMenu, "Programs", "Startup"));
        }

        TryAdd(Path.Combine(Path.DirectorySeparatorChar.ToString(), "etc", "init.d"));

        return discovered
            .OrderBy(path => path, StringComparer.OrdinalIgnoreCase)
            .ToList();
    }

    public static bool IsExcludedFile(string filePath)
    {
        var fileName = Path.GetFileName(filePath);
        if (fileName.StartsWith(".", StringComparison.Ordinal))
        {
            return true;
        }

        var extension = Path.GetExtension(fileName);
        if (extension.Equals(".tmp", StringComparison.OrdinalIgnoreCase) ||
            extension.Equals(".crdownload", StringComparison.OrdinalIgnoreCase) ||
            extension.Equals(".part", StringComparison.OrdinalIgnoreCase) ||
            extension.Equals(".lock", StringComparison.OrdinalIgnoreCase) ||
            fileName.EndsWith('~'))
        {
            return true;
        }

        return filePath
            .Split(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar)
            .Any(ExcludedDirectoryNames.Contains);
    }

    private void OnFileAppeared(string path, CancellationToken stoppingToken)
    {
        if (string.IsNullOrWhiteSpace(path))
        {
            return;
        }
        if (FileChangeSuppression.IsSuppressed(path))
        {
            _logger.LogDebug("Suppressing watcher event for restored file: {path}", path);
            return;
        }
        if (IsExcludedFile(path))
        {
            _logger.LogDebug("Skipping excluded file from telemetry: {path}", path);
            return;
        }
        // Create and rename can both fire for one file.
        if (_filesInProgress.TryAdd(path, 0))
        {
            _ = InspectFileAsync(path, stoppingToken);
        }
    }

    private async Task InspectFileAsync(string filePath, CancellationToken stoppingToken)
    {
        try
        {
            if (!await WaitUntilCompleteAsync(filePath, TimeSpan.FromMinutes(2), stoppingToken))
            {
                _logger.LogDebug("Skipping {path}: it is a directory or was removed.", filePath);
                return;
            }

            await _hashing.WaitAsync(stoppingToken);
            try
            {
                var fileInfo = new FileInfo(filePath);
                string fileHash;
                await using (var stream = new FileStream(
                    filePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
                {
                    fileHash = Convert.ToHexString(await SHA256.HashDataAsync(stream, stoppingToken));
                }
                var json = JsonSerializer.Serialize(new
                {
                    filename = fileInfo.Name,
                    username = FileOwner.Read(fileInfo.FullName),
                    filetype = fileInfo.Extension,
                    datecreated = fileInfo.CreationTimeUtc.ToString("o"),
                    observed_at = DateTime.UtcNow.ToString("o"),
                    filehash = fileHash,
                    filepath = fileInfo.FullName,
                    file_size = fileInfo.Length,
                    device_name = AgentConfig.DeviceName,
                    device_id = AgentConfig.AgentId,
                    content_b64 = await ReadContentPreviewBase64Async(fileInfo.FullName)
                });
                // The payload contains file content, so only its metadata is logged.
                _logger.LogWarning("New file: {path} ({size} bytes, SHA-256 {hash})", fileInfo.FullName, fileInfo.Length, fileHash);
                _telemetry.Writer.TryWrite(json);
            }
            finally
            {
                _hashing.Release();
            }
        }
        catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
        {
            // Expected during service shutdown.
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Failed to inspect {file}", filePath);
        }
        finally
        {
            _filesInProgress.TryRemove(filePath, out _);
        }
    }

    /// <summary>Waits for a file to stop changing and become readable.</summary>
    public static async Task<bool> WaitUntilCompleteAsync(string path, TimeSpan timeout, CancellationToken cancellationToken)
    {
        var deadline = DateTime.UtcNow + timeout;
        (long, DateTime)? previous = null;
        while (DateTime.UtcNow < deadline)
        {
            try
            {
                var file = new FileInfo(path);
                if (!file.Exists)
                {
                    return false;
                }
                // Windows writers usually deny sharing, so this open fails until they finish.
                using (new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read | FileShare.Delete))
                {
                }
                var current = (file.Length, file.LastWriteTimeUtc);
                if (previous == current)
                {
                    return true;
                }
                previous = current;
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                previous = null;
            }
            await Task.Delay(500, cancellationToken);
        }
        // Still being written after the timeout: inspect what is there rather than miss it.
        return File.Exists(path);
    }

    public static async Task<string?> ReadContentPreviewBase64Async(string filePath)
    {
        try
        {
            await using var stream = new FileStream(
                filePath,
                FileMode.Open,
                FileAccess.Read,
                FileShare.ReadWrite | FileShare.Delete,
                bufferSize: 81920,
                useAsync: true);
            var expectedLength = (int)Math.Min(stream.Length, MaxContentPreviewBytes);
            if (expectedLength == 0)
            {
                return null;
            }

            var buffer = new byte[expectedLength];
            var bytesRead = 0;
            while (bytesRead < buffer.Length)
            {
                var count = await stream.ReadAsync(buffer.AsMemory(bytesRead, buffer.Length - bytesRead));
                if (count == 0)
                {
                    break;
                }
                bytesRead += count;
            }
            return Convert.ToBase64String(buffer, 0, bytesRead);
        }
        catch (IOException)
        {
            return null;
        }
        catch (UnauthorizedAccessException)
        {
            return null;
        }
    }

    /// <summary>Delivers file events in order, retrying while the Brain is unavailable.</summary>
    private async Task SendTelemetryAsync(CancellationToken stoppingToken)
    {
        try
        {
            await foreach (var json in _telemetry.Reader.ReadAllAsync(stoppingToken))
            {
                var delay = TimeSpan.FromSeconds(1);
                while (true)
                {
                    string problem;
                    try
                    {
                        var status = (int)await BrainClient.PostAsync(AgentConfig.TelemetryUrl, json, stoppingToken);
                        if (status < 400)
                        {
                            break;
                        }
                        if (status is 400 or 413 or 422)
                        {
                            _logger.LogError("The Brain rejected a file event with HTTP {status}.", status);
                            break;
                        }
                        problem = $"HTTP {status}";
                    }
                    catch (Exception ex) when (!stoppingToken.IsCancellationRequested)
                    {
                        problem = ex.Message;
                    }
                    _logger.LogWarning("File event not delivered ({problem}); retrying in {seconds} seconds.", problem, delay.TotalSeconds);
                    await Task.Delay(delay, stoppingToken);
                    delay = TimeSpan.FromSeconds(Math.Min(delay.TotalSeconds * 2, 30));
                }
            }
        }
        catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
        {
            // Expected during service shutdown.
        }
    }

    private async Task PollCommandsAsync(CancellationToken stoppingToken)
    {
        using var timer = new PeriodicTimer(TimeSpan.FromSeconds(10));

        try
        {
            while (await timer.WaitForNextTickAsync(stoppingToken))
            {
                await ProcessPendingCommandsAsync(stoppingToken);
            }
        }
        catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
        {
            // Expected during service shutdown.
        }
    }

    private async Task SendEndpointHeartbeatsAsync(CancellationToken stoppingToken)
    {
        using var timer = new PeriodicTimer(TimeSpan.FromSeconds(60));
        try
        {
            do
            {
                try
                {
                    var heartbeat = new
                    {
                        agent_id = AgentConfig.AgentId,
                        hostname = AgentConfig.DeviceName,
                        ip_address = GetLocalIpAddress(),
                        os_version = RuntimeInformation.OSDescription,
                        elevated = Environment.IsPrivilegedProcess,
                        isolated = _hostIsolation.IsIsolated(),
                        process_monitoring = _processMonitor.Mode
                    };
                    using var request = BrainClient.CreateRequest(HttpMethod.Post, "/api/agents/heartbeat");
                    request.Content = new StringContent(
                        JsonSerializer.Serialize(heartbeat),
                        System.Text.Encoding.UTF8,
                        "application/json");
                    using var response = await BrainClient.SendAsync(request, stoppingToken);
                    if (response.IsSuccessStatusCode)
                    {
                        _logger.LogInformation("Endpoint inventory heartbeat registered for {deviceName}.", AgentConfig.DeviceName);
                    }
                    else
                    {
                        _logger.LogWarning("Endpoint heartbeat failed with status {statusCode}.", response.StatusCode);
                    }
                }
                catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
                {
                    throw;
                }
                catch (Exception ex)
                {
                    _logger.LogWarning(ex, "Endpoint heartbeat failed; it will retry in 60 seconds.");
                }
            }
            while (await timer.WaitForNextTickAsync(stoppingToken));
        }
        catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
        {
            // Expected during service shutdown.
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Failed to register endpoint heartbeat.");
        }
    }

    private async Task ProcessPendingCommandsAsync(CancellationToken stoppingToken)
    {
        try
        {
            using var request = BrainClient.CreateRequest(HttpMethod.Get, "/api/commands/pending");
            using var response = await BrainClient.SendAsync(request, stoppingToken);
            response.EnsureSuccessStatusCode();

            var responseBody = await response.Content.ReadAsStringAsync(stoppingToken);
            var commands = JsonNode.Parse(responseBody)?.AsArray();
            if (commands is null)
            {
                _logger.LogWarning("Brain returned an invalid pending-command response.");
                return;
            }

            foreach (var command in commands)
            {
                var commandId = command?["id"]?.GetValue<int>();
                var filepath = command?["filepath"]?.GetValue<string>();
                var action = command?["action"]?.GetValue<string>();
                var quarantineId = command?["quarantine_id"]?.GetValue<string>();
                if (commandId is null)
                {
                    _logger.LogWarning("Ignoring pending command without an ID.");
                    continue;
                }

                var result = new QuarantineActionResult(
                    "failed",
                    quarantineId ?? string.Empty,
                    OriginalPath: filepath,
                    Details: "The command is missing required fields or has an unsupported action.");
                if (action is "quarantine" or "restore" or "purge")
                {
                    try
                    {
                        if (string.IsNullOrWhiteSpace(quarantineId))
                        {
                            throw new InvalidDataException("The command has no quarantine ID.");
                        }

                        var targetPath = command?["target_path"]?.GetValue<string>();
                        var expectedSha256 = command?["sha256"]?.GetValue<string>();
                        if (action == "quarantine")
                        {
                            if (string.IsNullOrWhiteSpace(filepath))
                            {
                                throw new InvalidDataException("The quarantine command has no source path.");
                            }
                            if (!IsWithinWatchedDirectories(filepath))
                            {
                                throw new UnauthorizedAccessException(
                                    $"Rejected quarantine command outside watched directories: {filepath}");
                            }
                            result = _quarantineService.IsolateFile(filepath, quarantineId, expectedSha256);
                        }
                        else if (action == "restore")
                        {
                            var restorePath = string.IsNullOrWhiteSpace(targetPath) ? filepath : targetPath;
                            if (string.IsNullOrWhiteSpace(restorePath) || !IsWithinWatchedDirectories(restorePath))
                            {
                                throw new UnauthorizedAccessException(
                                    $"Rejected restore command outside watched directories: {restorePath}");
                            }
                            result = _quarantineService.RestoreFile(
                                quarantineId,
                                restorePath,
                                expectedSha256);
                        }
                        else
                        {
                            result = _quarantineService.PurgeFile(quarantineId);
                        }
                    }
                    catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
                    {
                        throw;
                    }
                    catch (Exception ex)
                    {
                        _logger.LogError(ex, "Failed to process {action} command {commandId}.", action, commandId);
                        result = new QuarantineActionResult(
                            "failed",
                            quarantineId ?? string.Empty,
                            OriginalPath: filepath,
                            Details: ex.Message);
                    }
                }

                else if (await RunLiveResponseAsync(action, command!, stoppingToken) is { } outcome)
                {
                    result = new QuarantineActionResult(outcome.Status, string.Empty, Details: outcome.Details);
                }

                await ReportCommandResultAsync(commandId.Value, result, stoppingToken);
            }
        }
        catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Failed to poll or process pending Brain commands.");
        }
    }

    private async Task<ResponseResult?> RunLiveResponseAsync(string? action, JsonNode command, CancellationToken stoppingToken)
    {
        try
        {
            switch (action)
            {
                case "kill_process":
                    var guid = command["process_guid"]?.GetValue<string>() ?? string.Empty;
                    var parameters = JsonNode.Parse(command["parameters"]?.GetValue<string>() ?? "{}");
                    return ProcessTerminator.Terminate(
                        _processMonitor.Find(guid),
                        parameters?["include_children"]?.GetValue<bool>() ?? false);
                case "isolate_host":
                    return await _hostIsolation.IsolateAsync(AgentConfig.BrainUrl, () => CanReachBrainAsync(stoppingToken));
                case "release_host":
                    return _hostIsolation.Release();
                default:
                    return null;
            }
        }
        catch (Exception ex) when (!stoppingToken.IsCancellationRequested)
        {
            _logger.LogError(ex, "Response action {action} failed.", action);
            return new ResponseResult("failed", ex.Message);
        }
    }

    private static async Task<bool> CanReachBrainAsync(CancellationToken stoppingToken)
    {
        try
        {
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(stoppingToken);
            timeout.CancelAfter(TimeSpan.FromSeconds(5));
            using var request = BrainClient.CreateRequest(HttpMethod.Get, "/api/commands/pending");
            using var response = await BrainClient.SendAsync(request, timeout.Token);
            return response.IsSuccessStatusCode;
        }
        catch (Exception ex) when (ex is HttpRequestException or OperationCanceledException)
        {
            return false;
        }
    }

    private async Task ReportCommandResultAsync(
        int commandId,
        QuarantineActionResult result,
        CancellationToken stoppingToken)
    {
        try
        {
            var payload = new
            {
                status = result.Status,
                quarantine_id = result.QuarantineId,
                vault_path = result.VaultPath,
                sha256 = result.Sha256,
                original_path = result.OriginalPath,
                file_name = result.FileName,
                file_size = result.FileSize,
                agent_id = AgentConfig.AgentId,
                hostname = AgentConfig.DeviceName,
                details = result.Details
            };
            using var request = BrainClient.CreateRequest(HttpMethod.Post, $"/api/commands/result/{commandId}");
            request.Content = new StringContent(
                JsonSerializer.Serialize(payload),
                System.Text.Encoding.UTF8,
                "application/json");
            using var response = await BrainClient.SendAsync(request, stoppingToken);
            response.EnsureSuccessStatusCode();
            _logger.LogInformation(
                "Reported {status} result for analyst command {commandId}.",
                result.Status,
                commandId);
        }
        catch (Exception ex) when (ex is not OperationCanceledException || !stoppingToken.IsCancellationRequested)
        {
            _logger.LogError(ex, "Failed to acknowledge completed command {commandId}.", commandId);
        }
    }

    private static bool IsWithinWatchedDirectories(string filepath)
    {
        string fullPath;
        try
        {
            fullPath = Path.GetFullPath(filepath);
        }
        catch
        {
            return false;
        }

        foreach (var directory in GetWatchDirectories())
        {
            var relativePath = Path.GetRelativePath(directory, fullPath);
            if (relativePath != "." &&
                !relativePath.Equals("..", StringComparison.Ordinal) &&
                !relativePath.StartsWith($"..{Path.DirectorySeparatorChar}", StringComparison.Ordinal) &&
                !Path.IsPathRooted(relativePath))
            {
                return true;
            }
        }

        return false;
    }

    private static string GetLocalIpAddress()
    {
        try
        {
            var addresses = Dns.GetHostAddresses(Dns.GetHostName())
                .Where(address => !IPAddress.IsLoopback(address))
                .ToArray();
            return addresses.FirstOrDefault(address => address.AddressFamily == AddressFamily.InterNetwork)
                ?.ToString()
                ?? addresses.FirstOrDefault()?.ToString()
                ?? string.Empty;
        }
        catch (SocketException)
        {
            return string.Empty;
        }
    }
}
