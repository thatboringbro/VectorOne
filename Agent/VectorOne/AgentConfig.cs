using System.Net;

namespace VectorOne;

/// <summary>Settings shared by every Agent component, read from the Brain's .env file.</summary>
public static class AgentConfig
{
    private const string DefaultApiUrl = "http://127.0.0.1:8000/api/telemetry";

    // Static initializers run top to bottom, so each value must follow the ones it uses.
    public static readonly string? DotEnvPath = FindBackendDotEnv();
    private static readonly IReadOnlyDictionary<string, string> Settings = LoadDotEnv(DotEnvPath);
    public static readonly string TelemetryUrl = Settings.GetValueOrDefault("VECTORONE_API_URL", DefaultApiUrl);
    public static readonly Uri BrainUrl = new(new Uri(TelemetryUrl).GetLeftPart(UriPartial.Authority));
    public static readonly string AgentToken = Settings.GetValueOrDefault("VECTORONE_AGENT_TOKEN", string.Empty);
    public static readonly string DeviceName = Environment.MachineName;
    public static readonly string AgentId = LoadOrCreateAgentId();

    private static string LoadOrCreateAgentId()
    {
        var localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        var idDirectory = string.IsNullOrWhiteSpace(localAppData)
            ? AppContext.BaseDirectory
            : Path.Combine(localAppData, "VectorOne");
        var idPath = Path.Combine(idDirectory, ".vectorone_id");

        try
        {
            Directory.CreateDirectory(idDirectory);
            if (File.Exists(idPath) && Guid.TryParse(File.ReadAllText(idPath).Trim(), out var existingId))
            {
                return existingId.ToString();
            }

            var agentId = Guid.NewGuid().ToString();
            File.WriteAllText(idPath, agentId);
            return agentId;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return DeviceName;
        }
    }

    private static string? FindBackendDotEnv()
    {
        foreach (var start in new[] { Directory.GetCurrentDirectory(), AppContext.BaseDirectory })
        {
            for (var directory = new DirectoryInfo(start); directory is not null; directory = directory.Parent)
            {
                var candidate = Path.Combine(directory.FullName, "Brain", "VectorOneBackend", ".env");
                if (File.Exists(candidate))
                {
                    return candidate;
                }
            }
        }
        return null;
    }

    private static IReadOnlyDictionary<string, string> LoadDotEnv(string? path)
    {
        var values = new Dictionary<string, string>(StringComparer.Ordinal);
        if (path is null)
        {
            return values;
        }

        foreach (var sourceLine in File.ReadLines(path))
        {
            var line = sourceLine.Trim();
            if (line.Length == 0 || line.StartsWith('#'))
            {
                continue;
            }
            if (line.StartsWith("export ", StringComparison.Ordinal))
            {
                line = line[7..].TrimStart();
            }

            var separator = line.IndexOf('=');
            if (separator <= 0)
            {
                continue;
            }
            var key = line[..separator].Trim();
            var value = line[(separator + 1)..].Trim();
            if (value.Length >= 2 &&
                ((value[0] == '"' && value[^1] == '"') || (value[0] == '\'' && value[^1] == '\'')))
            {
                value = value[1..^1];
            }
            if (key.Length > 0)
            {
                values[key] = value;
            }
        }
        return values;
    }
}

public static class BrainClient
{
    private static readonly HttpClient Http = new();

    public static HttpRequestMessage CreateRequest(HttpMethod method, string path)
    {
        var request = new HttpRequestMessage(method, new Uri(AgentConfig.BrainUrl, path));
        if (!string.IsNullOrWhiteSpace(AgentConfig.AgentToken))
        {
            request.Headers.Add("X-Agent-Token", AgentConfig.AgentToken);
        }
        request.Headers.Add("X-Agent-Id", AgentConfig.AgentId);
        return request;
    }

    public static Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
        Http.SendAsync(request, cancellationToken);

    public static async Task<HttpStatusCode> PostAsync(string path, string json, CancellationToken cancellationToken)
    {
        using var request = CreateRequest(HttpMethod.Post, path);
        request.Content = new StringContent(json, System.Text.Encoding.UTF8, "application/json");
        using var response = await SendAsync(request, cancellationToken);
        return response.StatusCode;
    }
}
