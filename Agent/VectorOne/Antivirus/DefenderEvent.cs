using System.Globalization;
using System.Text.RegularExpressions;
using System.Xml.Linq;

namespace VectorOne.Antivirus;

/// <summary>One Microsoft Defender log entry, in the form the Brain expects.</summary>
/// <param name="EventKey">Shared by every entry about the same detection.</param>
/// <param name="Status">What happened: "detected", "quarantined", "failed", "protection_off", and so on.</param>
public sealed partial record DefenderEvent(
    string EventKey,
    string Status,
    string ThreatName,
    string Category,
    string Severity,
    string Resource,
    string ProcessName,
    string UserName,
    DateTime OccurredAtUtc)
{
    public const string LogName = "Microsoft-Windows-Windows Defender/Operational";
    private const int Detected = 1116, ActionTaken = 1117, ActionFailed = 1118, ActionFailedCritically = 1119;
    private const int RealTimeProtectionOff = 5001, SpywareScanningOff = 5010, VirusScanningOff = 5012;
    private const string AlreadyGone = "0x80508023"; // Defender no longer found the threat.
    private const int MaxText = 4096;

    public static readonly int[] EventIds =
        [Detected, ActionTaken, ActionFailed, ActionFailedCritically, RealTimeProtectionOff, SpywareScanningOff, VirusScanningOff];

    /// <summary>Returns null for entries that are not about a detection or a loss of protection.</summary>
    public static DefenderEvent? Parse(string xml)
    {
        var root = XDocument.Parse(xml).Root!;
        var ns = root.Name.Namespace;
        var system = root.Element(ns + "System")!;
        var id = (int)system.Element(ns + "EventID")!;
        var occurred = DateTime.Parse(
            system.Element(ns + "TimeCreated")!.Attribute("SystemTime")!.Value,
            CultureInfo.InvariantCulture,
            DateTimeStyles.AdjustToUniversal | DateTimeStyles.AssumeUniversal);
        var data = (root.Element(ns + "EventData")?.Elements(ns + "Data") ?? [])
            .Where(item => item.Attribute("Name") is not null)
            .GroupBy(item => item.Attribute("Name")!.Value)
            .ToDictionary(group => group.Key, group => group.First().Value.Trim());
        string Read(string name) => data.GetValueOrDefault(name, string.Empty) is var value && value.Length > MaxText ? value[..MaxText] : value;

        if (id is RealTimeProtectionOff or SpywareScanningOff or VirusScanningOff)
        {
            var title = id == RealTimeProtectionOff ? "Real-time protection turned off" : "Malware scanning turned off";
            return new DefenderEvent(
                $"protection-{id}-{occurred.Ticks}", "protection_off", title, string.Empty, "high",
                string.Empty, string.Empty, string.Empty, occurred);
        }

        // Only the numbers are read, because Windows translates the names next to them.
        var status = id switch
        {
            Detected => "detected",
            not Detected when Read("Error Code") == AlreadyGone => "not_found",
            ActionFailed or ActionFailedCritically => "failed",
            ActionTaken when Read("Error Code") is not ("" or "0x00000000") => "failed",
            ActionTaken => Read("Action ID") switch
            {
                "1" => "cleaned",
                "2" => "quarantined",
                "3" => "removed",
                "6" => "allowed",
                "10" => "blocked",
                _ => "no_action"
            },
            _ => null
        };
        if (status is null || Read("Detection ID") is not { Length: > 0 } detectionId)
        {
            return null;
        }

        var severity = Read("Severity ID") switch { "5" => "critical", "4" => "high", "2" => "medium", "1" => "low", _ => "unknown" };
        return new DefenderEvent(
            detectionId.Trim('{', '}').ToLowerInvariant(), status, Read("Threat Name"), Read("Category Name"), severity,
            ResourceType().Replace(Read("Path"), "$1"), Read("Process Name"), Read("Detection User"), occurred);
    }

    // Defender writes "file:_C:\a.exe; CmdLine:_b.exe -x".
    [GeneratedRegex(@"(^|; )[A-Za-z]+:_")]
    private static partial Regex ResourceType();
}
