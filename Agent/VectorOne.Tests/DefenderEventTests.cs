using VectorOne.Antivirus;

namespace VectorOne.Tests;

public sealed class DefenderEventTests
{
    private static string Entry(int id, params (string Name, string Value)[] data) =>
        "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System>" +
        $"<EventID>{id}</EventID><TimeCreated SystemTime='2027-01-02T09:10:37.5280000Z'/></System><EventData>" +
        string.Concat(data.Select(item => $"<Data Name='{item.Name}'>{item.Value}</Data>")) + "</EventData></Event>";

    private static DefenderEvent? Detection(int id, string action = "9", string error = "0x00000000", string path = "file:_C:\\a.exe") =>
        DefenderEvent.Parse(Entry(id, ("Detection ID", "{ABC-1}"), ("Threat Name", "Test:Win32/Example"), ("Severity ID", "5"),
            ("Action ID", action), ("Error Code", error), ("Path", path), ("Detection User", "PC\\student")));

    [Fact]
    public void ReadsADetection()
    {
        var item = Detection(1116)!;
        Assert.Equal(("abc-1", "detected", "Test:Win32/Example", "critical"), (item.EventKey, item.Status, item.ThreatName, item.Severity));
        Assert.Equal((@"C:\a.exe", @"PC\student"), (item.Resource, item.UserName));
        Assert.Equal(new DateTime(2027, 1, 2, 9, 10, 37, 528, DateTimeKind.Utc), item.OccurredAtUtc);
    }

    [Theory]
    [InlineData(1117, "2", "0x00000000", "quarantined")]
    [InlineData(1117, "3", "0x00000000", "removed")]
    [InlineData(1117, "6", "0x00000000", "allowed")]
    [InlineData(1117, "10", "0x00000000", "blocked")]
    [InlineData(1117, "9", "0x00000000", "no_action")]
    [InlineData(1117, "2", "0x80508024", "failed")]
    [InlineData(1118, "2", "0x80508024", "failed")]
    [InlineData(1119, "2", "0x80508024", "failed")]
    [InlineData(1117, "2", "0x80508023", "not_found")]
    public void ReadsWhatDefenderDid(int id, string action, string error, string expected) =>
        Assert.Equal(expected, Detection(id, action, error)!.Status);

    [Fact]
    public void KeepsEveryAffectedItemReadable() => Assert.Equal(
        @"C:\a.zip; C:\a.zip->b.exe; app.exe /x:_1",
        Detection(1116, path: @"containerfile:_C:\a.zip; file:_C:\a.zip-&gt;b.exe; CmdLine:_app.exe /x:_1")!.Resource);

    [Fact]
    public void ReportsProtectionBeingTurnedOff()
    {
        var item = DefenderEvent.Parse(Entry(5001))!;
        Assert.Equal(("protection_off", "Real-time protection turned off"), (item.Status, item.ThreatName));
        Assert.Equal(item.EventKey, DefenderEvent.Parse(Entry(5001))!.EventKey);
    }

    [Fact]
    public void IgnoresOtherEntries()
    {
        Assert.Null(DefenderEvent.Parse(Entry(5007)));
        Assert.Null(DefenderEvent.Parse(Entry(1116)));
    }
}
