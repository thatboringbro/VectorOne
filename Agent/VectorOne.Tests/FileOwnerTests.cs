using VectorOne;

namespace VectorOne.Tests;

public class FileOwnerTests
{
    [Fact]
    public void ReportsTheOwnerInsteadOfTheAgentAccount()
    {
        var (path, owner) = OperatingSystem.IsWindows()
            ? (Path.Combine(Environment.SystemDirectory, "kernel32.dll"), "TrustedInstaller")
            : ("/etc/passwd", "root");

        Assert.Equal(owner, FileOwner.Read(path));
    }

    [Fact]
    public void ReportsTheCreatorOfANewFile()
    {
        var path = Path.Combine(Path.GetTempPath(), $"vectorone-owner-é-{Guid.NewGuid():N}.txt");
        File.WriteAllText(path, "owned");
        try
        {
            // An elevated Windows process creates files owned by the Administrators group.
            Assert.Contains(FileOwner.Read(path), new[] { Environment.UserName, "Administrators" });
        }
        finally
        {
            File.Delete(path);
        }
    }

    [Fact]
    public void ReturnsEmptyWhenTheFileIsGone()
    {
        Assert.Equal(string.Empty, FileOwner.Read(Path.Combine(Path.GetTempPath(), $"missing-{Guid.NewGuid():N}")));
    }
}
