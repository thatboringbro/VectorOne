using System.Security.Cryptography;
using VectorOne;

namespace VectorOne.Tests;

public sealed class QuarantineServiceTests
{
    [Fact]
    public void IsolateAndRestore_RoundTripsAuthenticatedPayloadAndSuppressesWatcherAlert()
    {
        var root = Path.Combine(Path.GetTempPath(), $"vectorone-quarantine-test-{Guid.NewGuid():N}");
        var vault = Path.Combine(root, "vault");
        var originalPath = Path.Combine(root, "payload.bin");
        var originalBytes = RandomNumberGenerator.GetBytes(1024);
        Directory.CreateDirectory(root);
        File.WriteAllBytes(originalPath, originalBytes);
        var expectedHash = Convert.ToHexString(SHA256.HashData(originalBytes));
        var quarantineId = Guid.NewGuid().ToString("D");

        try
        {
            using var service = new QuarantineService(vault);
            var isolation = service.IsolateFile(originalPath, quarantineId, expectedHash);

            Assert.Equal("isolated", isolation.Status);
            Assert.False(File.Exists(originalPath));
            Assert.True(File.Exists(isolation.VaultPath));
            Assert.True(File.Exists(Path.Combine(vault, $"{quarantineId}.meta.json")));
            Assert.Equal(NonceLength + TagLength + originalBytes.Length, new FileInfo(isolation.VaultPath!).Length);

            var restore = service.RestoreFile(quarantineId);

            Assert.Equal("restored", restore.Status);
            Assert.Equal(originalBytes, File.ReadAllBytes(originalPath));
            Assert.False(File.Exists(Path.Combine(vault, $"{quarantineId}.v1q")));
            Assert.False(File.Exists(Path.Combine(vault, $"{quarantineId}.meta.json")));
            Assert.True(FileChangeSuppression.IsSuppressed(originalPath));
        }
        finally
        {
            if (Directory.Exists(root))
            {
                Directory.Delete(root, recursive: true);
            }
        }
    }

    [Fact]
    public void RestoreFile_RejectsTamperedAuthenticationTag()
    {
        var root = Path.Combine(Path.GetTempPath(), $"vectorone-quarantine-tamper-{Guid.NewGuid():N}");
        var vault = Path.Combine(root, "vault");
        var originalPath = Path.Combine(root, "payload.bin");
        Directory.CreateDirectory(root);
        File.WriteAllText(originalPath, "isolated test payload");
        var quarantineId = Guid.NewGuid().ToString("D");

        try
        {
            using var service = new QuarantineService(vault);
            var isolation = service.IsolateFile(originalPath, quarantineId);
            Assert.Equal("isolated", isolation.Status);

            var encryptedPath = Path.Combine(vault, $"{quarantineId}.v1q");
            var encryptedBytes = File.ReadAllBytes(encryptedPath);
            encryptedBytes[NonceLength] ^= 0x01;
            File.WriteAllBytes(encryptedPath, encryptedBytes);

            Assert.Throws<AuthenticationTagMismatchException>(() => service.RestoreFile(quarantineId));
            Assert.False(File.Exists(originalPath));
        }
        finally
        {
            if (Directory.Exists(root))
            {
                Directory.Delete(root, recursive: true);
            }
        }
    }

    private const int NonceLength = 12;
    private const int TagLength = 16;
}
