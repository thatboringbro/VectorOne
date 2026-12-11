using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace VectorOne;

public sealed record QuarantineActionResult(
    string Status,
    string QuarantineId,
    string? VaultPath = null,
    string? Sha256 = null,
    string? OriginalPath = null,
    string? FileName = null,
    long? FileSize = null,
    string? Details = null);

public sealed class QuarantineMetadata
{
    public required string QuarantineId { get; init; }
    public required string OriginalPath { get; init; }
    public required string FileName { get; init; }
    public required string Sha256 { get; init; }
    public required long FileSize { get; init; }
    public required DateTimeOffset Timestamp { get; init; }
}

public sealed class QuarantineService : IDisposable
{
    private const int KeySize = 32;
    private const int NonceSize = 12;
    private const int TagSize = 16;
    private static readonly JsonSerializerOptions MetadataJsonOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        WriteIndented = true
    };

    private readonly string _vaultDirectory;
    private readonly Lazy<byte[]> _masterKey;
    private bool _disposed;

    public QuarantineService(string? vaultDirectory = null)
    {
        _vaultDirectory = Path.GetFullPath(vaultDirectory ?? GetDefaultVaultDirectory());
        Directory.CreateDirectory(_vaultDirectory);
        RestrictDirectoryPermissions(_vaultDirectory);
        _masterKey = new Lazy<byte[]>(LoadOrCreateMasterKey);
    }

    public string VaultDirectory => _vaultDirectory;

    public QuarantineActionResult IsolateFile(
        string filePath,
        string quarantineId,
        string? expectedSha256 = null)
    {
        ThrowIfDisposed();
        if (!Guid.TryParse(quarantineId, out var parsedId))
        {
            return Failure(quarantineId, filePath, "Invalid quarantine ID.");
        }

        var normalizedId = parsedId.ToString("D");
        var fullPath = Path.GetFullPath(filePath);
        if (!File.Exists(fullPath))
        {
            var existingCiphertextPath = GetVaultFilePath(normalizedId);
            var existingMetadataPath = GetMetadataPath(normalizedId);
            if (File.Exists(existingCiphertextPath) && File.Exists(existingMetadataPath))
            {
                var existingMetadata = ReadMetadata(existingMetadataPath);
                var existingPlaintext = DecryptVaultFile(existingCiphertextPath);
                if (string.Equals(
                    ComputeSha256(existingPlaintext),
                    existingMetadata.Sha256,
                    StringComparison.OrdinalIgnoreCase) &&
                    (string.IsNullOrWhiteSpace(expectedSha256) ||
                     string.Equals(
                         existingMetadata.Sha256,
                         expectedSha256,
                         StringComparison.OrdinalIgnoreCase)))
                {
                    return new QuarantineActionResult(
                        "isolated",
                        normalizedId,
                        existingCiphertextPath,
                        existingMetadata.Sha256,
                        existingMetadata.OriginalPath,
                        existingMetadata.FileName,
                        existingMetadata.FileSize);
                }
            }
            return Failure(normalizedId, fullPath, "The source file does not exist.");
        }

        var plaintext = File.ReadAllBytes(fullPath);
        var sha256 = ComputeSha256(plaintext);
        if (!string.IsNullOrWhiteSpace(expectedSha256) &&
            !string.Equals(sha256, expectedSha256, StringComparison.OrdinalIgnoreCase))
        {
            return Failure(normalizedId, fullPath, "The source file hash differs from the detection record.", sha256);
        }

        var ciphertextPath = GetVaultFilePath(normalizedId);
        var metadataPath = GetMetadataPath(normalizedId);
        var nonce = RandomNumberGenerator.GetBytes(NonceSize);
        var tag = new byte[TagSize];
        var ciphertext = new byte[plaintext.Length];
        using (var aes = new AesGcm(_masterKey.Value, TagSize))
        {
            aes.Encrypt(nonce, plaintext, ciphertext, tag);
        }

        var temporaryCiphertextPath = Path.Combine(_vaultDirectory, $".{normalizedId}.{Guid.NewGuid():N}.tmp");
        try
        {
            using (var output = new FileStream(
                temporaryCiphertextPath,
                FileMode.CreateNew,
                FileAccess.Write,
                FileShare.None))
            {
                output.Write(nonce);
                output.Write(tag);
                output.Write(ciphertext);
                output.Flush(flushToDisk: true);
            }
            RestrictFilePermissions(temporaryCiphertextPath);
            // An interrupted attempt may have left a copy; the source still exists, so replace it.
            File.Move(temporaryCiphertextPath, ciphertextPath, overwrite: true);
        }
        finally
        {
            if (File.Exists(temporaryCiphertextPath))
            {
                File.Delete(temporaryCiphertextPath);
            }
        }

        var metadata = new QuarantineMetadata
        {
            QuarantineId = normalizedId,
            OriginalPath = fullPath,
            FileName = Path.GetFileName(fullPath),
            Sha256 = sha256,
            FileSize = plaintext.LongLength,
            Timestamp = DateTimeOffset.UtcNow
        };
        WriteMetadata(metadataPath, metadata);

        var verifiedPlaintext = DecryptVaultFile(ciphertextPath);
        if (!string.Equals(ComputeSha256(verifiedPlaintext), sha256, StringComparison.Ordinal))
        {
            throw new CryptographicException("The encrypted vault copy failed its SHA-256 integrity check.");
        }

        var currentHash = ComputeSha256(File.ReadAllBytes(fullPath));
        if (!string.Equals(currentHash, sha256, StringComparison.Ordinal))
        {
            return new QuarantineActionResult(
                "failed",
                normalizedId,
                ciphertextPath,
                sha256,
                fullPath,
                metadata.FileName,
                metadata.FileSize,
                "The source changed after it was encrypted; it was not removed.");
        }

        try
        {
            File.Delete(fullPath);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return new QuarantineActionResult(
                "failed",
                normalizedId,
                ciphertextPath,
                sha256,
                fullPath,
                metadata.FileName,
                metadata.FileSize,
                $"The verified vault copy was retained, but the live file could not be removed: {ex.Message}");
        }

        return new QuarantineActionResult(
            "isolated",
            normalizedId,
            ciphertextPath,
            sha256,
            fullPath,
            metadata.FileName,
            metadata.FileSize);
    }

    public QuarantineActionResult RestoreFile(
        string quarantineId,
        string? targetPath = null,
        string? expectedSha256 = null)
    {
        ThrowIfDisposed();
        var normalizedId = NormalizeQuarantineId(quarantineId);
        var metadataPath = GetMetadataPath(normalizedId);
        var ciphertextPath = GetVaultFilePath(normalizedId);
        if (!File.Exists(metadataPath) && !File.Exists(ciphertextPath) && !string.IsNullOrWhiteSpace(expectedSha256))
        {
            var possibleRestoredPath = string.IsNullOrWhiteSpace(targetPath) ? null : Path.GetFullPath(targetPath);
            if (possibleRestoredPath is not null &&
                File.Exists(possibleRestoredPath) &&
                string.Equals(
                    ComputeSha256(File.ReadAllBytes(possibleRestoredPath)),
                    expectedSha256,
                    StringComparison.OrdinalIgnoreCase))
            {
                return new QuarantineActionResult(
                    "restored",
                    normalizedId,
                    null,
                    expectedSha256,
                    possibleRestoredPath,
                    Path.GetFileName(possibleRestoredPath));
            }
        }

        var metadata = ReadMetadata(metadataPath);
        if (!string.Equals(metadata.QuarantineId, normalizedId, StringComparison.OrdinalIgnoreCase))
        {
            throw new InvalidDataException("Vault metadata does not match the requested quarantine ID.");
        }

        var restorePath = Path.GetFullPath(
            string.IsNullOrWhiteSpace(targetPath) ? metadata.OriginalPath : targetPath);
        if (!File.Exists(ciphertextPath))
        {
            if (File.Exists(restorePath) &&
                string.Equals(
                    ComputeSha256(File.ReadAllBytes(restorePath)),
                    metadata.Sha256,
                    StringComparison.OrdinalIgnoreCase))
            {
                File.Delete(metadataPath);
                return new QuarantineActionResult(
                    "restored",
                    normalizedId,
                    null,
                    metadata.Sha256,
                    restorePath,
                    metadata.FileName,
                    metadata.FileSize);
            }
            throw new FileNotFoundException("The encrypted vault artifact does not exist.", ciphertextPath);
        }

        var plaintext = DecryptVaultFile(ciphertextPath);
        if (!string.Equals(ComputeSha256(plaintext), metadata.Sha256, StringComparison.OrdinalIgnoreCase))
        {
            throw new CryptographicException("The decrypted file hash does not match the quarantine metadata.");
        }
        if (!string.IsNullOrWhiteSpace(expectedSha256) &&
            !string.Equals(metadata.Sha256, expectedSha256, StringComparison.OrdinalIgnoreCase))
        {
            throw new CryptographicException("The quarantine hash does not match the requested restore hash.");
        }
        if (File.Exists(restorePath))
        {
            if (string.Equals(
                ComputeSha256(File.ReadAllBytes(restorePath)),
                metadata.Sha256,
                StringComparison.OrdinalIgnoreCase))
            {
                File.Delete(ciphertextPath);
                File.Delete(metadataPath);
                return new QuarantineActionResult(
                    "restored",
                    normalizedId,
                    null,
                    metadata.Sha256,
                    restorePath,
                    metadata.FileName,
                    metadata.FileSize);
            }
            return new QuarantineActionResult(
                "failed",
                normalizedId,
                ciphertextPath,
                metadata.Sha256,
                metadata.OriginalPath,
                metadata.FileName,
                metadata.FileSize,
                "The restore target already exists and does not match the quarantined file; it was not overwritten.");
        }

        var parentDirectory = Path.GetDirectoryName(restorePath);
        if (string.IsNullOrWhiteSpace(parentDirectory))
        {
            return new QuarantineActionResult(
                "failed",
                normalizedId,
                GetVaultFilePath(normalizedId),
                metadata.Sha256,
                metadata.OriginalPath,
                metadata.FileName,
                metadata.FileSize,
                "The restore target has no parent directory.");
        }

        Directory.CreateDirectory(parentDirectory);
        FileChangeSuppression.Suppress(restorePath, TimeSpan.FromSeconds(15));
        var temporaryPath = Path.Combine(
            parentDirectory,
            $".{Path.GetFileName(restorePath)}.{Guid.NewGuid():N}.restore.tmp");
        try
        {
            using (var output = new FileStream(temporaryPath, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                output.Write(plaintext);
                output.Flush(flushToDisk: true);
            }
            File.Move(temporaryPath, restorePath);
            if (!string.Equals(ComputeSha256(File.ReadAllBytes(restorePath)), metadata.Sha256, StringComparison.OrdinalIgnoreCase))
            {
                File.Delete(restorePath);
                throw new CryptographicException("The restored file failed its SHA-256 integrity check.");
            }
            RestrictFilePermissions(restorePath);
        }
        finally
        {
            if (File.Exists(temporaryPath))
            {
                File.Delete(temporaryPath);
            }
        }

        File.Delete(ciphertextPath);
        File.Delete(metadataPath);
        return new QuarantineActionResult(
            "restored",
            normalizedId,
            null,
            metadata.Sha256,
            restorePath,
            metadata.FileName,
            metadata.FileSize);
    }

    public QuarantineActionResult PurgeFile(string quarantineId)
    {
        ThrowIfDisposed();
        var normalizedId = NormalizeQuarantineId(quarantineId);
        var metadataPath = GetMetadataPath(normalizedId);
        var ciphertextPath = GetVaultFilePath(normalizedId);
        var metadata = File.Exists(metadataPath) ? ReadMetadata(metadataPath) : null;
        if (!File.Exists(ciphertextPath))
        {
            if (!File.Exists(metadataPath))
            {
                return new QuarantineActionResult("purged", normalizedId);
            }
            File.Delete(metadataPath);
            return new QuarantineActionResult("purged", normalizedId);
        }

        File.Delete(ciphertextPath);
        if (File.Exists(metadataPath))
        {
            File.Delete(metadataPath);
        }
        return new QuarantineActionResult(
            "purged",
            normalizedId,
            null,
            metadata?.Sha256,
            metadata?.OriginalPath,
            metadata?.FileName,
            metadata?.FileSize);
    }

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        if (_masterKey.IsValueCreated)
        {
            CryptographicOperations.ZeroMemory(_masterKey.Value);
        }
        _disposed = true;
    }

    private byte[] LoadOrCreateMasterKey()
    {
        var keyPath = Path.Combine(_vaultDirectory, "vault.key");
        if (File.Exists(keyPath))
        {
            RestrictFilePermissions(keyPath);
            var storedKey = File.ReadAllBytes(keyPath);
            var key = OperatingSystem.IsWindows()
                ? ProtectedData.Unprotect(storedKey, null, DataProtectionScope.CurrentUser)
                : storedKey;
            if (key.Length != KeySize)
            {
                CryptographicOperations.ZeroMemory(key);
                throw new CryptographicException("The persisted vault key is not 256 bits.");
            }
            return key;
        }

        var generatedKey = RandomNumberGenerator.GetBytes(KeySize);
        var storedValue = OperatingSystem.IsWindows()
            ? ProtectedData.Protect(generatedKey, null, DataProtectionScope.CurrentUser)
            : generatedKey;
        try
        {
            using var output = new FileStream(keyPath, FileMode.CreateNew, FileAccess.Write, FileShare.None);
            output.Write(storedValue);
            output.Flush(flushToDisk: true);
            RestrictFilePermissions(keyPath);
            return generatedKey;
        }
        catch (IOException) when (File.Exists(keyPath))
        {
            CryptographicOperations.ZeroMemory(generatedKey);
            return LoadOrCreateMasterKey();
        }
        finally
        {
            if (!ReferenceEquals(storedValue, generatedKey))
            {
                CryptographicOperations.ZeroMemory(storedValue);
            }
        }
    }

    private byte[] DecryptVaultFile(string ciphertextPath)
    {
        var packed = File.ReadAllBytes(ciphertextPath);
        if (packed.Length < NonceSize + TagSize)
        {
            throw new InvalidDataException("The encrypted vault artifact is truncated.");
        }

        var nonce = packed.AsSpan(0, NonceSize);
        var tag = packed.AsSpan(NonceSize, TagSize);
        var ciphertext = packed.AsSpan(NonceSize + TagSize);
        var plaintext = new byte[ciphertext.Length];
        using var aes = new AesGcm(_masterKey.Value, TagSize);
        aes.Decrypt(nonce, ciphertext, tag, plaintext);
        return plaintext;
    }

    private void WriteMetadata(string metadataPath, QuarantineMetadata metadata)
    {
        var json = JsonSerializer.Serialize(metadata, MetadataJsonOptions);
        var bytes = Encoding.UTF8.GetBytes(json);
        var temporaryPath = Path.Combine(_vaultDirectory, $".{metadata.QuarantineId}.{Guid.NewGuid():N}.meta.tmp");
        try
        {
            using (var output = new FileStream(temporaryPath, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                output.Write(bytes);
                output.Flush(flushToDisk: true);
            }
            RestrictFilePermissions(temporaryPath);
            File.Move(temporaryPath, metadataPath, overwrite: true);
        }
        finally
        {
            if (File.Exists(temporaryPath))
            {
                File.Delete(temporaryPath);
            }
        }
    }

    private static QuarantineMetadata ReadMetadata(string metadataPath)
    {
        var json = File.ReadAllText(metadataPath);
        return JsonSerializer.Deserialize<QuarantineMetadata>(json, MetadataJsonOptions)
            ?? throw new InvalidDataException("Vault metadata is empty or invalid.");
    }

    private string GetVaultFilePath(string quarantineId) =>
        Path.Combine(_vaultDirectory, $"{quarantineId}.v1q");

    private string GetMetadataPath(string quarantineId) =>
        Path.Combine(_vaultDirectory, $"{quarantineId}.meta.json");

    private static string NormalizeQuarantineId(string quarantineId)
    {
        if (!Guid.TryParse(quarantineId, out var parsedId))
        {
            throw new ArgumentException("Invalid quarantine ID.", nameof(quarantineId));
        }
        return parsedId.ToString("D");
    }

    private static string ComputeSha256(byte[] content) =>
        Convert.ToHexString(SHA256.HashData(content));

    private static QuarantineActionResult Failure(
        string quarantineId,
        string originalPath,
        string details,
        string? sha256 = null) =>
        new("failed", quarantineId, null, sha256, originalPath, Path.GetFileName(originalPath), null, details);

    private static string GetDefaultVaultDirectory()
    {
        if (OperatingSystem.IsWindows())
        {
            return Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
                "VectorOne",
                "QuarantineVault");
        }

        var userProfile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        return Path.Combine(userProfile, ".local", "share", "vectorone", "quarantine_vault");
    }

    private static void RestrictDirectoryPermissions(string directoryPath)
    {
        if (!OperatingSystem.IsWindows())
        {
            File.SetUnixFileMode(
                directoryPath,
                UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
            return;
        }

        var currentUser = $"{Environment.UserDomainName}\\{Environment.UserName}";
        var startInfo = new ProcessStartInfo("icacls.exe")
        {
            UseShellExecute = false,
            CreateNoWindow = true
        };
        startInfo.ArgumentList.Add(directoryPath);
        startInfo.ArgumentList.Add("/inheritance:r");
        startInfo.ArgumentList.Add("/grant:r");
        startInfo.ArgumentList.Add($"{currentUser}:(OI)(CI)F");
        startInfo.ArgumentList.Add("*S-1-5-18:(OI)(CI)F");
        using var process = Process.Start(startInfo)
            ?? throw new InvalidOperationException("Could not start icacls to secure the quarantine vault.");
        process.WaitForExit();
        if (process.ExitCode != 0)
        {
            throw new InvalidOperationException($"Could not restrict permissions on quarantine vault '{directoryPath}'.");
        }
    }

    private static void RestrictFilePermissions(string filePath)
    {
        if (OperatingSystem.IsWindows())
        {
            return;
        }

        File.SetUnixFileMode(filePath, UnixFileMode.UserRead | UnixFileMode.UserWrite);
    }

    private void ThrowIfDisposed()
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
    }
}

public static class FileChangeSuppression
{
    private static readonly System.Collections.Concurrent.ConcurrentDictionary<string, DateTimeOffset> SuppressedPaths =
        new(OperatingSystem.IsWindows() ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal);

    public static void Suppress(string path, TimeSpan duration)
    {
        var fullPath = Path.GetFullPath(path);
        SuppressedPaths[fullPath] = DateTimeOffset.UtcNow.Add(duration);
    }

    public static bool IsSuppressed(string path)
    {
        string fullPath;
        try
        {
            fullPath = Path.GetFullPath(path);
        }
        catch (Exception ex) when (ex is ArgumentException or IOException or NotSupportedException)
        {
            return false;
        }

        if (!SuppressedPaths.TryGetValue(fullPath, out var expiresAt))
        {
            return false;
        }
        if (DateTimeOffset.UtcNow < expiresAt)
        {
            return true;
        }

        SuppressedPaths.TryRemove(fullPath, out _);
        return false;
    }
}
