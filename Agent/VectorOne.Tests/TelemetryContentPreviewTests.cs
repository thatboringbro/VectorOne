using VectorOne;

namespace VectorOne.Tests;

public class TelemetryContentPreviewTests
{
    [Fact]
    public async Task ContentPreviewIsBase64EncodedAndCappedAt256Kilobytes()
    {
        var contents = Enumerable.Range(0, Worker.MaxContentPreviewBytes + 1024)
            .Select(index => (byte)(index % 251))
            .ToArray();
        var path = Path.Combine(Path.GetTempPath(), $"vectorone-preview-{Guid.NewGuid():N}.bin");
        await File.WriteAllBytesAsync(path, contents);

        try
        {
            var encoded = await Worker.ReadContentPreviewBase64Async(path);

            Assert.NotNull(encoded);
            var decoded = Convert.FromBase64String(encoded);
            Assert.Equal(Worker.MaxContentPreviewBytes, decoded.Length);
            Assert.Equal(contents.Take(Worker.MaxContentPreviewBytes), decoded);
        }
        finally
        {
            File.Delete(path);
        }
    }

    [Fact]
    public async Task ContentPreviewReturnsNullWhenFileCannotBeRead()
    {
        var encoded = await Worker.ReadContentPreviewBase64Async(
            Path.Combine(Path.GetTempPath(), $"missing-{Guid.NewGuid():N}.bin"));

        Assert.Null(encoded);
    }
}
