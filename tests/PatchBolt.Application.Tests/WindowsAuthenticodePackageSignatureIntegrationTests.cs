using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using PatchBolt.Application;
using PatchBolt.Infrastructure;
using Xunit;

namespace PatchBolt.Application.Tests;

/// <summary>
/// Exercises the native Windows trust provider against a real Microsoft-signed
/// Windows executable. This complements ABI/layout tests; it is not an endpoint test.
/// </summary>
public sealed class WindowsAuthenticodePackageSignatureIntegrationTests
{
    [Fact]
    public async Task Verifies_real_embedded_signature_and_binds_returned_signer_to_primary_signature()
    {
        if (!OperatingSystem.IsWindows())
            return;

        var windows = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        var sourcePath = Path.Combine(windows, "System32", "WindowsPowerShell", "v1.0", "powershell.exe");
        Assert.True(File.Exists(sourcePath), $"Expected signed Windows fixture was not found: {sourcePath}");

        using var expectedSigner = new X509Certificate2(X509Certificate.CreateFromSignedFile(sourcePath));
        var expectedSignerSha1 = expectedSigner.Thumbprint;
        var expectedSignerSha256 = Convert.ToHexString(SHA256.HashData(expectedSigner.RawData));
        var fileInfo = new FileInfo(sourcePath);
        var expectedHash = await ComputeSha256Async(sourcePath);

        var result = await new WindowsAuthenticodePackageSignatureVerifier().VerifyAsync(
            new PackageSignatureVerificationRequest(sourcePath, ".exe", expectedHash, fileInfo.Length),
            CancellationToken.None);

        Assert.True(result.OperatingSystemTrustValid, result.Message);
        Assert.True(result.ArtifactBytesUnchanged, result.Message);
        Assert.Equal("AuthenticodeTrusted", result.Code);
        Assert.Equal(expectedSignerSha1, result.SignerThumbprintSha1);
        Assert.Equal(expectedSignerSha256, result.SignerThumbprintSha256);
    }

    [Fact]
    public async Task Rejects_a_modified_copy_of_a_real_signed_windows_executable()
    {
        if (!OperatingSystem.IsWindows())
            return;

        var windows = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        var sourcePath = Path.Combine(windows, "System32", "WindowsPowerShell", "v1.0", "powershell.exe");
        Assert.True(File.Exists(sourcePath), $"Expected signed Windows fixture was not found: {sourcePath}");

        var directory = Path.Combine(Path.GetTempPath(), "PatchBolt-Signature-Test-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(directory);
        var tamperedPath = Path.Combine(directory, "tampered.exe");
        try
        {
            File.Copy(sourcePath, tamperedPath);
            await using (var stream = new FileStream(tamperedPath, FileMode.Open, FileAccess.ReadWrite, FileShare.None))
            {
                var firstByte = stream.ReadByte();
                Assert.NotEqual(-1, firstByte);
                stream.Position = 0;
                stream.WriteByte((byte)(firstByte ^ 0xFF));
                stream.Flush(flushToDisk: true);
            }

            var info = new FileInfo(tamperedPath);
            var hash = await ComputeSha256Async(tamperedPath);
            var result = await new WindowsAuthenticodePackageSignatureVerifier().VerifyAsync(
                new PackageSignatureVerificationRequest(tamperedPath, ".exe", hash, info.Length),
                CancellationToken.None);

            Assert.False(result.OperatingSystemTrustValid);
            Assert.Null(result.SignerThumbprintSha1);
            Assert.Null(result.SignerThumbprintSha256);
        }
        finally
        {
            Directory.Delete(directory, recursive: true);
        }
    }

    private static async Task<string> ComputeSha256Async(string path)
    {
        await using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read,
            1024 * 1024, FileOptions.Asynchronous | FileOptions.SequentialScan);
        return Convert.ToHexString(await SHA256.HashDataAsync(stream));
    }
}
