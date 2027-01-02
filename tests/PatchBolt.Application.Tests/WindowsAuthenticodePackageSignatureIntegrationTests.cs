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
    public async Task Verifies_real_embedded_windows_signature_and_binds_returned_signer_to_primary_signature()
    {
        if (!OperatingSystem.IsWindows())
            return;

        // dotnet.exe is installed by setup-dotnet on the Windows CI runner and
        // carries an embedded Authenticode signature (unlike some catalog-signed
        // inbox executables). Independently extract its embedded signer first.
        var dotnetRoot = Environment.GetEnvironmentVariable("DOTNET_ROOT");
        var candidates = new[]
        {
            string.IsNullOrWhiteSpace(dotnetRoot) ? null : Path.Combine(dotnetRoot, "dotnet.exe"),
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "dotnet", "dotnet.exe")
        };

        string? sourcePath = null;
        X509Certificate2? expectedSigner = null;
        foreach (var candidate in candidates.Where(path => !string.IsNullOrWhiteSpace(path)))
        {
            if (!File.Exists(candidate))
                continue;

            try
            {
                // LoadCertificateFromFile expects a certificate blob, not a PE
                // executable. CreateFromSignedFile extracts the Authenticode signer
                // certificate from the signed PE image.
#pragma warning disable SYSLIB0057 // Test-only oracle: extract the signer from a known signed PE fixture.
                using var embeddedCertificate = X509Certificate.CreateFromSignedFile(candidate!);
#pragma warning restore SYSLIB0057
                if (string.IsNullOrWhiteSpace(embeddedCertificate.GetCertHashString()))
                    continue;

                sourcePath = candidate;
                expectedSigner = X509CertificateLoader.LoadCertificate(embeddedCertificate.GetRawCertData());
                break;
            }
            catch (CryptographicException)
            {
                // Not an embedded-signature fixture; do not confuse catalog trust
                // with the embedded-signature path exercised by this test.
            }
        }

        Assert.NotNull(sourcePath);
        Assert.NotNull(expectedSigner);
        using (expectedSigner)
        {
            var fileInfo = new FileInfo(sourcePath!);
            var expectedHash = await ComputeSha256Async(sourcePath!);

            var result = await new WindowsAuthenticodePackageSignatureVerifier().VerifyAsync(
                new PackageSignatureVerificationRequest(sourcePath!, ".exe", expectedHash, fileInfo.Length),
                CancellationToken.None);

            Assert.True(result.OperatingSystemTrustValid, result.Message);
            Assert.True(result.ArtifactBytesUnchanged, result.Message);
            Assert.Equal("AuthenticodeTrusted", result.Code);
            Assert.True(result.SignerIdentityBoundToVerifiedSignature,
                "The production verifier must bind the signer from the exact single-signature PKCS#7 message accepted by WinVerifyTrust.");
            Assert.Equal(0, result.VerifiedSignatureIndex);
            Assert.Equal(expectedSigner.GetCertHashString(), result.SignerThumbprintSha1);
            Assert.Equal(Convert.ToHexString(SHA256.HashData(expectedSigner.RawData)),
                result.SignerThumbprintSha256);
        }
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
