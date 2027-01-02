using System.Diagnostics;
using System.Security.Cryptography;
using System.Text.Json;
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
            Assert.True(result.SignerCertificateChainTrusted);
            Assert.NotNull(result.SignerCertificateChainJson);
            Assert.NotNull(result.SignerChainStatusJson);
            using var chainDocument = JsonDocument.Parse(result.SignerCertificateChainJson!);
            var chainElements = chainDocument.RootElement.EnumerateArray().ToArray();
            Assert.NotEmpty(chainElements);
            Assert.Equal(result.SignerThumbprintSha256,
                chainElements[0].GetProperty("CertificateSha256").GetString());
            using var statusDocument = JsonDocument.Parse(result.SignerChainStatusJson!);
            Assert.Equal(JsonValueKind.Array, statusDocument.RootElement.ValueKind);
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


    [Fact]
    public async Task Rejects_secondary_embedded_signature_until_every_signer_can_be_checked()
    {
        if (!OperatingSystem.IsWindows())
            return;

        var dotnetRoot = Environment.GetEnvironmentVariable("DOTNET_ROOT");
        var sourcePath = !string.IsNullOrWhiteSpace(dotnetRoot)
            ? Path.Combine(dotnetRoot, "dotnet.exe")
            : Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "dotnet", "dotnet.exe");
        Assert.True(File.Exists(sourcePath), $"Expected signed PE fixture was not found: {sourcePath}");

        var directory = Path.Combine(Path.GetTempPath(), "PatchBolt-DualSignature-Test-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(directory);
        var signedPath = Path.Combine(directory, "dual-signed.exe");
        var pfxPath = Path.Combine(directory, "secondary-signer.pfx");
        const string pfxPassword = "PatchBolt-Dual-Signature-2027!";
        try
        {
            File.Copy(sourcePath, signedPath);
            using (var rsa = RSA.Create(2048))
            {
                var request = new CertificateRequest(
                    "CN=PatchBolt Secondary Signature Fixture", rsa,
                    HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
                request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
                request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
                var eku = new OidCollection { new("1.3.6.1.5.5.7.3.3") };
                request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(eku, true));
                using var certificate = request.CreateSelfSigned(
                    DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddDays(2));
                await File.WriteAllBytesAsync(pfxPath, certificate.Export(X509ContentType.Pfx, pfxPassword));
            }

            var signtool = FindWindowsSdkTool("signtool.exe");
            await RunToolAsync(signtool, "sign", "/as", "/fd", "SHA256", "/f", pfxPath,
                "/p", pfxPassword, "/v", signedPath);

            var info = new FileInfo(signedPath);
            var hash = await ComputeSha256Async(signedPath);
            var result = await new WindowsAuthenticodePackageSignatureVerifier().VerifyAsync(
                new PackageSignatureVerificationRequest(signedPath, ".exe", hash, info.Length),
                CancellationToken.None);

            Assert.Equal("AuthenticodeSignerIdentityAmbiguous", result.Code);
            Assert.False(result.OperatingSystemTrustValid);
            Assert.False(result.SignerIdentityBoundToVerifiedSignature);
            Assert.Null(result.SignerThumbprintSha1);
            Assert.Null(result.SignerThumbprintSha256);
        }
        finally
        {
            try { Directory.Delete(directory, recursive: true); }
            catch (IOException) { }
            catch (UnauthorizedAccessException) { }
        }
    }

    private static string FindWindowsSdkTool(string toolName)
    {
        var sdkRoot = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86),
            "Windows Kits", "10", "bin");
        if (!Directory.Exists(sdkRoot))
            throw new DirectoryNotFoundException($"Windows SDK binary directory was not found: {sdkRoot}");

        var versionDirectories = Directory.GetDirectories(sdkRoot)
            .OrderByDescending(path =>
                Version.TryParse(Path.GetFileName(path), out var version) ? version : new Version(0, 0));
        foreach (var versionDirectory in versionDirectories)
        {
            foreach (var architecture in new[] { "x64", "x86" })
            {
                var candidate = Path.Combine(versionDirectory, architecture, toolName);
                if (File.Exists(candidate))
                    return candidate;
            }
        }

        throw new FileNotFoundException($"Windows SDK tool {toolName} was not found under {sdkRoot}");
    }

    private static async Task RunToolAsync(string executable, params string[] arguments)
    {
        var start = new ProcessStartInfo(executable)
        {
            UseShellExecute = false,
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            CreateNoWindow = true
        };
        foreach (var argument in arguments)
            start.ArgumentList.Add(argument);

        using var process = Process.Start(start)
            ?? throw new InvalidOperationException($"Could not start Windows SDK tool: {executable}");
        process.StandardInput.Close();
        var stdoutTask = process.StandardOutput.ReadToEndAsync();
        var stderrTask = process.StandardError.ReadToEndAsync();
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(45));
        try
        {
            await process.WaitForExitAsync(timeout.Token);
        }
        catch (OperationCanceledException)
        {
            try { process.Kill(entireProcessTree: true); } catch (InvalidOperationException) { }
            throw new TimeoutException($"Windows SDK tool timed out after 45 seconds: {executable}");
        }

        var stdout = await stdoutTask;
        var stderr = await stderrTask;
        if (process.ExitCode != 0)
            throw new InvalidOperationException(
                $"Windows SDK tool failed ({process.ExitCode}): {executable} {string.Join(" ", arguments)}\n{stderr}\n{stdout}");
    }

    private static async Task<string> ComputeSha256Async(string path)
    {
        await using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read,
            1024 * 1024, FileOptions.Asynchronous | FileOptions.SequentialScan);
        return Convert.ToHexString(await SHA256.HashDataAsync(stream));
    }
}
