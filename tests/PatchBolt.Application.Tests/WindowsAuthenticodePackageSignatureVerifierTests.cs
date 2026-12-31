using System.Diagnostics;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using PatchBolt.Application;
using PatchBolt.Infrastructure;
using Xunit;
using Xunit.Abstractions;

namespace PatchBolt.Application.Tests;

public sealed class WindowsAuthenticodePackageSignatureVerifierTests
{
    private readonly WindowsAuthenticodePackageSignatureVerifier _verifier = new();
    private readonly ITestOutputHelper _output;

    public WindowsAuthenticodePackageSignatureVerifierTests(ITestOutputHelper output) => _output = output;

    [Fact]
    public void NativeWinTrustStructuresMatchWindowsAbiLayout()
    {
        var fileInfo = GetNativeType("WinTrustFileInfo");
        var trustData = GetNativeType("WinTrustData");
        var signatureSettings = GetNativeType("WinTrustSignatureSettings");
        var pointerSize = IntPtr.Size;

        Assert.Equal(pointerSize == 8 ? 32 : 16, Marshal.SizeOf(fileInfo));
        Assert.Equal(pointerSize == 8 ? 88 : 52, Marshal.SizeOf(trustData));
        Assert.Equal(pointerSize == 8 ? 32 : 24, Marshal.SizeOf(signatureSettings));
        Assert.Equal(pointerSize == 8 ? 80 : 48, Marshal.OffsetOf(trustData, "SignatureSettings").ToInt32());
        Assert.Equal(pointerSize == 8 ? 24 : 20, Marshal.OffsetOf(signatureSettings, "CryptoPolicy").ToInt32());
    }

    private static Type GetNativeType(string name) =>
        typeof(WindowsAuthenticodePackageSignatureVerifier).GetNestedType(name, BindingFlags.NonPublic)
        ?? throw new InvalidOperationException($"Native structure {name} was not found.");

    [Fact]
    public async Task CatalogFormatsAreRejectedWithoutTryingEmbeddedVerification()
    {
        var result = await _verifier.VerifyAsync(
            new PackageSignatureVerificationRequest("not-opened.cab", ".cab", new string('A', 64), 12),
            CancellationToken.None);

        Assert.False(result.OperatingSystemTrustValid);
        Assert.Equal("CatalogVerificationRequired", result.Code);
        Assert.Null(result.SignerSubject);
        Assert.Null(result.SignerThumbprintSha1);
        Assert.Null(result.SignerThumbprintSha256);
    }

    [Fact]
    public async Task InvalidArtifactMetadataIsRejected()
    {
        if (!OperatingSystem.IsWindows())
            return;

        var result = await _verifier.VerifyAsync(
            new PackageSignatureVerificationRequest("not-opened.exe", ".exe", "bad-hash", 12),
            CancellationToken.None);

        Assert.False(result.OperatingSystemTrustValid);
        Assert.Equal("ArtifactMetadataInvalid", result.Code);
        Assert.Null(result.SignerSubject);
        Assert.Null(result.SignerThumbprintSha1);
        Assert.Null(result.SignerThumbprintSha256);
    }

    [Fact]
    public async Task MissingPackagePathFailsClosed()
    {
        if (!OperatingSystem.IsWindows())
            return;

        var result = await _verifier.VerifyAsync(
            new PackageSignatureVerificationRequest(
                Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString("N") + ".exe"),
                ".exe", new string('A', 64), 12),
            CancellationToken.None);

        Assert.False(result.OperatingSystemTrustValid);
        Assert.Equal("VerificationError", result.Code);
        Assert.Null(result.SignerSubject);
        Assert.Null(result.SignerThumbprintSha1);
        Assert.Null(result.SignerThumbprintSha256);
    }

    [Fact]
    public async Task NativeTrustInteropProcessesARealWindowsExecutableAndClosesState()
    {
        if (!OperatingSystem.IsWindows())
            return;

        var sourcePath = Environment.ProcessPath;
        Assert.False(string.IsNullOrWhiteSpace(sourcePath));
        Assert.True(File.Exists(sourcePath));

        var directory = Path.Combine(Path.GetTempPath(), "PatchBolt-Authenticode-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(directory);
        var fixturePath = Path.Combine(directory, "interop-fixture.exe");
        try
        {
            File.Copy(sourcePath, fixturePath);
            var bytes = await File.ReadAllBytesAsync(fixturePath);
            var result = await _verifier.VerifyAsync(
                new PackageSignatureVerificationRequest(
                    fixturePath, ".exe", Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(bytes)), bytes.LongLength),
                CancellationToken.None);

            // The runner executable may or may not have a trusted signature. Both native trust
            // outcomes are valid test paths; interop and state-cleanup failures are not.
            Assert.Contains(result.Code, new[] { "AuthenticodeTrusted", "AuthenticodeTrustFailed" });
            Assert.Null(result.SignerSubject);
            Assert.Null(result.SignerThumbprintSha1);
            Assert.Null(result.SignerThumbprintSha256);
        }
        finally
        {
            Directory.Delete(directory, recursive: true);
        }
    }

    [Fact]
    public async Task NativeVerifierAcceptsControlledSingleAndDualSignedExecutable()
    {
        if (!OperatingSystem.IsWindows())
            return;

        var signTool = FindSignTool();
        if (signTool is null)
        {
            _output.WriteLine("SKIPPED: Windows SDK SignTool was not found; controlled signing fixture was not generated.");
            return;
        }

        var directory = Path.Combine(Path.GetTempPath(), "PatchBolt-SignedFixture-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(directory);
        var sourcePath = Environment.ProcessPath;
        Assert.False(string.IsNullOrWhiteSpace(sourcePath));
        var fixturePath = Path.Combine(directory, "controlled-fixture.exe");
        var firstPfx = Path.Combine(directory, "first.pfx");
        var secondPfx = Path.Combine(directory, "second.pfx");
        const string password = "PatchBolt-Test-Only-Temporary-Password";
        var trustedThumbprints = new List<string>();

        try
        {
            File.Copy(sourcePath, fixturePath);
            using var first = CreateTestCodeSigningCertificate("PatchBolt test signer one");
            using var second = CreateTestCodeSigningCertificate("PatchBolt test signer two");
            File.WriteAllBytes(firstPfx, first.Export(X509ContentType.Pfx, password));
            File.WriteAllBytes(secondPfx, second.Export(X509ContentType.Pfx, password));
            TrustForCurrentUser(first, trustedThumbprints);
            TrustForCurrentUser(second, trustedThumbprints);

            await RunSignTool(signTool, "sign", "/fd", "SHA256", "/f", firstPfx, "/p", password, fixturePath);
            var singleResult = await VerifyFixture(fixturePath);
            Assert.True(singleResult.OperatingSystemTrustValid, singleResult.Message);
            Assert.Equal("AuthenticodeTrusted", singleResult.Code);
            Assert.True(singleResult.ArtifactBytesUnchanged);
            Assert.Null(singleResult.SignerSubject);
            Assert.Null(singleResult.SignerThumbprintSha1);
            Assert.Null(singleResult.SignerThumbprintSha256);

            await RunSignTool(signTool, "sign", "/as", "/fd", "SHA256", "/f", secondPfx, "/p", password, fixturePath);
            var dualResult = await VerifyFixture(fixturePath);
            Assert.True(dualResult.OperatingSystemTrustValid, dualResult.Message);
            Assert.Equal("AuthenticodeTrusted", dualResult.Code);
            Assert.True(dualResult.ArtifactBytesUnchanged);
            Assert.Null(dualResult.SignerSubject);
            Assert.Null(dualResult.SignerThumbprintSha1);
            Assert.Null(dualResult.SignerThumbprintSha256);

            var tamperedBytes = await File.ReadAllBytesAsync(fixturePath);
            tamperedBytes[^1] ^= 0x01;
            await File.WriteAllBytesAsync(fixturePath, tamperedBytes);
            var tamperedResult = await VerifyFixture(fixturePath);
            Assert.False(tamperedResult.OperatingSystemTrustValid);
            Assert.Equal("AuthenticodeTrustFailed", tamperedResult.Code);
            Assert.Null(tamperedResult.SignerSubject);
            Assert.Null(tamperedResult.SignerThumbprintSha1);
            Assert.Null(tamperedResult.SignerThumbprintSha256);
        }
        finally
        {
            RemoveCurrentUserTrust(trustedThumbprints);
            Directory.Delete(directory, recursive: true);
        }
    }

    private async Task<PackageSignatureVerificationResult> VerifyFixture(string path)
    {
        var bytes = await File.ReadAllBytesAsync(path);
        // WinVerifyTrust may perform certificate-chain/revocation retrieval. Bound the
        // integration test so a runner/network trust-provider stall cannot hang CI.
        return await Task.Run(() => _verifier.VerifyAsync(
                new PackageSignatureVerificationRequest(
                    path,
                    ".exe",
                    Convert.ToHexString(SHA256.HashData(bytes)),
                    bytes.LongLength),
                CancellationToken.None))
            .WaitAsync(TimeSpan.FromSeconds(45));
    }

    private static X509Certificate2 CreateTestCodeSigningCertificate(string subject)
    {
        // Use an explicitly exportable software-backed CNG key so SignTool can consume
        // the temporary PFX on Windows CI. The key exists only for this test fixture.
        using var cngKey = CngKey.Create(CngAlgorithm.Rsa, null, new CngKeyCreationParameters
        {
            Provider = CngProvider.MicrosoftSoftwareKeyStorageProvider,
            ExportPolicy = CngExportPolicies.AllowExport,
            KeyUsage = CngKeyUsages.Signing
        });
        using var key = new RSACng(cngKey);
        key.KeySize = 2048;
        var request = new CertificateRequest(
            new X500DistinguishedName($"CN={subject}"),
            key,
            HashAlgorithmName.SHA256,
            RSASignaturePadding.Pkcs1);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
        var usages = new OidCollection { new("1.3.6.1.5.5.7.3.3") };
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(usages, true));
        var serial = RandomNumberGenerator.GetBytes(16);
        serial[0] &= 0x7F;
        using var publicCertificate = request.Create(
            request.SubjectName,
            X509SignatureGenerator.CreateForRSA(key, RSASignaturePadding.Pkcs1),
            DateTimeOffset.UtcNow.AddMinutes(-5),
            DateTimeOffset.UtcNow.AddDays(2),
            serial);
        return publicCertificate.CopyWithPrivateKey(key);
    }

    private static void TrustForCurrentUser(X509Certificate2 certificate, ICollection<string> thumbprints)
    {
        // Record first so cleanup still runs if adding to the second store fails.
        thumbprints.Add(certificate.Thumbprint);
        using var publicCertificate = new X509Certificate2(certificate.RawData);
        foreach (var storeName in new[] { StoreName.Root, StoreName.TrustedPublisher })
        {
            using var store = new X509Store(storeName, StoreLocation.CurrentUser);
            store.Open(OpenFlags.ReadWrite);
            store.Add(publicCertificate);
        }
    }

    private static void RemoveCurrentUserTrust(IEnumerable<string> thumbprints)
    {
        foreach (var storeName in new[] { StoreName.Root, StoreName.TrustedPublisher })
        {
            using var store = new X509Store(storeName, StoreLocation.CurrentUser);
            store.Open(OpenFlags.ReadWrite);
            foreach (var thumbprint in thumbprints)
            {
                var matches = store.Certificates.Find(
                    X509FindType.FindByThumbprint, thumbprint, validOnly: false);
                foreach (var certificate in matches)
                {
                    store.Remove(certificate);
                    certificate.Dispose();
                }
            }
        }
    }

    private static string? FindSignTool()
    {
        var roots = new[]
        {
            Environment.GetEnvironmentVariable("WindowsSdkDir"),
            Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86) + @"\\Windows Kits\\10\\bin",
            Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles) + @"\\Windows Kits\\10\\bin"
        }.Where(path => !string.IsNullOrWhiteSpace(path) && Directory.Exists(path));

        foreach (var root in roots)
        {
            var direct = Path.Combine(root!, "x64", "signtool.exe");
            if (File.Exists(direct))
                return direct;
            foreach (var version in Directory.GetDirectories(root!).OrderByDescending(path => path, StringComparer.OrdinalIgnoreCase))
            {
                var candidate = Path.Combine(version, "x64", "signtool.exe");
                if (File.Exists(candidate))
                    return candidate;
            }
        }
        return null;
    }

    private static async Task RunSignTool(string executable, params string[] arguments)
    {
        var start = new ProcessStartInfo(executable)
        {
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            CreateNoWindow = true
        };
        foreach (var argument in arguments)
            start.ArgumentList.Add(argument);

        using var process = Process.Start(start)
            ?? throw new InvalidOperationException("Windows SDK SignTool could not be started.");
        var stdout = process.StandardOutput.ReadToEndAsync();
        var stderr = process.StandardError.ReadToEndAsync();
        try
        {
            await process.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(30));
        }
        catch (TimeoutException)
        {
            try { process.Kill(entireProcessTree: true); } catch (InvalidOperationException) { }
            throw new TimeoutException("Windows SDK SignTool exceeded the 30-second integration-test limit.");
        }
        var output = await stdout;
        var error = await stderr;
        Assert.True(process.ExitCode == 0,
            $"SignTool failed with exit code {process.ExitCode}. Output: {output} {error}");
    }

    [Fact]
    public async Task CancellationIsHonoredBeforeNativeCalls()
    {
        using var cancellation = new CancellationTokenSource();
        cancellation.Cancel();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            _verifier.VerifyAsync(
                new PackageSignatureVerificationRequest("unused.exe", ".exe", new string('A', 64), 12),
                cancellation.Token));
    }
}
