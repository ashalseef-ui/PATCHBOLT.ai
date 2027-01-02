using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using PatchBolt.Application;
using PatchBolt.Infrastructure;
using Xunit;

namespace PatchBolt.Application.Tests;

/// <summary>
/// Builds and registers a short-lived self-signed catalog using the Windows SDK
/// tools on the ephemeral Windows CI runner. Catalog promotion remains fail-closed.
/// </summary>
public sealed class WindowsCatalogSignatureIntegrationTests
{
    private const string PfxPassword = "PatchBolt-Catalog-Fixture-2027!";

    [Fact]
    public async Task Catalog_member_trust_reads_catalog_signer_but_keeps_binding_fail_closed()
    {
        if (!OperatingSystem.IsWindows())
            return;

        var root = Path.Combine(Path.GetTempPath(), "PatchBolt-Catalog-Test-" + Guid.NewGuid().ToString("N"));
        var payloadDirectory = Path.Combine(root, "payload");
        var catalogDirectory = Path.Combine(root, "catalog");
        Directory.CreateDirectory(payloadDirectory);
        Directory.CreateDirectory(catalogDirectory);

        var packagePath = Path.Combine(payloadDirectory, "fixture.cab");
        var catalogPath = Path.Combine(catalogDirectory, "patchbolt-fixture.cat");
        var catalogName = Path.GetFileName(catalogPath);
        var cdfPath = Path.Combine(root, "patchbolt-fixture.cdf");
        var pfxPath = Path.Combine(root, "patchbolt-fixture.pfx");
        var payloadPath = Path.Combine(payloadDirectory, "payload.txt");

        IntPtr admin = IntPtr.Zero;
        IntPtr catalogContext = IntPtr.Zero;
        var catalogAdded = false;
        X509Certificate2? publicSigner = null;
        try
        {
            await File.WriteAllTextAsync(payloadPath, "PatchBolt controlled catalog member fixture", Encoding.ASCII);
            var makeCab = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.Windows), "System32", "makecab.exe");
            Assert.True(File.Exists(makeCab), $"makecab.exe was not found at {makeCab}");
            await RunToolAsync(makeCab, payloadPath, packagePath);

            var cdf = $"""
                [CatalogHeader]
                Name=patchbolt-fixture.cat
                ResultDir=.\catalog
                PublicVersion=0x00000001
                CatalogVersion=2
                HashAlgorithms=SHA256
                EncodingType=0x00010001

                [CatalogFiles]
                <HASH>fixture=.\payload\fixture.cab
                """;
            await File.WriteAllTextAsync(cdfPath, cdf + Environment.NewLine, Encoding.ASCII);

            publicSigner = CreateAndTrustSigningCertificate(pfxPath);
            var sdkMakeCat = FindWindowsSdkTool("makecat.exe");
            var sdkSignTool = FindWindowsSdkTool("signtool.exe");

            await RunToolAsync(sdkMakeCat, new[] { "-r", "-v", Path.GetFileName(cdfPath) }, root);
            Assert.True(File.Exists(catalogPath), "MakeCat did not create the catalog fixture.");

            await RunToolAsync(sdkSignTool, new[] { "sign", "/fd", "SHA256", "/f", pfxPath,
                "/p", PfxPassword, "/v", catalogPath }, null);
            await RunToolAsync(sdkSignTool, new[] { "verify", "/pa", "/v", catalogPath }, null);

            admin = await AcquireCatalogAdminAsync();

            catalogContext = await RunNativeWithTimeoutAsync(
                () => CryptCATAdminAddCatalog(admin, catalogPath, catalogName, 0),
                "CryptCATAdminAddCatalog");
            Assert.NotEqual(IntPtr.Zero, catalogContext);
            catalogAdded = true;
            Assert.True(await RunNativeWithTimeoutAsync(
                () => CryptCATAdminReleaseCatalogContext(admin, catalogContext, 0),
                "CryptCATAdminReleaseCatalogContext"));
            catalogContext = IntPtr.Zero;

            var info = new FileInfo(packagePath);
            var expectedHash = await ComputeSha256Async(packagePath);
            var verifier = new WindowsAuthenticodePackageSignatureVerifier();
            var result = await VerifyWithTimeoutAsync(verifier,
                new PackageSignatureVerificationRequest(packagePath, ".cab", expectedHash, info.Length));

            Assert.True(result.OperatingSystemTrustValid, result.Message);
            Assert.True(result.ArtifactBytesUnchanged, result.Message);
            Assert.Equal("CatalogTrusted", result.Code);
            Assert.Equal(publicSigner.Thumbprint, result.SignerThumbprintSha1);
            Assert.Equal(Convert.ToHexString(SHA256.HashData(publicSigner.RawData)),
                result.SignerThumbprintSha256);
            Assert.False(result.SignerIdentityBoundToVerifiedSignature,
                "Catalog promotion must remain fail-closed until catalog binding fixtures and independent review are complete.");

            await File.AppendAllTextAsync(packagePath, "tampered");
            var tamperedInfo = new FileInfo(packagePath);
            var tamperedHash = await ComputeSha256Async(packagePath);
            var tampered = await VerifyWithTimeoutAsync(verifier,
                new PackageSignatureVerificationRequest(packagePath, ".cab", tamperedHash, tamperedInfo.Length));
            Assert.False(tampered.OperatingSystemTrustValid, tampered.Message);
            Assert.Null(tampered.SignerThumbprintSha1);
            Assert.Null(tampered.SignerThumbprintSha256);
        }
        finally
        {
            if (catalogContext != IntPtr.Zero && admin != IntPtr.Zero)
            {
                try
                {
                    await RunNativeWithTimeoutAsync(
                        () => CryptCATAdminReleaseCatalogContext(admin, catalogContext, 0),
                        "CryptCATAdminReleaseCatalogContext(cleanup)");
                }
                catch { }
            }
            if (catalogAdded && admin != IntPtr.Zero)
            {
                try
                {
                    await RunNativeWithTimeoutAsync(
                        () => CryptCATAdminRemoveCatalog(admin, catalogName, 0),
                        "CryptCATAdminRemoveCatalog");
                }
                catch { }
            }
            if (admin != IntPtr.Zero)
            {
                try
                {
                    await RunNativeWithTimeoutAsync(
                        () => CryptCATAdminReleaseContext(admin, 0),
                        "CryptCATAdminReleaseContext");
                }
                catch { }
            }

            if (publicSigner is not null)
            {
                RemoveCertificateFromStore(StoreName.Root, publicSigner);
                RemoveCertificateFromStore(StoreName.TrustedPublisher, publicSigner);
                publicSigner.Dispose();
            }
            try { Directory.Delete(root, recursive: true); } catch (IOException) { } catch (UnauthorizedAccessException) { }
        }
    }

    private static async Task<IntPtr> AcquireCatalogAdminAsync()
    {
        return await Task.Run(() =>
        {
            IntPtr handle = IntPtr.Zero;
            if (!CryptCATAdminAcquireContext2(ref handle, IntPtr.Zero, "SHA256", IntPtr.Zero, 0))
                throw new Win32Exception(Marshal.GetLastWin32Error(),
                    "Could not acquire the Windows SHA-256 catalog administration context.");
            return handle;
        }).WaitAsync(TimeSpan.FromSeconds(45));
    }

    private static async Task<T> RunNativeWithTimeoutAsync<T>(Func<T> nativeCall, string operation)
    {
        try
        {
            return await Task.Run(nativeCall).WaitAsync(TimeSpan.FromSeconds(45));
        }
        catch (TimeoutException)
        {
            throw new TimeoutException($"Windows catalog API timed out: {operation}");
        }
    }

    private static X509Certificate2 CreateAndTrustSigningCertificate(string pfxPath)
    {
        using var rsa = RSA.Create(2048);
        var request = new CertificateRequest(
            "CN=PatchBolt Catalog Integration Fixture", rsa,
            HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
        var eku = new OidCollection { new("1.3.6.1.5.5.7.3.3") };
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(eku, true));
        using var signerWithPrivateKey = request.CreateSelfSigned(
            DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddDays(2));

        File.WriteAllBytes(pfxPath, signerWithPrivateKey.Export(X509ContentType.Pfx, PfxPassword));
        var publicSigner = X509CertificateLoader.LoadCertificate(signerWithPrivateKey.RawData);
        AddCertificateToStore(StoreName.Root, publicSigner);
        AddCertificateToStore(StoreName.TrustedPublisher, publicSigner);
        return publicSigner;
    }

    private static void AddCertificateToStore(StoreName storeName, X509Certificate2 certificate)
    {
        using var store = new X509Store(storeName, StoreLocation.CurrentUser);
        store.Open(OpenFlags.ReadWrite);
        store.Add(certificate);
    }

    private static void RemoveCertificateFromStore(StoreName storeName, X509Certificate2 certificate)
    {
        using var store = new X509Store(storeName, StoreLocation.CurrentUser);
        store.Open(OpenFlags.ReadWrite);
        foreach (var existing in store.Certificates.Find(X509FindType.FindByThumbprint, certificate.Thumbprint, false))
            store.Remove(existing);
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

    private static async Task RunToolAsync(
        string executable, params string[] arguments) =>
        await RunToolAsync(executable, arguments, workingDirectory: null);

    private static async Task<PackageSignatureVerificationResult> VerifyWithTimeoutAsync(
        WindowsAuthenticodePackageSignatureVerifier verifier,
        PackageSignatureVerificationRequest request)
    {
        return await Task.Run(() => verifier.VerifyAsync(request, CancellationToken.None))
            .WaitAsync(TimeSpan.FromSeconds(45));
    }

    private static async Task RunToolAsync(
        string executable, string[] arguments, string? workingDirectory)
    {
        var start = new ProcessStartInfo(executable)
        {
            UseShellExecute = false,
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            CreateNoWindow = true
        };
        if (!string.IsNullOrWhiteSpace(workingDirectory))
            start.WorkingDirectory = workingDirectory;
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

    [DllImport("wintrust.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CryptCATAdminAcquireContext2(
        ref IntPtr catalogAdmin, IntPtr subsystem, string hashAlgorithm, IntPtr strongHashPolicy, uint flags);

    [DllImport("wintrust.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr CryptCATAdminAddCatalog(
        IntPtr catalogAdmin, string catalogFile, string selectBaseName, uint flags);

    [DllImport("wintrust.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CryptCATAdminRemoveCatalog(
        IntPtr catalogAdmin, string catalogFileName, uint flags);

    [DllImport("wintrust.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CryptCATAdminReleaseCatalogContext(
        IntPtr catalogAdmin, IntPtr catalogContext, uint flags);

    [DllImport("wintrust.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CryptCATAdminReleaseContext(IntPtr catalogAdmin, uint flags);
}
