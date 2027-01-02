using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using PatchBolt.Application;
using PatchBolt.Infrastructure;
using Xunit;

namespace PatchBolt.Application.Tests;

/// <summary>
/// Builds and registers a short-lived self-signed catalog on the ephemeral Windows
/// CI runner. The verifier must validate the catalog member and read its PKCS#7
/// signer, but catalog promotion must remain fail-closed until broader review.
/// </summary>
public sealed class WindowsCatalogSignatureIntegrationTests
{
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

        var catalogPath = Path.Combine(catalogDirectory, "patchbolt-fixture.cat");
        var catalogName = Path.GetFileName(catalogPath);
        var thumbprintPath = Path.Combine(root, "certificate-thumbprint.txt");
        var setupScript = Path.Combine(root, "setup-catalog.ps1");
        var cleanupScript = Path.Combine(root, "cleanup-catalog.ps1");
        var setup = """
            param([string]$PayloadDirectory, [string]$CatalogPath, [string]$ThumbprintPath)
            $ErrorActionPreference = 'Stop'
            $payload = Join-Path $PayloadDirectory 'payload.txt'
            $cab = Join-Path $PayloadDirectory 'fixture.cab'
            Set-Content -LiteralPath $payload -Value 'PatchBolt controlled catalog member fixture' -Encoding Ascii
            $makecab = (Get-Command makecab.exe -ErrorAction Stop).Source
            & $makecab $payload $cab | Out-Null
            if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $cab)) {
                throw 'makecab failed to create the controlled CAB fixture.'
            }

            New-FileCatalog -Path $PayloadDirectory -CatalogFilePath $CatalogPath -CatalogVersion 2.0 | Out-Null
            $certificate = New-SelfSignedCertificate -Subject 'CN=PatchBolt Catalog Integration Fixture' -Type CodeSigningCert -KeyAlgorithm RSA -KeyLength 2048 -HashAlgorithm SHA256 -CertStoreLocation 'Cert:\CurrentUser\My' -NotAfter (Get-Date).AddDays(2)
            Set-Content -LiteralPath $ThumbprintPath -Value $certificate.Thumbprint -NoNewline
            foreach ($storeName in @('Root', 'TrustedPublisher')) {
                $store = [System.Security.Cryptography.X509Certificates.X509Store]::new(
                    $storeName, [System.Security.Cryptography.X509Certificates.StoreLocation]::CurrentUser)
                $store.Open([System.Security.Cryptography.X509Certificates.OpenFlags]::ReadWrite)
                try { $store.Add($certificate) } finally { $store.Close() }
            }

            $signature = Set-AuthenticodeSignature -FilePath $CatalogPath -Certificate $certificate -HashAlgorithm SHA256
            if ($signature.Status -ne [System.Management.Automation.SignatureStatus]::Valid) {
                throw "Catalog signature was not trusted: $($signature.Status) $($signature.StatusMessage)"
            }
            Write-Output $certificate.Thumbprint
            """;
        var cleanup = """
            param([string]$ThumbprintPath)
            $ErrorActionPreference = 'Stop'
            if (-not (Test-Path -LiteralPath $ThumbprintPath)) { exit 0 }
            $thumbprint = (Get-Content -LiteralPath $ThumbprintPath -Raw).Trim()
            foreach ($storeName in @('Root', 'TrustedPublisher', 'My')) {
                $store = [System.Security.Cryptography.X509Certificates.X509Store]::new(
                    $storeName, [System.Security.Cryptography.X509Certificates.StoreLocation]::CurrentUser)
                $store.Open([System.Security.Cryptography.X509Certificates.OpenFlags]::ReadWrite)
                try {
                    foreach ($certificate in @($store.Certificates | Where-Object Thumbprint -eq $thumbprint)) {
                        $store.Remove($certificate)
                    }
                } finally { $store.Close() }
            }
            """;

        await File.WriteAllTextAsync(setupScript, setup, Encoding.UTF8);
        await File.WriteAllTextAsync(cleanupScript, cleanup, Encoding.UTF8);

        IntPtr admin = IntPtr.Zero;
        IntPtr catalogContext = IntPtr.Zero;
        var catalogAdded = false;
        try
        {
            var setupOutput = await RunPowerShellAsync(
                setupScript, payloadDirectory, catalogPath, thumbprintPath);
            var thumbprint = File.ReadAllText(thumbprintPath).Trim();
            Assert.Matches("^[0-9A-Fa-f]{40}$", thumbprint);

            Assert.True(CryptCATAdminAcquireContext2(
                ref admin, IntPtr.Zero, "SHA256", IntPtr.Zero, 0),
                "Could not acquire the Windows SHA-256 catalog administration context.");

            catalogContext = CryptCATAdminAddCatalog(admin, catalogPath, catalogName, 0);
            Assert.NotEqual(IntPtr.Zero, catalogContext);
            catalogAdded = true;
            Assert.True(CryptCATAdminReleaseCatalogContext(admin, catalogContext, 0));
            catalogContext = IntPtr.Zero;

            var packagePath = Path.Combine(payloadDirectory, "fixture.cab");
            var info = new FileInfo(packagePath);
            var expectedHash = await ComputeSha256Async(packagePath);
            var result = await new WindowsAuthenticodePackageSignatureVerifier().VerifyAsync(
                new PackageSignatureVerificationRequest(packagePath, ".cab", expectedHash, info.Length),
                CancellationToken.None);

            Assert.True(result.OperatingSystemTrustValid, result.Message);
            Assert.True(result.ArtifactBytesUnchanged, result.Message);
            Assert.Equal("AuthenticodeTrusted", result.Code);
            Assert.Equal(thumbprint, result.SignerThumbprintSha1);
            Assert.NotNull(result.SignerThumbprintSha256);
            Assert.False(result.SignerIdentityBoundToVerifiedSignature,
                "Catalog promotion must remain fail-closed until catalog binding fixtures and independent review are complete.");
            Assert.True(setupOutput.Contains(thumbprint, StringComparison.OrdinalIgnoreCase));
        }
        finally
        {
            if (catalogContext != IntPtr.Zero && admin != IntPtr.Zero)
                CryptCATAdminReleaseCatalogContext(admin, catalogContext, 0);
            if (catalogAdded && admin != IntPtr.Zero &&
                !CryptCATAdminRemoveCatalog(admin, catalogName, 0))
                throw new Win32Exception(Marshal.GetLastWin32Error(), "Could not remove the temporary catalog from the Windows catalog database.");
            if (admin != IntPtr.Zero)
                CryptCATAdminReleaseContext(admin, 0);

            try { await RunPowerShellAsync(cleanupScript, thumbprintPath); }
            catch { /* Best-effort cleanup; the CI runner is ephemeral. */ }
            try { Directory.Delete(root, recursive: true); } catch (IOException) { } catch (UnauthorizedAccessException) { }
        }
    }

    private static async Task<string> RunPowerShellAsync(string scriptPath, params string[] arguments)
    {
        var windowsPowerShell = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.Windows),
            "System32", "WindowsPowerShell", "v1.0", "powershell.exe");
        if (!File.Exists(windowsPowerShell))
            throw new FileNotFoundException("Windows PowerShell 5.1 is required for the catalog fixture.", windowsPowerShell);

        var start = new ProcessStartInfo(windowsPowerShell)
        {
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            CreateNoWindow = true
        };
        start.ArgumentList.Add("-NoProfile");
        start.ArgumentList.Add("-NonInteractive");
        start.ArgumentList.Add("-ExecutionPolicy");
        start.ArgumentList.Add("Bypass");
        start.ArgumentList.Add("-File");
        start.ArgumentList.Add(scriptPath);
        foreach (var argument in arguments)
            start.ArgumentList.Add(argument);

        using var process = Process.Start(start)
            ?? throw new InvalidOperationException("Could not start Windows PowerShell for the catalog fixture.");
        var stdoutTask = process.StandardOutput.ReadToEndAsync();
        var stderrTask = process.StandardError.ReadToEndAsync();
        await process.WaitForExitAsync();
        var stdout = await stdoutTask;
        var stderr = await stderrTask;
        if (process.ExitCode != 0)
            throw new InvalidOperationException($"PowerShell catalog fixture failed ({process.ExitCode}): {stderr}\n{stdout}");
        return stdout;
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
