using System.Security.Cryptography;
using System.Text.Json;
using PatchBolt.Application;
using PatchBolt.Infrastructure;
using Xunit;

namespace PatchBolt.Application.Tests;

/// <summary>
/// Uses a real installed Windows driver-store catalog and one of its member files.
/// This exercises catalog trust and PKCS#7 signer extraction without mutating the
/// runner's certificate stores or catalog database. It is not a valid CAB/MSU
/// container fixture, so catalog promotion remains fail-closed.
/// </summary>
public sealed class WindowsCatalogSignatureIntegrationTests
{
    [Fact]
    public async Task Installed_catalog_member_signer_is_read_but_catalog_binding_stays_fail_closed()
    {
        if (!OperatingSystem.IsWindows())
            return;

        var windows = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        var driverStore = Path.Combine(windows, "System32", "DriverStore", "FileRepository");
        Assert.True(Directory.Exists(driverStore), $"Windows driver store was not found: {driverStore}");

        var candidates = new List<string>();
        foreach (var packageDirectory in Directory.EnumerateDirectories(driverStore).Take(150))
        {
            if (!Directory.EnumerateFiles(packageDirectory, "*.cat", SearchOption.TopDirectoryOnly).Any())
                continue;

            candidates.AddRange(Directory.EnumerateFiles(packageDirectory, "*.sys", SearchOption.TopDirectoryOnly).Take(3));
            if (candidates.Count >= 40)
                break;
        }

        Assert.NotEmpty(candidates);

        var temporaryDirectory = Path.Combine(Path.GetTempPath(), "PatchBolt-Catalog-Member-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(temporaryDirectory);
        var packagePath = Path.Combine(temporaryDirectory, "fixture.cab");
        try
        {
            var verifier = new WindowsAuthenticodePackageSignatureVerifier();
            var failures = new List<string>();
            foreach (var candidate in candidates.Take(40))
            {
                try
                {
                    File.Copy(candidate, packagePath, overwrite: true);
                    var info = new FileInfo(packagePath);
                    var hash = await ComputeSha256Async(packagePath);
                    var result = await verifier.VerifyAsync(
                        new PackageSignatureVerificationRequest(packagePath, ".cab", hash, info.Length),
                        CancellationToken.None);

                    if (!result.OperatingSystemTrustValid ||
                        string.IsNullOrWhiteSpace(result.SignerThumbprintSha1) ||
                        string.IsNullOrWhiteSpace(result.SignerThumbprintSha256))
                    {
                        failures.Add($"{Path.GetFileName(candidate)}:{result.Code}");
                        continue;
                    }

                    Assert.Equal("CatalogTrusted", result.Code);
                    Assert.False(result.SignerIdentityBoundToVerifiedSignature,
                        "Catalog promotion must remain fail-closed until a controlled CAB/MSU fixture proves the full catalog binding contract.");
                    Assert.Equal("CatalogAuthenticode", result.SignatureKind);
                    Assert.Equal(0, result.VerifiedSignatureIndex);
                    Assert.True(result.SignerCertificateChainTrusted);
                    Assert.NotNull(result.SignerCertificateChainJson);
                    Assert.NotNull(result.SignerChainStatusJson);
                    using (var chainDocument = JsonDocument.Parse(result.SignerCertificateChainJson!))
                    {
                        var chainElements = chainDocument.RootElement.EnumerateArray().ToArray();
                        Assert.NotEmpty(chainElements);
                        Assert.Equal(result.SignerThumbprintSha256,
                            chainElements[0].GetProperty("CertificateSha256").GetString());
                    }

                    await File.AppendAllTextAsync(packagePath, "tampered");
                    var tamperedInfo = new FileInfo(packagePath);
                    var tamperedHash = await ComputeSha256Async(packagePath);
                    var tampered = await verifier.VerifyAsync(
                        new PackageSignatureVerificationRequest(packagePath, ".cab", tamperedHash, tamperedInfo.Length),
                        CancellationToken.None);
                    Assert.False(tampered.OperatingSystemTrustValid, tampered.Message);
                    Assert.Null(tampered.SignerThumbprintSha1);
                    Assert.Null(tampered.SignerThumbprintSha256);
                    return;
                }
                catch (IOException)
                {
                    failures.Add($"{Path.GetFileName(candidate)}:FileUnavailable");
                }
                catch (UnauthorizedAccessException)
                {
                    failures.Add($"{Path.GetFileName(candidate)}:AccessDenied");
                }
            }

            Assert.Fail("No trusted SHA-256 catalog member with a single readable PKCS#7 signer was found in the installed driver store. Tried: " +
                string.Join(", ", failures));
        }
        finally
        {
            try { Directory.Delete(temporaryDirectory, recursive: true); }
            catch (IOException) { }
            catch (UnauthorizedAccessException) { }
        }
    }

    private static async Task<string> ComputeSha256Async(string path)
    {
        await using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read,
            1024 * 1024, FileOptions.Asynchronous | FileOptions.SequentialScan);
        return Convert.ToHexString(await SHA256.HashDataAsync(stream));
    }
}
