using System.Reflection;
using System.Runtime.InteropServices;
using PatchBolt.Application;
using PatchBolt.Infrastructure;
using Xunit;

namespace PatchBolt.Application.Tests;

public sealed class WindowsAuthenticodePackageSignatureVerifierTests
{
    private readonly WindowsAuthenticodePackageSignatureVerifier _verifier = new();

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
