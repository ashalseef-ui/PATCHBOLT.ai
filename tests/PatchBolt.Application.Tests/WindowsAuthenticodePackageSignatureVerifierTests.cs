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
        var catalogInfo = GetNativeType("WinTrustCatalogInfo");
        var catalogFileInfo = GetNativeType("CatalogFileInfo");
        var signerReader = typeof(WindowsAuthenticodePackageSignatureVerifier).Assembly.GetType(
            "PatchBolt.Infrastructure.WindowsPkcs7SignerReader", throwOnError: true)!;
        var certContext = signerReader.GetNestedType("CertificateContext", BindingFlags.NonPublic)
            ?? throw new InvalidOperationException("Native structure CertificateContext was not found.");
        var pointerSize = IntPtr.Size;

        Assert.Equal(pointerSize == 8 ? 32 : 16, Marshal.SizeOf(fileInfo));
        Assert.Equal(pointerSize == 8 ? 88 : 52, Marshal.SizeOf(trustData));
        Assert.Equal(pointerSize == 8 ? 32 : 24, Marshal.SizeOf(signatureSettings));
        Assert.Equal(pointerSize == 8 ? 80 : 48, Marshal.OffsetOf(trustData, "SignatureSettings").ToInt32());
        Assert.Equal(pointerSize == 8 ? 16 : 16, Marshal.OffsetOf(signatureSettings, "VerifiedSignatureIndex").ToInt32());
        Assert.Equal(pointerSize == 8 ? 24 : 20, Marshal.OffsetOf(signatureSettings, "CryptoPolicy").ToInt32());
        Assert.Equal(pointerSize == 8 ? 72 : 40, Marshal.SizeOf(catalogInfo));
        Assert.Equal(524, Marshal.SizeOf(catalogFileInfo));
        Assert.Equal(pointerSize == 8 ? 40 : 20, Marshal.SizeOf(certContext));
        Assert.Equal(pointerSize == 8 ? 8 : 4, Marshal.OffsetOf(certContext, "EncodedCertificate").ToInt32());
    }

    private static Type GetNativeType(string name) =>
        typeof(WindowsAuthenticodePackageSignatureVerifier).GetNestedType(name, BindingFlags.NonPublic)
        ?? throw new InvalidOperationException($"Native structure {name} was not found.");

    [Fact]
    public async Task CatalogFormatsValidateArtifactMetadataBeforeNativeVerification()
    {
        var result = await _verifier.VerifyAsync(
            new PackageSignatureVerificationRequest("not-opened.cab", ".cab", "bad-hash", 12),
            CancellationToken.None);

        Assert.False(result.OperatingSystemTrustValid);
        Assert.Equal("ArtifactMetadataInvalid", result.Code);
        Assert.Null(result.SignerSubject);
        Assert.Null(result.SignerThumbprintSha1);
        Assert.Null(result.SignerThumbprintSha256);
    }

    [Fact]
    public async Task InvalidArtifactMetadataIsRejected()
    {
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
    public async Task BlankPackagePathIsRejectedConsistentlyOnEveryHost()
    {
        var result = await _verifier.VerifyAsync(
            new PackageSignatureVerificationRequest(" ", ".exe", new string('A', 64), 12),
            CancellationToken.None);

        Assert.False(result.OperatingSystemTrustValid);
        Assert.Equal("ArtifactPathInvalid", result.Code);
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
