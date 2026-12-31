using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.Win32.SafeHandles;
using PatchBolt.Application;

namespace PatchBolt.Infrastructure;

/// <summary>
/// Verifies embedded Authenticode signatures for EXE/MSI/MSP packages on Windows.
/// CAB/MSU catalog verification is deliberately not implemented here.
/// </summary>
public sealed class WindowsAuthenticodePackageSignatureVerifier : IPackageSignatureVerifier
{
    private static readonly Guid AuthenticodePolicy = new("00AAC56B-CD44-11d0-8CC2-00C04FC295EE");
    private const uint UiChoiceNone = 2;
    private const uint RevokeWholeChain = 1;
    private const uint ChoiceFile = 1;
    private const uint StateActionVerify = 1;
    private const uint StateActionClose = 2;
    private const uint RevocationCheckChainExcludeRoot = 0x80;

    public Task<PackageSignatureVerificationResult> VerifyAsync(
        PackageSignatureVerificationRequest request,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(request);
        cancellationToken.ThrowIfCancellationRequested();

        if (!OperatingSystem.IsWindows())
            return Task.FromResult(Reject("WindowsRequired", "Authenticode verification requires Windows."));
        if (string.IsNullOrWhiteSpace(request.PackageExtension) ||
            !(request.PackageExtension.Equals(".exe", StringComparison.OrdinalIgnoreCase) ||
              request.PackageExtension.Equals(".msi", StringComparison.OrdinalIgnoreCase) ||
              request.PackageExtension.Equals(".msp", StringComparison.OrdinalIgnoreCase)))
            return Task.FromResult(Reject("CatalogVerificationRequired",
                "This package format requires a format-specific Windows catalog verification path."));
        if (!PackageArtifactRules.IsValidSha256(request.ExpectedSha256) || request.ExpectedSizeBytes <= 0)
            return Task.FromResult(Reject("ArtifactMetadataInvalid", "Expected package hash or size is invalid."));
        if (string.IsNullOrWhiteSpace(request.FilePath))
            return Task.FromResult(Reject("ArtifactPathInvalid", "Package path is missing."));

        try
        {
            var fullPath = Path.GetFullPath(request.FilePath);
            using var file = new FileStream(fullPath, FileMode.Open, FileAccess.Read, FileShare.Read,
                1024 * 1024, FileOptions.SequentialScan);
            if (file.Length != request.ExpectedSizeBytes)
                return Task.FromResult(Reject("ArtifactSizeMismatch", "Stored package size does not match its metadata."));

            var beforeHash = Convert.ToHexString(SHA256.HashData(file));
            if (!string.Equals(beforeHash, request.ExpectedSha256, StringComparison.OrdinalIgnoreCase))
                return Task.FromResult(Reject("ArtifactHashMismatch", "Stored package bytes do not match the recorded SHA-256 digest."));

            file.Position = 0;
            var nativeResult = VerifyNative(fullPath, file.SafeFileHandle);
            if (nativeResult.TrustStatus != 0)
                return Task.FromResult(Reject("AuthenticodeTrustFailed",
                    $"Windows Authenticode trust provider rejected the package (0x{nativeResult.TrustStatus:X8})."));
            if (nativeResult.CloseStatus != 0)
                return Task.FromResult(Reject("AuthenticodeStateCleanupFailed",
                    $"Windows Authenticode verification state could not be closed safely (0x{nativeResult.CloseStatus:X8})."));

            // Extract the signer certificate only after the native trust provider accepted
            // this exact file while its handle is held without write/delete sharing.
            using var extractedSigner = X509Certificate.CreateFromSignedFile(fullPath);
            using var signer = new X509Certificate2(extractedSigner);
            file.Position = 0;
            var afterHash = Convert.ToHexString(SHA256.HashData(file));
            if (!string.Equals(beforeHash, afterHash, StringComparison.Ordinal) ||
                !string.Equals(afterHash, request.ExpectedSha256, StringComparison.OrdinalIgnoreCase))
                return Task.FromResult(Reject("ArtifactChangedDuringVerification",
                    "Package bytes changed during signature verification."));

            var result = new PackageSignatureVerificationResult(
                true, true, "AuthenticodeTrusted",
                "Windows Authenticode trust provider accepted the embedded signature.",
                signer.Subject,
                signer.Thumbprint?.ToUpperInvariant(),
                Convert.ToHexString(SHA256.HashData(signer.RawData)),
                DateTimeOffset.UtcNow);
            return Task.FromResult(result);
        }
        catch (OperationCanceledException) { throw; }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or
                                         CryptographicException or
                                         ArgumentException or InvalidOperationException)
        {
            return Task.FromResult(Reject("VerificationError",
                $"Package verification could not be completed safely ({exception.GetType().Name})."));
        }
    }

    private static (int TrustStatus, int CloseStatus) VerifyNative(string path, SafeFileHandle fileHandle)
    {
        var fileInfo = new WinTrustFileInfo
        {
            Size = (uint)Marshal.SizeOf<WinTrustFileInfo>(),
            FilePath = path,
            FileHandle = fileHandle.DangerousGetHandle(),
            KnownSubject = IntPtr.Zero
        };
        var fileInfoPointer = Marshal.AllocHGlobal(Marshal.SizeOf<WinTrustFileInfo>());
        var data = new WinTrustData
        {
            Size = (uint)Marshal.SizeOf<WinTrustData>(),
            UiChoice = UiChoiceNone,
            RevocationChecks = RevokeWholeChain,
            UnionChoice = ChoiceFile,
            FileInfo = fileInfoPointer,
            StateAction = StateActionVerify,
            ProviderFlags = RevocationCheckChainExcludeRoot
        };
        var dataPointer = Marshal.AllocHGlobal(Marshal.SizeOf<WinTrustData>());
        try
        {
            Marshal.StructureToPtr(fileInfo, fileInfoPointer, false);
            Marshal.StructureToPtr(data, dataPointer, false);
            var action = AuthenticodePolicy;
            var status = WinVerifyTrust(new IntPtr(-1), ref action, dataPointer);

            // WinVerifyTrust writes hWVTStateData back into the native structure.
            // Read it before issuing STATEACTION_CLOSE; otherwise overwriting the
            // structure with the original managed value would lose the state handle.
            data = Marshal.PtrToStructure<WinTrustData>(dataPointer);
            data.StateAction = StateActionClose;
            Marshal.StructureToPtr(data, dataPointer, false);
            var closeStatus = WinVerifyTrust(new IntPtr(-1), ref action, dataPointer);
            return (status, closeStatus);
        }
        finally
        {
            Marshal.DestroyStructure<WinTrustFileInfo>(fileInfoPointer);
            Marshal.FreeHGlobal(dataPointer);
            Marshal.FreeHGlobal(fileInfoPointer);
        }
    }

    private static PackageSignatureVerificationResult Reject(string code, string message) =>
        new(false, false, code, message, null, null, null, DateTimeOffset.UtcNow);

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct WinTrustFileInfo
    {
        public uint Size;
        [MarshalAs(UnmanagedType.LPWStr)] public string FilePath;
        public IntPtr FileHandle;
        public IntPtr KnownSubject;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct WinTrustData
    {
        public uint Size;
        public IntPtr PolicyCallbackData;
        public IntPtr SipClientData;
        public uint UiChoice;
        public uint RevocationChecks;
        public uint UnionChoice;
        public IntPtr FileInfo;
        public uint StateAction;
        public IntPtr StateData;
        public IntPtr UrlReference;
        public uint ProviderFlags;
        public uint UiContext;
        public IntPtr SignatureSettings;
    }

    [DllImport("wintrust.dll", ExactSpelling = true, PreserveSig = true, SetLastError = false)]
    private static extern int WinVerifyTrust(
        IntPtr windowHandle, ref Guid actionIdentifier, IntPtr trustData);
}
