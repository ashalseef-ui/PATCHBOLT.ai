using System.Runtime.InteropServices;
using System.Security.Cryptography;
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
    private const uint VerifySpecificSignature = 0x1;
    private const uint GetSecondarySignatureCount = 0x2;
    private const uint MaxEmbeddedSignatures = 32;

    public Task<PackageSignatureVerificationResult> VerifyAsync(
        PackageSignatureVerificationRequest request,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(request);
        cancellationToken.ThrowIfCancellationRequested();

        // Reject malformed requests and unsupported formats consistently on every host.
        // Platform availability is checked only after the request itself is validated.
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
        if (!OperatingSystem.IsWindows())
            return Task.FromResult(Reject("WindowsRequired", "Authenticode verification requires Windows."));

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
            if (nativeResult.CloseStatus != 0)
                return Task.FromResult(Reject("AuthenticodeStateCleanupFailed",
                    $"Windows Authenticode verification state could not be closed safely (0x{nativeResult.CloseStatus:X8})."));
            if (nativeResult.TrustStatus != 0)
                return Task.FromResult(Reject("AuthenticodeTrustFailed",
                    $"Windows Authenticode trust provider rejected an embedded signature (0x{nativeResult.TrustStatus:X8})."));
            if (!nativeResult.SignatureIndexMatches)
                return Task.FromResult(Reject("AuthenticodeSignatureIndexMismatch",
                    "Windows did not confirm the requested embedded signature index; signer identity cannot be safely associated with the verification result."));
            if (!nativeResult.SignatureCountWithinLimit)
                return Task.FromResult(Reject("EmbeddedSignatureCountExceeded",
                    $"The package contains more than {MaxEmbeddedSignatures} embedded signatures; verification was stopped."));

            file.Position = 0;
            var afterHash = Convert.ToHexString(SHA256.HashData(file));
            if (!string.Equals(beforeHash, afterHash, StringComparison.Ordinal) ||
                !string.Equals(afterHash, request.ExpectedSha256, StringComparison.OrdinalIgnoreCase))
                return Task.FromResult(Reject("ArtifactChangedDuringVerification",
                    "Package bytes changed during signature verification."));

            var result = new PackageSignatureVerificationResult(
                true, true, "AuthenticodeTrusted",
                "Windows Authenticode trust provider accepted every enumerated embedded signature; signer identity is withheld until it can be bound to the exact verified signature.",
                null,
                null,
                null,
                DateTimeOffset.UtcNow);
            return Task.FromResult(result);
        }
        catch (OperationCanceledException) { throw; }
        catch (Exception exception) when (exception is not OutOfMemoryException and not AccessViolationException)
        {
            return Task.FromResult(Reject("VerificationError",
                $"Package verification could not be completed safely ({exception.GetType().Name})."));
        }
    }

    private static (int TrustStatus, int CloseStatus, bool SignatureCountWithinLimit, bool SignatureIndexMatches) VerifyNative(
        string path, SafeFileHandle fileHandle)
    {
        var fileInfo = new WinTrustFileInfo
        {
            Size = (uint)Marshal.SizeOf<WinTrustFileInfo>(),
            FilePath = path,
            FileHandle = fileHandle.DangerousGetHandle(),
            KnownSubject = IntPtr.Zero
        };
        IntPtr fileInfoPointer = IntPtr.Zero;
        IntPtr dataPointer = IntPtr.Zero;
        IntPtr signatureSettingsPointer = IntPtr.Zero;
        var fileInfoInitialized = false;
        try
        {
            fileInfoPointer = Marshal.AllocHGlobal(Marshal.SizeOf<WinTrustFileInfo>());
            dataPointer = Marshal.AllocHGlobal(Marshal.SizeOf<WinTrustData>());
            signatureSettingsPointer = Marshal.AllocHGlobal(Marshal.SizeOf<WinTrustSignatureSettings>());
            Marshal.StructureToPtr(fileInfo, fileInfoPointer, false);
            fileInfoInitialized = true;

            var initial = RunSignatureVerification(0, VerifySpecificSignature | GetSecondarySignatureCount);
            if (initial.CloseStatus != 0 || initial.TrustStatus != 0)
                return (initial.TrustStatus, initial.CloseStatus, true, initial.VerifiedSignatureIndex == 0);
            if (initial.VerifiedSignatureIndex != 0)
                return (0, 0, true, false);
            if (initial.SecondarySignatureCount >= MaxEmbeddedSignatures)
                return (0, 0, false, true);

            for (uint signatureIndex = 1; signatureIndex <= initial.SecondarySignatureCount; signatureIndex++)
            {
                var secondary = RunSignatureVerification(signatureIndex, VerifySpecificSignature);
                if (secondary.CloseStatus != 0 || secondary.TrustStatus != 0)
                    return (secondary.TrustStatus, secondary.CloseStatus, true,
                        secondary.VerifiedSignatureIndex == signatureIndex);
                if (secondary.VerifiedSignatureIndex != signatureIndex)
                    return (0, 0, true, false);
            }

            return (0, 0, true, true);
        }
        finally
        {
            if (fileInfoInitialized)
                Marshal.DestroyStructure<WinTrustFileInfo>(fileInfoPointer);
            if (signatureSettingsPointer != IntPtr.Zero)
                Marshal.FreeHGlobal(signatureSettingsPointer);
            if (dataPointer != IntPtr.Zero)
                Marshal.FreeHGlobal(dataPointer);
            if (fileInfoPointer != IntPtr.Zero)
                Marshal.FreeHGlobal(fileInfoPointer);
        }

        (int TrustStatus, int CloseStatus, uint SecondarySignatureCount, uint VerifiedSignatureIndex) RunSignatureVerification(
            uint signatureIndex, uint signatureFlags)
        {
            var settings = new WinTrustSignatureSettings
            {
                Size = (uint)Marshal.SizeOf<WinTrustSignatureSettings>(),
                Index = signatureIndex,
                Flags = signatureFlags
            };
            Marshal.StructureToPtr(settings, signatureSettingsPointer, false);

            var data = new WinTrustData
            {
                Size = (uint)Marshal.SizeOf<WinTrustData>(),
                UiChoice = UiChoiceNone,
                RevocationChecks = RevokeWholeChain,
                UnionChoice = ChoiceFile,
                FileInfo = fileInfoPointer,
                StateAction = StateActionVerify,
                ProviderFlags = RevocationCheckChainExcludeRoot,
                SignatureSettings = signatureSettingsPointer
            };
            Marshal.StructureToPtr(data, dataPointer, false);
            var action = AuthenticodePolicy;
            var status = WinVerifyTrust(new IntPtr(-1), ref action, dataPointer);

            // WinVerifyTrust writes hWVTStateData back into the native structure.
            // Preserve it for STATEACTION_CLOSE before preparing the next signature.
            data = Marshal.PtrToStructure<WinTrustData>(dataPointer);
            settings = Marshal.PtrToStructure<WinTrustSignatureSettings>(signatureSettingsPointer);
            data.StateAction = StateActionClose;
            Marshal.StructureToPtr(data, dataPointer, false);
            var closeStatus = WinVerifyTrust(new IntPtr(-1), ref action, dataPointer);
            return (status, closeStatus, settings.SecondarySignatures, settings.VerifiedSignatureIndex);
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

    [StructLayout(LayoutKind.Sequential)]
    private struct WinTrustSignatureSettings
    {
        public uint Size;
        public uint Index;
        public uint Flags;
        public uint SecondarySignatures;
        public uint VerifiedSignatureIndex;
        public IntPtr CryptoPolicy;
    }

    [DllImport("wintrust.dll", ExactSpelling = true, PreserveSig = true, SetLastError = false)]
    private static extern int WinVerifyTrust(
        IntPtr windowHandle, ref Guid actionIdentifier, IntPtr trustData);
}
