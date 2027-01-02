using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.ComponentModel;
using System.Security.Cryptography.X509Certificates;
using Microsoft.Win32.SafeHandles;
using PatchBolt.Application;

namespace PatchBolt.Infrastructure;

/// <summary>
/// Verifies embedded Authenticode signatures for EXE/MSI/MSP and catalog signatures for CAB/MSU on Windows.
/// Signer identity is deliberately withheld until it can be bound to the exact trusted signature.
/// </summary>
public sealed class WindowsAuthenticodePackageSignatureVerifier : IPackageSignatureVerifier
{
    private static readonly Guid AuthenticodePolicy = new("00AAC56B-CD44-11d0-8CC2-00C04FC295EE");
    private const uint UiChoiceNone = 2;
    private const uint RevokeWholeChain = 1;
    private const uint ChoiceFile = 1;
    private const uint ChoiceCatalog = 2;
    private const uint MaxCatalogCandidates = 64;
    private const uint MaxCatalogPath = 260;
    private const uint CatalogRevocationFlags = 0x80;
    private const uint StateActionVerify = 1;
    private const uint StateActionClose = 2;
    private const uint RevocationCheckChainExcludeRoot = 0x80;
    private const uint VerifySpecificSignature = 0x1;
    private const uint GetSecondarySignatureCount = 0x2;
    private const uint MaxEmbeddedSignatures = 32;
    private static readonly Lazy<WinTrustHelperApi?> WinTrustHelpers =
        new(LoadWinTrustHelpers, LazyThreadSafetyMode.ExecutionAndPublication);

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
              request.PackageExtension.Equals(".msp", StringComparison.OrdinalIgnoreCase) ||
              request.PackageExtension.Equals(".cab", StringComparison.OrdinalIgnoreCase) ||
              request.PackageExtension.Equals(".msu", StringComparison.OrdinalIgnoreCase)))
            return Task.FromResult(Reject("PackageFormatUnsupported",
                "The package format is not supported by the Windows signature verifier."));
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

            var isCatalogPackage = request.PackageExtension.Equals(".cab", StringComparison.OrdinalIgnoreCase) ||
                request.PackageExtension.Equals(".msu", StringComparison.OrdinalIgnoreCase);
            SignerIdentity? signerIdentity;
            if (isCatalogPackage)
            {
                // The initial managed SHA-256 pass leaves the shared file pointer at EOF.
                // The catalog hash API consumes the open handle, so reset it just as we do
                // before embedded-signature verification.
                file.Position = 0;
                var catalogResult = VerifyCatalogNative(fullPath, file.SafeFileHandle);
                if (catalogResult.CloseStatus != 0)
                    return Task.FromResult(Reject("CatalogTrustStateCleanupFailed",
                        $"Windows catalog trust state could not be closed safely (0x{catalogResult.CloseStatus:X8})."));
                if (catalogResult.CandidateLimitExceeded)
                    return Task.FromResult(Reject("CatalogCandidateLimitExceeded",
                        $"More than {MaxCatalogCandidates} matching catalogs were found; verification stopped."));
                if (!catalogResult.CatalogFound)
                    return Task.FromResult(Reject("CatalogNotFound",
                        "Windows did not find a catalog containing the exact package hash."));
                if (catalogResult.TrustStatus != 0)
                    return Task.FromResult(Reject("CatalogTrustFailed",
                        $"Windows catalog trust provider rejected every matching catalog (0x{catalogResult.TrustStatus:X8})."));
                signerIdentity = catalogResult.Signer;
            }
            else
            {
                file.Position = 0;
                var nativeResult = VerifyNative(fullPath, file.SafeFileHandle);
                if (nativeResult.CloseStatus != 0)
                    return Task.FromResult(Reject("AuthenticodeStateCleanupFailed",
                        $"Windows Authenticode verification state could not be closed safely (0x{nativeResult.CloseStatus:X8})."));
                if (nativeResult.TrustStatus != 0)
                    return Task.FromResult(Reject("AuthenticodeTrustFailed",
                        $"Windows Authenticode trust provider rejected an embedded signature (0x{nativeResult.TrustStatus:X8})."));
                if (!nativeResult.SignatureIndexMatches)
                    return Task.FromResult(Reject("AuthenticodeSignerIdentityAmbiguous",
                        "Windows did not provide one unambiguous embedded signer identity for publisher policy. Multi-signed packages are blocked until every signer can be checked independently."));
                if (!nativeResult.SignatureCountWithinLimit)
                    return Task.FromResult(Reject("EmbeddedSignatureCountExceeded",
                        $"The package contains more than {MaxEmbeddedSignatures} embedded signatures; verification was stopped."));
                signerIdentity = nativeResult.Signer;
            }

            file.Position = 0;
            var afterHash = Convert.ToHexString(SHA256.HashData(file));
            if (!string.Equals(beforeHash, afterHash, StringComparison.Ordinal) ||
                !string.Equals(afterHash, request.ExpectedSha256, StringComparison.OrdinalIgnoreCase))
                return Task.FromResult(Reject("ArtifactChangedDuringVerification",
                    "Package bytes changed during signature verification."));

            var result = new PackageSignatureVerificationResult(
                true, true, isCatalogPackage ? "CatalogTrusted" : "AuthenticodeTrusted",
                isCatalogPackage
                    ? signerIdentity is null
                        ? "Windows accepted a catalog containing the exact package hash, but the verified catalog signer certificate could not be read; publisher policy must reject this package."
                        : "Windows accepted a catalog containing the exact package hash and the signer certificate was read from that same trust session."
                    : signerIdentity is null
                        ? "Windows accepted every enumerated embedded signature, but the primary signer certificate could not be read; publisher policy must reject this package."
                        : "Windows accepted every enumerated embedded signature and the primary signer certificate was read from that same trust session.",
                signerIdentity?.Subject,
                signerIdentity?.ThumbprintSha1,
                signerIdentity?.ThumbprintSha256,
                DateTimeOffset.UtcNow,
                signerIdentity is not null,
                signerIdentity?.Issuer,
                signerIdentity?.SerialNumber,
                signerIdentity?.NotBeforeUtc,
                signerIdentity?.NotAfterUtc,
                isCatalogPackage ? "CatalogAuthenticode" : "EmbeddedAuthenticode",
                0,
                isCatalogPackage ? "CatalogTrusted" : "AuthenticodeTrusted");
            return Task.FromResult(result);
        }
        catch (OperationCanceledException) { throw; }
        catch (Exception exception) when (exception is not OutOfMemoryException and not AccessViolationException)
        {
            return Task.FromResult(Reject("VerificationError",
                $"Package verification could not be completed safely ({exception.GetType().Name})."));
        }
    }

    private static (int TrustStatus, int CloseStatus, bool CatalogFound, bool CandidateLimitExceeded, SignerIdentity? Signer) VerifyCatalogNative(
        string path, SafeFileHandle fileHandle)
    {
        IntPtr admin = IntPtr.Zero;
        IntPtr catalogContext = IntPtr.Zero;
        IntPtr previousCatalogContext = IntPtr.Zero;
        IntPtr hashPointer = IntPtr.Zero;
        var closeStatus = 0;
        var catalogFound = false;
        var lastTrustStatus = unchecked((int)0x800B0100); // TRUST_E_NOSIGNATURE
        var candidateCount = 0;
        try
        {
            if (!CryptCATAdminAcquireContext2(ref admin, IntPtr.Zero, "SHA256", IntPtr.Zero, 0))
                throw new Win32Exception(Marshal.GetLastWin32Error());

            uint hashLength = 0;
            if (!CryptCATAdminCalcHashFromFileHandle2(admin, fileHandle.DangerousGetHandle(),
                    ref hashLength, IntPtr.Zero, 0) || hashLength == 0 || hashLength > 128)
                throw new Win32Exception(Marshal.GetLastWin32Error());

            hashPointer = Marshal.AllocHGlobal(checked((int)hashLength));
            if (!CryptCATAdminCalcHashFromFileHandle2(admin, fileHandle.DangerousGetHandle(),
                    ref hashLength, hashPointer, 0))
                throw new Win32Exception(Marshal.GetLastWin32Error());

            var memberTag = new byte[checked((int)hashLength)];
            Marshal.Copy(hashPointer, memberTag, 0, memberTag.Length);
            var tag = Convert.ToHexString(memberTag);
            while (true)
            {
                catalogContext = CryptCATAdminEnumCatalogFromHash(
                    admin, hashPointer, hashLength, 0, ref previousCatalogContext);
                if (catalogContext == IntPtr.Zero)
                    break;

                previousCatalogContext = catalogContext;
                candidateCount++;
                if (candidateCount > MaxCatalogCandidates)
                    return (lastTrustStatus, closeStatus, catalogFound, true, null);

                var catalogFile = new CatalogFileInfo
                {
                    Size = (uint)Marshal.SizeOf<CatalogFileInfo>(),
                    CatalogFile = string.Empty
                };
                if (!CryptCATCatalogInfoFromContext(catalogContext, ref catalogFile, 0))
                    throw new Win32Exception(Marshal.GetLastWin32Error());
                if (string.IsNullOrWhiteSpace(catalogFile.CatalogFile))
                    throw new InvalidDataException("Windows returned an empty catalog path.");

                catalogFound = true;
                var verification = VerifyCatalogMember(
                    catalogFile.CatalogFile, tag, path, fileHandle, hashPointer, hashLength, admin);
                if (verification.CloseStatus != 0)
                    return (verification.TrustStatus, verification.CloseStatus, true, false, null);
                lastTrustStatus = verification.TrustStatus;
                if (lastTrustStatus == 0)
                    return (0, 0, true, false, verification.Signer);
            }

            return (lastTrustStatus, closeStatus, catalogFound, false, null);
        }
        finally
        {
            var cleanupFailed = false;
            if (previousCatalogContext != IntPtr.Zero && admin != IntPtr.Zero &&
                !CryptCATAdminReleaseCatalogContext(admin, previousCatalogContext, 0))
                cleanupFailed = true;
            if (admin != IntPtr.Zero && !CryptCATAdminReleaseContext(admin, 0))
                cleanupFailed = true;
            if (hashPointer != IntPtr.Zero)
                Marshal.FreeHGlobal(hashPointer);
            if (cleanupFailed)
                throw new Win32Exception(Marshal.GetLastWin32Error(), "Windows catalog context cleanup failed.");
        }
    }

    private static (int TrustStatus, int CloseStatus, SignerIdentity? Signer) VerifyCatalogMember(
        string catalogPath, string memberTag, string memberPath, SafeFileHandle memberHandle,
        IntPtr hashPointer, uint hashLength, IntPtr admin)
    {
        IntPtr catalogInfoPointer = IntPtr.Zero;
        IntPtr dataPointer = IntPtr.Zero;
        IntPtr catalogPathPointer = IntPtr.Zero;
        IntPtr memberTagPointer = IntPtr.Zero;
        IntPtr memberPathPointer = IntPtr.Zero;
        try
        {
            catalogPathPointer = Marshal.StringToHGlobalUni(catalogPath);
            memberTagPointer = Marshal.StringToHGlobalUni(memberTag);
            memberPathPointer = Marshal.StringToHGlobalUni(memberPath);
            var catalogInfo = new WinTrustCatalogInfo
            {
                Size = (uint)Marshal.SizeOf<WinTrustCatalogInfo>(),
                CatalogVersion = 0,
                CatalogFilePath = catalogPathPointer,
                MemberTag = memberTagPointer,
                MemberFilePath = memberPathPointer,
                MemberFile = memberHandle.DangerousGetHandle(),
                CalculatedFileHash = hashPointer,
                CalculatedFileHashSize = hashLength,
                CatalogContext = IntPtr.Zero,
                CatalogAdmin = admin
            };

            catalogInfoPointer = Marshal.AllocHGlobal(Marshal.SizeOf<WinTrustCatalogInfo>());
            dataPointer = Marshal.AllocHGlobal(Marshal.SizeOf<WinTrustData>());
            Marshal.StructureToPtr(catalogInfo, catalogInfoPointer, false);
            var data = new WinTrustData
            {
                Size = (uint)Marshal.SizeOf<WinTrustData>(),
                UiChoice = UiChoiceNone,
                RevocationChecks = RevokeWholeChain,
                UnionChoice = ChoiceCatalog,
                FileInfo = catalogInfoPointer,
                StateAction = StateActionVerify,
                ProviderFlags = CatalogRevocationFlags
            };
            Marshal.StructureToPtr(data, dataPointer, false);
            var action = AuthenticodePolicy;
            var trustStatus = WinVerifyTrust(new IntPtr(-1), ref action, dataPointer);
            data = Marshal.PtrToStructure<WinTrustData>(dataPointer);
            var signer = trustStatus == 0 ? TryReadVerifiedSigner(catalogPath, embeddedSignature: false) : null;

            data = Marshal.PtrToStructure<WinTrustData>(dataPointer);
            data.StateAction = StateActionClose;
            Marshal.StructureToPtr(data, dataPointer, false);
            var stateCloseStatus = WinVerifyTrust(new IntPtr(-1), ref action, dataPointer);
            return (trustStatus, stateCloseStatus, signer);
        }
        finally
        {
            if (dataPointer != IntPtr.Zero) Marshal.FreeHGlobal(dataPointer);
            if (catalogInfoPointer != IntPtr.Zero) Marshal.FreeHGlobal(catalogInfoPointer);
            if (catalogPathPointer != IntPtr.Zero) Marshal.FreeHGlobal(catalogPathPointer);
            if (memberTagPointer != IntPtr.Zero) Marshal.FreeHGlobal(memberTagPointer);
            if (memberPathPointer != IntPtr.Zero) Marshal.FreeHGlobal(memberPathPointer);
        }
    }

    private static (int TrustStatus, int CloseStatus, bool SignatureCountWithinLimit, bool SignatureIndexMatches, SignerIdentity? Signer) VerifyNative(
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
                return (initial.TrustStatus, initial.CloseStatus, true, initial.VerifiedSignatureIndex == 0, null);
            if (initial.VerifiedSignatureIndex != 0)
                return (0, 0, true, false, null);
            if (initial.SecondarySignatureCount >= MaxEmbeddedSignatures)
                return (0, 0, false, true, null);

            // Publisher policy currently persists one signer identity. Until every
            // embedded signer can be surfaced and independently checked against the
            // allowlist, accepting a multi-signed artifact would leave secondary
            // signer identity outside publisher policy. Fail closed instead.
            if (initial.SecondarySignatureCount > 0)
                return (0, 0, true, false, null);

            for (uint signatureIndex = 1; signatureIndex <= initial.SecondarySignatureCount; signatureIndex++)
            {
                var secondary = RunSignatureVerification(signatureIndex, VerifySpecificSignature);
                if (secondary.CloseStatus != 0 || secondary.TrustStatus != 0)
                    return (secondary.TrustStatus, secondary.CloseStatus, true,
                        secondary.VerifiedSignatureIndex == signatureIndex, initial.Signer);
                if (secondary.VerifiedSignatureIndex != signatureIndex)
                    return (0, 0, true, false, initial.Signer);
            }

            return (0, 0, true, true, initial.Signer);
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

        (int TrustStatus, int CloseStatus, uint SecondarySignatureCount, uint VerifiedSignatureIndex, SignerIdentity? Signer) RunSignatureVerification(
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
            data = Marshal.PtrToStructure<WinTrustData>(dataPointer);
            var signer = status == 0 && signatureIndex == 0 ? TryReadVerifiedSigner(path, embeddedSignature: true) : null;

            // WinVerifyTrust writes hWVTStateData back into the native structure.
            // Preserve it for STATEACTION_CLOSE before preparing the next signature.
            data = Marshal.PtrToStructure<WinTrustData>(dataPointer);
            settings = Marshal.PtrToStructure<WinTrustSignatureSettings>(signatureSettingsPointer);
            data.StateAction = StateActionClose;
            Marshal.StructureToPtr(data, dataPointer, false);
            var closeStatus = WinVerifyTrust(new IntPtr(-1), ref action, dataPointer);
            return (status, closeStatus, settings.SecondarySignatures, settings.VerifiedSignatureIndex, signer);
        }
    }


    private sealed record SignerIdentity(
        string Subject,
        string ThumbprintSha1,
        string ThumbprintSha256,
        string Issuer,
        string SerialNumber,
        DateTimeOffset NotBeforeUtc,
        DateTimeOffset NotAfterUtc);

    // Read the end-entity signer certificate from the live WinTrust provider state.
    // The caller closes that state only after this method returns.
    private static SignerIdentity? TryReadVerifiedSigner(string signedFilePath, bool embeddedSignature)
    {
        try
        {
            // CryptQueryObject and CryptMsgGetParam read the PKCS#7 signer from the
            // exact embedded file or catalog file that the immediately preceding
            // WinVerifyTrust call accepted. Ambiguous/multi-signer messages fail closed.
            using var certificate = WindowsPkcs7SignerReader.TryReadSingleSigner(
                signedFilePath, embeddedSignature);
            if (certificate is null)
                return null;

            var encoded = certificate.RawData;
            var sha1 = certificate.Thumbprint;
            var sha256 = Convert.ToHexString(SHA256.HashData(encoded));
            if (string.IsNullOrWhiteSpace(sha1) || sha256.Length != 64)
                return null;

            return new SignerIdentity(
                certificate.Subject,
                sha1,
                sha256,
                certificate.Issuer,
                certificate.SerialNumber,
                certificate.NotBefore.ToUniversalTime(),
                certificate.NotAfter.ToUniversalTime());
        }
        catch (Exception exception) when (exception is not OutOfMemoryException and not AccessViolationException)
        {
            return null;
        }
    }

    private static SignerIdentity? ReadVerifiedSigner(IntPtr stateData)
    {
        if (stateData == IntPtr.Zero)
            return null;

        var providerData = GetProviderDataFromState(stateData);
        if (providerData == IntPtr.Zero)
            return null;

        // Publisher policy is only implemented for one signer. Probe the next
        // signer through the provider helper rather than interpreting unstable
        // provider-data structure offsets.
        var providerSigner = GetProviderSignerFromChain(providerData, 0, false, 0);
        if (providerSigner == IntPtr.Zero)
            return null;

        var secondSigner = GetProviderSignerFromChain(providerData, 1, false, 0);
        if (secondSigner != IntPtr.Zero && secondSigner != providerSigner)
            return null;

        var providerCertificate = GetProviderCertificateFromChain(providerSigner, 0);
        if (providerCertificate == IntPtr.Zero)
            return null;

        var providerCert = Marshal.PtrToStructure<CryptProviderCertPrefix>(providerCertificate);
        if (providerCert.Size < Marshal.SizeOf<CryptProviderCertPrefix>() ||
            providerCert.CertificateContext == IntPtr.Zero)
            return null;

        var certificateContext = Marshal.PtrToStructure<CertContext>(providerCert.CertificateContext);
        if (certificateContext.EncodedCertificate == IntPtr.Zero ||
            certificateContext.EncodedCertificateLength == 0 ||
            certificateContext.EncodedCertificateLength > 1024 * 1024)
            return null;

        var encoded = new byte[checked((int)certificateContext.EncodedCertificateLength)];
        Marshal.Copy(certificateContext.EncodedCertificate, encoded, 0, encoded.Length);
        using var certificate = X509CertificateLoader.LoadCertificate(encoded);
        var sha1 = certificate.Thumbprint;
        var sha256 = Convert.ToHexString(SHA256.HashData(encoded));
        if (string.IsNullOrWhiteSpace(sha1) || sha256.Length != 64)
            return null;

        return new SignerIdentity(
            certificate.Subject,
            sha1,
            sha256,
            certificate.Issuer,
            certificate.SerialNumber,
            certificate.NotBefore.ToUniversalTime(),
            certificate.NotAfter.ToUniversalTime());
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct CryptProviderCertPrefix
    {
        public uint Size;
        public IntPtr CertificateContext;
    }

    [UnmanagedFunctionPointer(CallingConvention.Winapi)]
    private delegate IntPtr GetProviderDataDelegate(IntPtr stateData);

    [UnmanagedFunctionPointer(CallingConvention.Winapi)]
    private delegate IntPtr GetProviderSignerDelegate(
        IntPtr providerData, uint signerIndex,
        [MarshalAs(UnmanagedType.Bool)] bool counterSigner, uint counterSignerIndex);

    [UnmanagedFunctionPointer(CallingConvention.Winapi)]
    private delegate IntPtr GetProviderCertificateDelegate(IntPtr providerSigner, uint certificateIndex);

    private sealed class WinTrustHelperApi(
        IntPtr libraryHandle,
        GetProviderDataDelegate getProviderData,
        GetProviderSignerDelegate getProviderSigner,
        GetProviderCertificateDelegate getProviderCertificate)
    {
        // Keep the native module loaded for the lifetime of the delegates.
        public IntPtr LibraryHandle { get; } = libraryHandle;
        public IntPtr GetProviderData(IntPtr stateData) => getProviderData(stateData);
        public IntPtr GetSignerFromChain(IntPtr providerData, uint index, bool counterSigner, uint counterIndex) =>
            getProviderSigner(providerData, index, counterSigner, counterIndex);
        public IntPtr GetCertFromChain(IntPtr providerSigner, uint index) =>
            getProviderCertificate(providerSigner, index);
    }

    private static WinTrustHelperApi? LoadWinTrustHelpers()
    {
        if (!OperatingSystem.IsWindows() || !NativeLibrary.TryLoad("wintrust.dll", out var library))
            return null;
        try
        {
            var getProviderData = Marshal.GetDelegateForFunctionPointer<GetProviderDataDelegate>(
                NativeLibrary.GetExport(library, "WTHelperProvDataFromStateData"));
            var getProviderSigner = Marshal.GetDelegateForFunctionPointer<GetProviderSignerDelegate>(
                NativeLibrary.GetExport(library, "WTHelperGetProvSignerFromChain"));
            var getProviderCertificate = Marshal.GetDelegateForFunctionPointer<GetProviderCertificateDelegate>(
                NativeLibrary.GetExport(library, "WTHelperGetProvCertFromChain"));
            return new WinTrustHelperApi(library, getProviderData, getProviderSigner, getProviderCertificate);
        }
        catch (Exception exception) when (exception is not OutOfMemoryException and not AccessViolationException)
        {
            NativeLibrary.Free(library);
            return null;
        }
    }

    private static IntPtr GetProviderDataFromState(IntPtr stateData)
    {
        try
        {
            var dynamicResult = WinTrustHelpers.Value?.GetProviderData(stateData) ?? IntPtr.Zero;
            if (dynamicResult != IntPtr.Zero) return dynamicResult;
        }
        catch (Exception exception) when (exception is not OutOfMemoryException and not AccessViolationException) { }
        return WTHelperProvDataFromStateData(stateData);
    }

    private static IntPtr GetProviderSignerFromChain(
        IntPtr providerData, uint signerIndex, bool counterSigner, uint counterSignerIndex)
    {
        try
        {
            var dynamicResult = WinTrustHelpers.Value?.GetSignerFromChain(
                providerData, signerIndex, counterSigner, counterSignerIndex) ?? IntPtr.Zero;
            if (dynamicResult != IntPtr.Zero) return dynamicResult;
        }
        catch (Exception exception) when (exception is not OutOfMemoryException and not AccessViolationException) { }
        return WTHelperGetProvSignerFromChain(providerData, signerIndex, counterSigner, counterSignerIndex);
    }

    private static IntPtr GetProviderCertificateFromChain(IntPtr providerSigner, uint certificateIndex)
    {
        try
        {
            var dynamicResult = WinTrustHelpers.Value?.GetCertFromChain(providerSigner, certificateIndex) ?? IntPtr.Zero;
            if (dynamicResult != IntPtr.Zero) return dynamicResult;
        }
        catch (Exception exception) when (exception is not OutOfMemoryException and not AccessViolationException) { }
        return WTHelperGetProvCertFromChain(providerSigner, certificateIndex);
    }

    [DllImport("wintrust.dll", ExactSpelling = true)]
    private static extern IntPtr WTHelperProvDataFromStateData(IntPtr stateData);

    [DllImport("wintrust.dll", ExactSpelling = true)]
    private static extern IntPtr WTHelperGetProvSignerFromChain(
        IntPtr providerData, uint signerIndex,
        [MarshalAs(UnmanagedType.Bool)] bool counterSigner, uint counterSignerIndex);

    [DllImport("wintrust.dll", ExactSpelling = true)]
    private static extern IntPtr WTHelperGetProvCertFromChain(IntPtr providerSigner, uint certificateIndex);

    [StructLayout(LayoutKind.Sequential)]
    private struct CertContext
    {
        public uint EncodingType;
        public IntPtr EncodedCertificate;
        public uint EncodedCertificateLength;
        public IntPtr CertificateInfo;
        public IntPtr CertificateStore;
    }

    private static PackageSignatureVerificationResult Reject(string code, string message) =>
        new(false, false, code, message, null, null, null, DateTimeOffset.UtcNow);

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct CatalogFileInfo
    {
        public uint Size;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = (int)MaxCatalogPath)]
        public string CatalogFile;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct WinTrustCatalogInfo
    {
        public uint Size;
        public uint CatalogVersion;
        public IntPtr CatalogFilePath;
        public IntPtr MemberTag;
        public IntPtr MemberFilePath;
        public IntPtr MemberFile;
        public IntPtr CalculatedFileHash;
        public uint CalculatedFileHashSize;
        public IntPtr CatalogContext;
        public IntPtr CatalogAdmin;
    }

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

    [DllImport("wintrust.dll", ExactSpelling = true, SetLastError = true, CharSet = CharSet.Unicode)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CryptCATAdminAcquireContext2(
        ref IntPtr catalogAdmin, IntPtr subsystem, string hashAlgorithm, IntPtr strongHashPolicy, uint flags);

    [DllImport("wintrust.dll", ExactSpelling = true, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CryptCATAdminCalcHashFromFileHandle2(
        IntPtr catalogAdmin, IntPtr fileHandle, ref uint hashLength, IntPtr hash, uint flags);

    [DllImport("wintrust.dll", ExactSpelling = true, SetLastError = true)]
    private static extern IntPtr CryptCATAdminEnumCatalogFromHash(
        IntPtr catalogAdmin, IntPtr hash, uint hashLength, uint flags, ref IntPtr previousCatalog);

    [DllImport("wintrust.dll", ExactSpelling = true, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CryptCATCatalogInfoFromContext(
        IntPtr catalogContext, ref CatalogFileInfo catalogInfo, uint flags);

    [DllImport("wintrust.dll", ExactSpelling = true, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CryptCATAdminReleaseCatalogContext(
        IntPtr catalogAdmin, IntPtr catalogContext, uint flags);

    [DllImport("wintrust.dll", ExactSpelling = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CryptCATAdminReleaseContext(IntPtr catalogAdmin, uint flags);

    [DllImport("wintrust.dll", ExactSpelling = true, PreserveSig = true, SetLastError = false)]
    private static extern int WinVerifyTrust(
        IntPtr windowHandle, ref Guid actionIdentifier, IntPtr trustData);
}
