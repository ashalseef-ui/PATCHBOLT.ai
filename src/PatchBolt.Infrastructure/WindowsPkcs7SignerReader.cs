using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;

namespace PatchBolt.Infrastructure;

internal sealed class WindowsPkcs7SignerInfo(X509Certificate2 signerCertificate,
    string certificateChainJson, string chainStatusJson, bool certificateChainTrusted) : IDisposable
{
    public X509Certificate2 SignerCertificate { get; } = signerCertificate;
    public string CertificateChainJson { get; } = certificateChainJson;
    public string ChainStatusJson { get; } = chainStatusJson;
    public bool CertificateChainTrusted { get; } = certificateChainTrusted;

    public void Dispose() => SignerCertificate.Dispose();
}

/// <summary>
/// Reads the signer certificate and certificate chain from the PKCS#7 message
/// contained in the exact file passed to WinVerifyTrust. The chain is built from
/// the signer plus certificates carried in that message using the documented
/// X509Chain API. WinVerifyTrust remains authoritative for revocation policy.
/// </summary>
internal static class WindowsPkcs7SignerReader
{
    private const uint QueryObjectFile = 1;
    private const uint QueryContentPkcs7Signed = 0x00000100;
    private const uint QueryContentPkcs7SignedEmbedded = 0x00000400;
    private const uint QueryFormatBinary = 0x00000002;
    private const uint Pkcs7SignedContent = 8;
    private const uint Pkcs7SignedEmbeddedContent = 10;
    private const uint MessageSignerCountParameter = 5;
    private const uint MessageSignerCertificateInfoParameter = 7;
    private const uint CertificateFindSubject = 0x000B0000;
    private const uint X509AsnEncoding = 0x00000001;
    private const uint Pkcs7AsnEncoding = 0x00010000;
    private const int MaxCertificateBytes = 1024 * 1024;

    public static WindowsPkcs7SignerInfo? TryReadSingleSigner(string path, bool embeddedSignature)
    {
        if (string.IsNullOrWhiteSpace(path) || !OperatingSystem.IsWindows())
            return null;

        IntPtr certificateStore = IntPtr.Zero;
        IntPtr message = IntPtr.Zero;
        IntPtr signerInfo = IntPtr.Zero;
        IntPtr signerCertificateContext = IntPtr.Zero;
        X509Certificate2? signerCertificate = null;
        var additionalCertificates = new X509Certificate2Collection();

        try
        {
            var contentFlags = embeddedSignature
                ? QueryContentPkcs7SignedEmbedded
                : QueryContentPkcs7Signed;

            if (!CryptQueryObject(
                    QueryObjectFile,
                    path,
                    contentFlags,
                    QueryFormatBinary,
                    0,
                    out var encoding,
                    out var contentType,
                    out _,
                    out certificateStore,
                    out message,
                    IntPtr.Zero))
                return null;

            if (message == IntPtr.Zero || certificateStore == IntPtr.Zero ||
                (contentType != Pkcs7SignedContent && contentType != Pkcs7SignedEmbeddedContent))
                return null;

            var signerCountPointer = Marshal.AllocHGlobal(sizeof(uint));
            try
            {
                uint signerCountSize = sizeof(uint);
                if (!CryptMsgGetParam(message, MessageSignerCountParameter, 0,
                        signerCountPointer, ref signerCountSize) ||
                    signerCountSize != sizeof(uint) || Marshal.ReadInt32(signerCountPointer) != 1)
                    return null;
            }
            finally
            {
                Marshal.FreeHGlobal(signerCountPointer);
            }

            uint signerInfoSize = 0;
            if (!CryptMsgGetParam(message, MessageSignerCertificateInfoParameter, 0,
                    IntPtr.Zero, ref signerInfoSize) ||
                signerInfoSize == 0 || signerInfoSize > 64 * 1024)
                return null;

            signerInfo = Marshal.AllocHGlobal(checked((int)signerInfoSize));
            if (!CryptMsgGetParam(message, MessageSignerCertificateInfoParameter, 0,
                    signerInfo, ref signerInfoSize))
                return null;

            signerCertificateContext = CertFindCertificateInStore(
                certificateStore,
                encoding == 0 ? X509AsnEncoding | Pkcs7AsnEncoding : encoding,
                0,
                CertificateFindSubject,
                signerInfo,
                IntPtr.Zero);
            if (signerCertificateContext == IntPtr.Zero)
                return null;

            var signerContext = Marshal.PtrToStructure<CertificateContext>(signerCertificateContext);
            signerCertificate = LoadCertificate(signerContext);
            if (signerCertificate is null)
                return null;

            ReadMessageCertificates(certificateStore, additionalCertificates);
            var chain = BuildSignerCertificateChain(signerCertificate, additionalCertificates);
            var result = new WindowsPkcs7SignerInfo(
                signerCertificate, chain.CertificateChainJson, chain.ChainStatusJson, chain.Trusted);
            signerCertificate = null; // ownership transferred to the returned record
            return result;
        }
        catch (Exception exception) when (exception is not OutOfMemoryException and not AccessViolationException)
        {
            return null;
        }
        finally
        {
            signerCertificate?.Dispose();
            foreach (var certificate in additionalCertificates)
                certificate.Dispose();
            if (signerCertificateContext != IntPtr.Zero)
                CertFreeCertificateContext(signerCertificateContext);
            if (signerInfo != IntPtr.Zero)
                Marshal.FreeHGlobal(signerInfo);
            if (message != IntPtr.Zero)
                CryptMsgClose(message);
            if (certificateStore != IntPtr.Zero)
                CertCloseStore(certificateStore, 0);
        }
    }

    private static X509Certificate2? LoadCertificate(CertificateContext context)
    {
        if (context.EncodedCertificate == IntPtr.Zero ||
            context.EncodedCertificateLength == 0 ||
            context.EncodedCertificateLength > MaxCertificateBytes)
            return null;

        var encoded = new byte[checked((int)context.EncodedCertificateLength)];
        Marshal.Copy(context.EncodedCertificate, encoded, 0, encoded.Length);
        return X509CertificateLoader.LoadCertificate(encoded);
    }

    private static void ReadMessageCertificates(
        IntPtr certificateStore, X509Certificate2Collection certificates)
    {
        var previousContext = IntPtr.Zero;
        while (true)
        {
            // CertEnumCertificatesInStore frees the previous context as it advances.
            var currentContext = CertEnumCertificatesInStore(certificateStore, previousContext);
            if (currentContext == IntPtr.Zero)
                break;

            previousContext = currentContext;
            var context = Marshal.PtrToStructure<CertificateContext>(currentContext);
            var certificate = LoadCertificate(context);
            if (certificate is not null)
                certificates.Add(certificate);
        }
    }

    private static (string CertificateChainJson, string ChainStatusJson, bool Trusted)
        BuildSignerCertificateChain(
            X509Certificate2 signerCertificate,
            X509Certificate2Collection messageCertificates)
    {
        using var chain = new X509Chain();
        chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
        chain.ChainPolicy.RevocationFlag = X509RevocationFlag.ExcludeRoot;
        chain.ChainPolicy.VerificationFlags = X509VerificationFlags.NoFlag;
        chain.ChainPolicy.VerificationTime = DateTime.UtcNow;
        chain.ChainPolicy.UrlRetrievalTimeout = TimeSpan.FromSeconds(5);
        chain.ChainPolicy.DisableCertificateDownloads = true;
        chain.ChainPolicy.ApplicationPolicy.Add(new Oid("1.3.6.1.5.5.7.3.3"));
        chain.ChainPolicy.ExtraStore.AddRange(messageCertificates);

        var trusted = chain.Build(signerCertificate);
        var elements = chain.ChainElements.Cast<X509ChainElement>().Select(element =>
        {
            var certificate = element.Certificate;
            return new
            {
                CertificateSha256 = Convert.ToHexString(SHA256.HashData(certificate.RawData)),
                Subject = certificate.Subject,
                Issuer = certificate.Issuer,
                SerialNumber = certificate.SerialNumber,
                NotBeforeUtc = new DateTimeOffset(certificate.NotBefore.ToUniversalTime()),
                NotAfterUtc = new DateTimeOffset(certificate.NotAfter.ToUniversalTime())
            };
        }).ToArray();
        var statuses = chain.ChainStatus
            .Select(status => status.Status.ToString())
            .OrderBy(status => status, StringComparer.Ordinal)
            .ToArray();

        return (JsonSerializer.Serialize(elements), JsonSerializer.Serialize(statuses), trusted);
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct CertificateContext
    {
        public uint EncodingType;
        public IntPtr EncodedCertificate;
        public uint EncodedCertificateLength;
        public IntPtr CertificateInfo;
        public IntPtr CertificateStore;
    }

    [DllImport("crypt32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CryptQueryObject(
        uint objectType,
        string objectPath,
        uint expectedContentTypeFlags,
        uint expectedFormatTypeFlags,
        uint flags,
        out uint messageAndCertificateEncodingType,
        out uint contentType,
        out uint formatType,
        out IntPtr certificateStore,
        out IntPtr message,
        IntPtr context);

    [DllImport("crypt32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CryptMsgGetParam(
        IntPtr message,
        uint parameterType,
        uint index,
        IntPtr data,
        ref uint dataSize);

    [DllImport("crypt32.dll", SetLastError = true)]
    private static extern IntPtr CertFindCertificateInStore(
        IntPtr certificateStore,
        uint certificateEncodingType,
        uint findFlags,
        uint findType,
        IntPtr findParameter,
        IntPtr previousCertificateContext);

    [DllImport("crypt32.dll", SetLastError = true)]
    private static extern IntPtr CertEnumCertificatesInStore(
        IntPtr certificateStore, IntPtr previousCertificateContext);

    [DllImport("crypt32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CertFreeCertificateContext(IntPtr certificateContext);

    [DllImport("crypt32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CryptMsgClose(IntPtr message);

    [DllImport("crypt32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CertCloseStore(IntPtr certificateStore, uint flags);
}
