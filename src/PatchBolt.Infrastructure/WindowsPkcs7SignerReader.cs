using System.Runtime.InteropServices;
using System.Security.Cryptography.X509Certificates;

namespace PatchBolt.Infrastructure;

/// <summary>
/// Reads the signer certificate from the PKCS#7 message contained in the exact
/// file passed to WinVerifyTrust. This deliberately avoids the undocumented
/// WTHelper provider-state extraction APIs.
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

    public static X509Certificate2? TryReadSingleSigner(string path, bool embeddedSignature)
    {
        if (string.IsNullOrWhiteSpace(path) || !OperatingSystem.IsWindows())
            return null;

        IntPtr certificateStore = IntPtr.Zero;
        IntPtr message = IntPtr.Zero;
        IntPtr signerInfo = IntPtr.Zero;
        IntPtr signerCertificateContext = IntPtr.Zero;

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

            var certificateContext = Marshal.PtrToStructure<CertificateContext>(signerCertificateContext);
            if (certificateContext.EncodedCertificate == IntPtr.Zero ||
                certificateContext.EncodedCertificateLength == 0 ||
                certificateContext.EncodedCertificateLength > 1024 * 1024)
                return null;

            var encodedCertificate = new byte[checked((int)certificateContext.EncodedCertificateLength)];
            Marshal.Copy(certificateContext.EncodedCertificate, encodedCertificate, 0, encodedCertificate.Length);
            return X509CertificateLoader.LoadCertificate(encodedCertificate);
        }
        catch (Exception exception) when (exception is not OutOfMemoryException and not AccessViolationException)
        {
            return null;
        }
        finally
        {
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
