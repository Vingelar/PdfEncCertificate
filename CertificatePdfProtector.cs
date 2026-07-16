using System.Security.Cryptography.X509Certificates;
using iText.Kernel.Pdf;

namespace PdfEncCertificate;

/// <summary>
/// Pure .NET Adobe.PubSec encryption with selectable AES-128 / AES-256.
/// Recipient CMS matches Apache PDFBox (RC2-wrapped seed); content uses AES.
/// </summary>
internal static class CertificatePdfProtector
{
    public const int DefaultPermissions =
        EncryptionConstants.ALLOW_PRINTING
        | EncryptionConstants.ALLOW_DEGRADED_PRINTING
        | EncryptionConstants.ALLOW_COPY
        | EncryptionConstants.ALLOW_MODIFY_CONTENTS
        | EncryptionConstants.ALLOW_MODIFY_ANNOTATIONS
        | EncryptionConstants.ALLOW_FILL_IN
        | EncryptionConstants.ALLOW_SCREENREADERS
        | EncryptionConstants.ALLOW_ASSEMBLY;

    public static void Protect(
        string inputPdfPath,
        string outputPdfPath,
        IReadOnlyList<X509Certificate2> recipientCertificates,
        EncryptionCipher cipher)
    {
        if (recipientCertificates.Count == 0)
        {
            throw new ArgumentException("At least one recipient certificate is required.", nameof(recipientCertificates));
        }

        if (cipher is not (EncryptionCipher.Aes128 or EncryptionCipher.Aes256))
        {
            throw new ArgumentException("Only AES-128 and AES-256 are supported (RC4 is disabled).", nameof(cipher));
        }

        Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(outputPdfPath))!);

        var aes256 = cipher == EncryptionCipher.Aes256;
        var build = PdfBoxCompatiblePubSec.Build(recipientCertificates, aes256);
        var encryption = AdobePubSecAesHandlers.CreatePdfEncryption(recipientCertificates, build);

        using var reader = new PdfReader(inputPdfPath);
        using var writer = new PdfWriter(outputPdfPath, new WriterProperties());
        AdobePubSecAesHandlers.AttachToWriter(writer, encryption);
        using var document = new PdfDocument(reader, writer, new StampingProperties());
    }
}
