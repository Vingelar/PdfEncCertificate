using System.Reflection;
using iText.Commons.Bouncycastle.Cert;
using iText.Kernel.Crypto;
using iText.Kernel.Crypto.Securityhandler;
using iText.Kernel.Pdf;
using iText.Bouncycastle.X509;
using Org.BouncyCastle.X509;

namespace PdfEncCertificate;

/// <summary>
/// RC4-free AES security handlers + injection into iText's PdfWriter,
/// using PDFBox-compatible file keys / recipient CMS from <see cref="PdfBoxCompatiblePubSec"/>.
/// </summary>
internal static class AdobePubSecAesHandlers
{
    private static readonly byte[] AesSalt = [(byte)'s', (byte)'A', (byte)'l', (byte)'T'];

    internal sealed class Aes128Handler : SecurityHandler
    {
        public Aes128Handler(byte[] fileKey)
        {
            if (fileKey.Length != 16)
            {
                throw new ArgumentException("AES-128 file key must be 16 bytes.");
            }

            mkey = (byte[])fileKey.Clone();
        }

        public override void SetHashKeyForNextObject(int objNumber, int objGeneration)
        {
            md5.Reset();
            extra[0] = (byte)objNumber;
            extra[1] = (byte)(objNumber >> 8);
            extra[2] = (byte)(objNumber >> 16);
            extra[3] = (byte)objGeneration;
            extra[4] = (byte)(objGeneration >> 8);
            md5.Update(mkey);
            md5.Update(extra);
            md5.Update(AesSalt);
            nextObjectKey = md5.Digest();
            nextObjectKeySize = Math.Min(mkey.Length + 5, 16);
        }

        public override OutputStreamEncryption GetEncryptionStream(Stream os)
            => new OutputStreamAesEncryption(os, nextObjectKey, 0, nextObjectKeySize);

        public override IDecryptor GetDecryptor()
            => new AesDecryptor(nextObjectKey, 0, nextObjectKeySize);
    }

    internal sealed class Aes256Handler : SecurityHandler
    {
        public Aes256Handler(byte[] fileKey)
        {
            if (fileKey.Length != 32)
            {
                throw new ArgumentException("AES-256 file key must be 32 bytes.");
            }

            mkey = (byte[])fileKey.Clone();
            nextObjectKey = (byte[])fileKey.Clone();
            nextObjectKeySize = 32;
        }

        public override void SetHashKeyForNextObject(int objNumber, int objGeneration)
        {
            nextObjectKey = mkey;
            nextObjectKeySize = 32;
        }

        public override OutputStreamEncryption GetEncryptionStream(Stream os)
            => new OutputStreamAesEncryption(os, nextObjectKey, 0, nextObjectKeySize);

        public override IDecryptor GetDecryptor()
            => new AesDecryptor(nextObjectKey, 0, nextObjectKeySize);
    }

    public static PdfEncryption CreatePdfEncryption(
        IReadOnlyList<System.Security.Cryptography.X509Certificates.X509Certificate2> recipients,
        PdfBoxCompatiblePubSec.BuildResult build)
    {
        var parser = new X509CertificateParser();
        var ix509 = new IX509Certificate[recipients.Count];
        var permissions = new int[recipients.Count];
        for (var i = 0; i < recipients.Count; i++)
        {
            var bc = parser.ReadCertificate(recipients[i].RawData)!;
            ix509[i] = new X509CertificateBC(bc);
            permissions[i] = CertificatePdfProtector.DefaultPermissions;
        }

        var encType = build.Aes256
            ? EncryptionConstants.ENCRYPTION_AES_256
            : EncryptionConstants.ENCRYPTION_AES_128;

        var encryption = new PdfEncryption(ix509, permissions, encType, version: null, macContainer: null);
        var dict = encryption.GetPdfObject();
        dict.Clear();

        FillEncryptDictionary(dict, build);

        var handler = build.Aes256
            ? (SecurityHandler)new Aes256Handler(build.FileKey)
            : new Aes128Handler(build.FileKey);

        SetPrivateField(encryption, "securityHandler", handler);
        SetPrivateField(encryption, "cryptoMode", build.Aes256 ? 5 : 4);
        SetPrivateField(encryption, "encryptMetadata", true);
        SetPrivateField(encryption, "embeddedFilesOnly", false);

        return encryption;
    }

    public static void AttachToWriter(PdfWriter writer, PdfEncryption encryption)
    {
        var field = typeof(PdfWriter).GetField(
            "crypto",
            BindingFlags.Instance | BindingFlags.Public | BindingFlags.NonPublic);

        if (field is null)
        {
            throw new InvalidOperationException(
                "Could not find PdfWriter.crypto — iText version incompatible.");
        }

        field.SetValue(writer, encryption);
    }

    private static void FillEncryptDictionary(PdfDictionary encryptionDictionary, PdfBoxCompatiblePubSec.BuildResult build)
    {
        encryptionDictionary.Put(PdfName.Filter, PdfName.Adobe_PubSec);
        encryptionDictionary.Put(PdfName.SubFilter, PdfName.Adbe_pkcs7_s5);
        encryptionDictionary.Put(PdfName.V, new PdfNumber(build.Aes256 ? 5 : 4));

        var recipients = new PdfArray();
        foreach (var cms in build.RecipientCmsBlobs)
        {
            var s = new PdfString(cms);
            s.SetHexWriting(true);
            recipients.Add(s);
        }

        var cryptFilter = new PdfDictionary();
        cryptFilter.Put(PdfName.Recipients, recipients);
        cryptFilter.Put(PdfName.CFM, build.Aes256 ? PdfName.AESV3 : PdfName.AESV2);
        cryptFilter.Put(PdfName.Length, new PdfNumber(build.Aes256 ? 256 : 128));

        var cf = new PdfDictionary();
        cf.Put(PdfName.DefaultCryptFilter, cryptFilter);

        encryptionDictionary.Put(PdfName.CF, cf);
        encryptionDictionary.Put(PdfName.StmF, PdfName.DefaultCryptFilter);
        encryptionDictionary.Put(PdfName.StrF, PdfName.DefaultCryptFilter);
    }

    private static void SetPrivateField(object target, string name, object? value)
    {
        var field = target.GetType().GetField(
            name,
            BindingFlags.Instance | BindingFlags.Public | BindingFlags.NonPublic);

        if (field is null)
        {
            throw new InvalidOperationException($"Field '{name}' not found on {target.GetType().Name}.");
        }

        field.SetValue(target, value);
    }
}
