using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.Cms;
using Org.BouncyCastle.Asn1.Pkcs;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.X509;
using BcContentInfo = Org.BouncyCastle.Asn1.Cms.ContentInfo;

namespace PdfEncCertificate;

/// <summary>
/// Builds Adobe.PubSec recipient blobs and the file encryption key the same way
/// Apache PDFBox does for AES certificate security (preferAES=true):
/// CMS wraps seed+permissions with RC2-CBC + RSA; PDF objects use AES-128/256.
/// </summary>
internal static class PdfBoxCompatiblePubSec
{
    internal sealed record BuildResult(byte[] FileKey, byte[][] RecipientCmsBlobs, bool Aes256);

    public static BuildResult Build(IReadOnlyList<X509Certificate2> recipients, bool aes256)
    {
        if (recipients.Count == 0)
        {
            throw new ArgumentException("At least one recipient is required.");
        }

        var seed = RandomNumberGenerator.GetBytes(20);
        var permission = GetOwnerPermissionBytesForPublicKey();
        var cmsBlobs = new byte[recipients.Count][];

        for (var i = 0; i < recipients.Count; i++)
        {
            var pkcs7input = new byte[24];
            Buffer.BlockCopy(seed, 0, pkcs7input, 0, 20);
            pkcs7input[20] = (byte)(permission >>> 24);
            pkcs7input[21] = (byte)(permission >>> 16);
            pkcs7input[22] = (byte)(permission >>> 8);
            pkcs7input[23] = (byte)permission;

            cmsBlobs[i] = CreateRecipientCms(pkcs7input, recipients[i]);
        }

        var shaInputLength = 20;
        foreach (var blob in cmsBlobs)
        {
            shaInputLength += blob.Length;
        }

        var shaInput = new byte[shaInputLength];
        Buffer.BlockCopy(seed, 0, shaInput, 0, 20);
        var offset = 20;
        foreach (var blob in cmsBlobs)
        {
            Buffer.BlockCopy(blob, 0, shaInput, offset, blob.Length);
            offset += blob.Length;
        }

        byte[] digest = aes256 ? SHA256.HashData(shaInput) : SHA1.HashData(shaInput);
        var keyLen = aes256 ? 32 : 16;
        var fileKey = new byte[keyLen];
        Buffer.BlockCopy(digest, 0, fileKey, 0, keyLen);

        CryptographicOperations.ZeroMemory(seed);
        CryptographicOperations.ZeroMemory(shaInput);
        return new BuildResult(fileKey, cmsBlobs, aes256);
    }

    /// <summary>
    /// PDFBox AccessPermission for a full-access recipient, then
    /// <c>getPermissionBytesForPublicKey()</c>.
    /// </summary>
    private static int GetOwnerPermissionBytesForPublicKey()
    {
        var bytes = unchecked((int)0xFFFFFFFC);

        static int SetBit(int value, int bit, bool on)
        {
            var mask = 1 << (bit - 1);
            return on ? value | mask : value & ~mask;
        }

        bytes = SetBit(bytes, 3, true);  // print
        bytes = SetBit(bytes, 4, true);  // modify
        bytes = SetBit(bytes, 5, true);  // extract
        bytes = SetBit(bytes, 6, true);  // modify annotations
        bytes = SetBit(bytes, 9, true);  // fill in form
        bytes = SetBit(bytes, 10, true); // extract accessibility
        bytes = SetBit(bytes, 11, true); // assemble
        bytes = SetBit(bytes, 12, true); // faithful print

        bytes = SetBit(bytes, 1, true);
        bytes = SetBit(bytes, 7, false);
        bytes = SetBit(bytes, 8, false);
        for (var i = 13; i <= 32; i++)
        {
            bytes = SetBit(bytes, i, false);
        }

        return bytes;
    }

    private static byte[] CreateRecipientCms(byte[] seedAndPermissions, X509Certificate2 recipient)
    {
        var parser = new X509CertificateParser();
        var bcCert = parser.ReadCertificate(recipient.RawData)
            ?? throw new InvalidOperationException("Could not parse recipient certificate.");

        var random = new SecureRandom();
        var rc2Key = new byte[16];
        var iv = new byte[8];
        random.NextBytes(rc2Key);
        random.NextBytes(iv);

        var rc2Cipher = CipherUtilities.GetCipher("RC2/CBC/PKCS7Padding");
        rc2Cipher.Init(true, new ParametersWithIV(new RC2Parameters(rc2Key, 128), iv));
        var encryptedContent = rc2Cipher.DoFinal(seedAndPermissions);

        var rc2AlgId = new AlgorithmIdentifier(
            PkcsObjectIdentifiers.RC2Cbc,
            new RC2CbcParameter(128, iv));

        byte[] encryptedKey;
        using (var rsa = recipient.GetRSAPublicKey()
            ?? throw new InvalidOperationException("Recipient certificate has no RSA public key."))
        {
            encryptedKey = rsa.Encrypt(rc2Key, RSAEncryptionPadding.Pkcs1);
        }

        var keyEncryptionAlg = bcCert.SubjectPublicKeyInfo.Algorithm;
        var recipientId = new RecipientIdentifier(
            new Org.BouncyCastle.Asn1.Cms.IssuerAndSerialNumber(bcCert.IssuerDN, bcCert.SerialNumber));
        var keyTrans = new KeyTransRecipientInfo(
            recipientId,
            keyEncryptionAlg,
            new DerOctetString(encryptedKey));

        var encryptedContentInfo = new EncryptedContentInfo(
            PkcsObjectIdentifiers.Data,
            rc2AlgId,
            new DerOctetString(encryptedContent));

        var enveloped = new EnvelopedData(
            null,
            new DerSet(new RecipientInfo(keyTrans)),
            encryptedContentInfo,
            (Asn1Set?)null);

        var contentInfo = new BcContentInfo(PkcsObjectIdentifiers.EnvelopedData, enveloped);
        var encoded = contentInfo.GetEncoded(Asn1Encodable.Der);

        CryptographicOperations.ZeroMemory(rc2Key);
        return encoded;
    }
}
