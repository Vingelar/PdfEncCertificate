namespace PdfEncCertificate;

internal enum EncryptionCipher
{
    Aes128,
    Aes256,
}

internal static class EncryptionCipherParser
{
    public static EncryptionCipher ParseCipher(string value) => value.ToLowerInvariant() switch
    {
        "aes128" or "aes-128" or "128" => EncryptionCipher.Aes128,
        "aes256" or "aes-256" or "256" => EncryptionCipher.Aes256,
        "rc4" => throw new ArgumentException(
            "RC4 is disabled. Use --cipher aes128 or --cipher aes256."),
        _ => throw new ArgumentException(
            $"Unknown cipher '{value}'. Use: aes128, aes256."),
    };

    public static string Describe(EncryptionCipher cipher) => cipher switch
    {
        EncryptionCipher.Aes128 => "Adobe.PubSec / adbe.pkcs7.s5 (AES-128, pure .NET, PDFBox-compatible CMS)",
        EncryptionCipher.Aes256 => "Adobe.PubSec / adbe.pkcs7.s5 (AES-256, pure .NET, PDFBox-compatible CMS)",
        _ => cipher.ToString(),
    };
}
