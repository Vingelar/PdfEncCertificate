using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace PdfEncCertificate;

internal static class CertificateStore
{
    public static X509Certificate2 FindByThumbprint(string thumbprint, StoreLocation location, StoreName storeName)
    {
        var normalized = NormalizeThumbprint(thumbprint);

        using var store = new X509Store(storeName, location);
        store.Open(OpenFlags.ReadOnly | OpenFlags.OpenExistingOnly);

        foreach (var candidate in store.Certificates)
        {
            if (!string.Equals(NormalizeThumbprint(candidate.Thumbprint), normalized, StringComparison.Ordinal))
            {
                candidate.Dispose();
                continue;
            }

            return candidate;
        }

        throw new InvalidOperationException(
            $"No certificate with thumbprint {normalized} found in {location}\\{storeName}.");
    }

    public static IEnumerable<CertInfo> ListCertificates(StoreLocation location, StoreName storeName)
    {
        using var store = new X509Store(storeName, location);
        store.Open(OpenFlags.ReadOnly | OpenFlags.OpenExistingOnly);

        foreach (var cert in store.Certificates)
        {
            using (cert)
            {
                var keyType = DescribeKeyType(cert);
                if (keyType is null)
                {
                    continue;
                }

                yield return new CertInfo(
                    cert.Thumbprint ?? string.Empty,
                    cert.GetNameInfo(X509NameType.SimpleName, forIssuer: false),
                    cert.NotAfter.ToUniversalTime(),
                    keyType,
                    cert.HasPrivateKey,
                    IsSupportedForEncryption(cert));
            }
        }
    }

    /// <summary>
    /// Adobe.PubSec via this tool uses RSA key transport. RSA ≥ 2048 is required.
    /// </summary>
    public static void EnsureSuitableForPdfEncryption(X509Certificate2 certificate)
    {
        using var rsa = TryGetRsa(certificate);
        if (rsa is not null)
        {
            if (rsa.KeySize < 2048)
            {
                throw new InvalidOperationException(
                    $"RSA key size {rsa.KeySize} is too small. Use at least 2048 bits for PDF certificate encryption.");
            }

            if (certificate.NotAfter.ToUniversalTime() < DateTime.UtcNow)
            {
                Console.Error.WriteLine(
                    $"Warning: certificate expired on {certificate.NotAfter:yyyy-MM-dd}. " +
                    "Encryption still proceeds; Adobe usually can open with the private key, but prefer a valid Digital ID.");
            }

            return;
        }

        using var ecdsa = TryGetEcdsa(certificate);
        if (ecdsa is not null)
        {
            throw new InvalidOperationException(
                "This certificate is ECC. Adobe Reader supports ECC certificate security, but this tool " +
                "currently encrypts with RSA key transport (Adobe.PubSec). " +
                "Use an RSA certificate (2048-bit or larger) from the Windows Certificate Store.");
        }

        throw new InvalidOperationException(
            "Certificate does not contain an RSA public key usable for PDF certificate encryption.");
    }

    private static bool IsSupportedForEncryption(X509Certificate2 certificate)
    {
        using var rsa = TryGetRsa(certificate);
        return rsa is not null && rsa.KeySize >= 2048;
    }

    private static string? DescribeKeyType(X509Certificate2 certificate)
    {
        try
        {
            using var rsa = certificate.GetRSAPublicKey();
            if (rsa is not null)
            {
                return $"RSA/{rsa.KeySize}";
            }
        }
        catch (CryptographicException)
        {
            // ignore
        }

        try
        {
            using var ecdsa = certificate.GetECDsaPublicKey();
            if (ecdsa is not null)
            {
                var oid = ecdsa.ExportParameters(false).Curve.Oid;
                var curve = string.IsNullOrEmpty(oid?.FriendlyName) ? (oid?.Value ?? "ECC") : oid.FriendlyName;
                return $"ECC/{curve}";
            }
        }
        catch (CryptographicException)
        {
            // ignore
        }

        return null;
    }

    private static ECDsa? TryGetEcdsa(X509Certificate2 certificate)
    {
        try
        {
            return certificate.GetECDsaPublicKey();
        }
        catch (CryptographicException)
        {
            return null;
        }
    }

    private static RSA? TryGetRsa(X509Certificate2 certificate)
    {
        try
        {
            return certificate.GetRSAPublicKey();
        }
        catch (CryptographicException)
        {
            return null;
        }
    }

    internal static string NormalizeThumbprint(string? thumbprint)
    {
        if (string.IsNullOrWhiteSpace(thumbprint))
        {
            throw new ArgumentException("Thumbprint must not be empty.", nameof(thumbprint));
        }

        var sb = new StringBuilder(thumbprint.Length);
        foreach (var ch in thumbprint)
        {
            if (char.IsWhiteSpace(ch) || ch is ':' or '-')
            {
                continue;
            }

            sb.Append(char.ToUpperInvariant(ch));
        }

        var normalized = sb.ToString();
        if (normalized.Length != 40 || !normalized.All(Uri.IsHexDigit))
        {
            throw new ArgumentException(
                "Thumbprint must be a 40-character SHA-1 hex string (Windows certificate thumbprint).",
                nameof(thumbprint));
        }

        return normalized;
    }
}

internal sealed record CertInfo(
    string Thumbprint,
    string Subject,
    DateTime NotAfterUtc,
    string KeyType,
    bool HasPrivateKey,
    bool SupportedForEncryption);
