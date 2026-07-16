using System.CommandLine;
using System.Security.Cryptography.X509Certificates;
using PdfEncCertificate;

var thumbprintOption = new Option<string[]>(
    aliases: ["--thumbprint", "-t"],
    description: "SHA-1 thumbprint(s) of recipient certificate(s) in the Windows Certificate Store.")
{
    AllowMultipleArgumentsPerToken = true,
};

var certFileOption = new Option<FileInfo[]>(
    aliases: ["--cert-file", "-c"],
    description: "Recipient certificate file(s) (.cer / .crt). Public cert is enough to encrypt.")
{
    AllowMultipleArgumentsPerToken = true,
};

var storeLocationOption = new Option<StoreLocation>(
    name: "--store-location",
    getDefaultValue: () => StoreLocation.CurrentUser,
    description: "Certificate store location (CurrentUser or LocalMachine).");

var storeNameOption = new Option<StoreName>(
    name: "--store-name",
    getDefaultValue: () => StoreName.My,
    description: "Certificate store name (usually My = Personal).");

var cipherOption = new Option<string>(
    aliases: ["--cipher"],
    getDefaultValue: () => "aes128",
    description: "Content encryption: aes128 (default) or aes256.")
    .FromAmong("aes128", "aes256");

var rsaOnlyOption = new Option<bool>(
    name: "--rsa-only",
    getDefaultValue: () => false,
    description: "List only RSA certificates that this tool can use for encryption.");

var listCommand = new Command("list-certs", "List certificates in the Windows store (RSA recommended for encryption).");
listCommand.AddOption(storeLocationOption);
listCommand.AddOption(storeNameOption);
listCommand.AddOption(rsaOnlyOption);
listCommand.SetHandler((StoreLocation location, StoreName storeName, bool rsaOnly) =>
{
    var certs = CertificateStore.ListCertificates(location, storeName)
        .Where(c => !rsaOnly || c.SupportedForEncryption)
        .ToList();

    if (certs.Count == 0)
    {
        Console.WriteLine($"No matching certificates found in {location}\\{storeName}.");
        return;
    }

    Console.WriteLine($"{"Thumbprint",-40}  {"Key",-22}  {"PrivateKey",-10}  {"EncryptOK",-9}  Subject");
    foreach (var cert in certs.OrderByDescending(c => c.SupportedForEncryption).ThenBy(c => c.Subject))
    {
        Console.WriteLine(
            $"{cert.Thumbprint,-40}  {cert.KeyType,-22}  {(cert.HasPrivateKey ? "yes" : "no"),-10}  {(cert.SupportedForEncryption ? "yes" : "no"),-9}  {cert.Subject} (expires {cert.NotAfterUtc:yyyy-MM-dd} UTC)");
    }

    Console.WriteLine();
    Console.WriteLine("EncryptOK=yes → usable with this tool (RSA ≥ 2048).");
}, storeLocationOption, storeNameOption, rsaOnlyOption);

var protectInput = new Argument<FileInfo>("input-pdf", "Path to the existing PDF to protect.");
var protectOutput = new Argument<FileInfo>("output-pdf", "Path for the certificate-encrypted PDF.");

var protectCommand = new Command(
    "protect",
    "Encrypt a PDF for a certificate recipient (Adobe.PubSec, AES). Openable in Adobe Reader with the private key.");
protectCommand.AddArgument(protectInput);
protectCommand.AddArgument(protectOutput);
protectCommand.AddOption(thumbprintOption);
protectCommand.AddOption(certFileOption);
protectCommand.AddOption(storeLocationOption);
protectCommand.AddOption(storeNameOption);
protectCommand.AddOption(cipherOption);
protectCommand.SetHandler(
    (inputPdf, outputPdf, thumbprints, certFiles, location, storeName, cipher) =>
    {
        Environment.ExitCode = Protect(
            inputPdf,
            outputPdf,
            thumbprints,
            certFiles,
            location,
            storeName,
            EncryptionCipherParser.ParseCipher(cipher));
    },
    protectInput,
    protectOutput,
    thumbprintOption,
    certFileOption,
    storeLocationOption,
    storeNameOption,
    cipherOption);

var root = new RootCommand(
    "Encrypt PDFs with AES certificate security (pure .NET, no Java) for Adobe Reader / Acrobat.");
root.AddCommand(listCommand);
root.AddCommand(protectCommand);

return await root.InvokeAsync(args);

static int Protect(
    FileInfo inputPdf,
    FileInfo outputPdf,
    string[]? thumbprints,
    FileInfo[]? certFiles,
    StoreLocation location,
    StoreName storeName,
    EncryptionCipher cipher)
{
    try
    {
        if (!inputPdf.Exists)
        {
            Console.Error.WriteLine($"Input not found: {inputPdf.FullName}");
            return 1;
        }

        thumbprints ??= [];
        certFiles ??= [];

        if (thumbprints.Length == 0 && certFiles.Length == 0)
        {
            Console.Error.WriteLine("Provide at least one --thumbprint and/or --cert-file.");
            return 1;
        }

        outputPdf.Directory?.Create();

        var recipients = new List<X509Certificate2>();
        try
        {
            foreach (var thumbprint in thumbprints)
            {
                var cert = CertificateStore.FindByThumbprint(thumbprint, location, storeName);
                CertificateStore.EnsureSuitableForPdfEncryption(cert);
                recipients.Add(cert);
            }

            foreach (var certFile in certFiles)
            {
                if (!certFile.Exists)
                {
                    Console.Error.WriteLine($"Certificate file not found: {certFile.FullName}");
                    return 1;
                }

                var cert = X509CertificateLoader.LoadCertificateFromFile(certFile.FullName);
                CertificateStore.EnsureSuitableForPdfEncryption(cert);
                recipients.Add(cert);
            }

            CertificatePdfProtector.Protect(inputPdf.FullName, outputPdf.FullName, recipients, cipher);

            Console.WriteLine($"Certificate-encrypted PDF written to {outputPdf.FullName}");
            Console.WriteLine("Format: " + EncryptionCipherParser.Describe(cipher));
            Console.WriteLine("Recipients:");
            foreach (var cert in recipients)
            {
                var subject = cert.GetNameInfo(X509NameType.SimpleName, forIssuer: false);
                var privateKeyHint = cert.HasPrivateKey
                    ? "private key in this store → can open locally in Adobe Reader"
                    : "public cert only → recipient needs matching Digital ID / private key";
                Console.WriteLine($"  - {cert.Thumbprint}  {subject}  [{privateKeyHint}]");
            }

            return 0;
        }
        finally
        {
            foreach (var cert in recipients)
            {
                cert.Dispose();
            }
        }
    }
    catch (Exception ex)
    {
        Console.Error.WriteLine(ex.Message);
        if (ex.InnerException is not null)
        {
            Console.Error.WriteLine(ex.InnerException.Message);
        }

        return 1;
    }
}
