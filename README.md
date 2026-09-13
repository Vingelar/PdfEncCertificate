**Developed with [Cursor AI](https://cursor.com)**

[![Developed with Cursor AI](https://img.shields.io/badge/developed%20with-Cursor%20AI-000000)](https://cursor.com)
# PdfEncCertificate

Encrypt an existing PDF with **Adobe certificate security** (`Adobe.PubSec`) so it can be opened in **Adobe Acrobat Reader** using a Windows Digital ID (certificate private key).

Pure **.NET** — no Java runtime, no RC4. Content encryption is **AES-128** or **AES-256**.

## Features

- Encrypt PDFs for one or more RSA certificate recipients
- Resolve recipients from the Windows Certificate Store (by thumbprint) or from `.cer` / `.crt` files
- Selectable AES cipher: `aes128` (default) or `aes256`
- PDFBox-compatible recipient CMS (Adobe Reader–friendly key wrapping)
- CLI to list usable certificates and protect PDFs

## Requirements

- Windows
- [.NET 10 SDK](https://dotnet.microsoft.com/download)
- RSA certificate ≥ **2048 bit** (public cert is enough to encrypt; private key is required to open in Adobe Reader)

## Build

```powershell
dotnet build PdfEncCertificate.csproj -c Release
```

## Usage

### List certificates

```powershell
dotnet run --project PdfEncCertificate.csproj -- list-certs --rsa-only
```

### Encrypt a PDF (AES-128, default)

```powershell
dotnet run --project PdfEncCertificate.csproj -- protect input.pdf locked.pdf -t YOUR_THUMBPRINT
```

### Encrypt with AES-256

```powershell
dotnet run --project PdfEncCertificate.csproj -- protect input.pdf locked.pdf -t YOUR_THUMBPRINT --cipher aes256
```

### Encrypt using a certificate file

```powershell
dotnet run --project PdfEncCertificate.csproj -- protect input.pdf locked.pdf -c recipient.cer
```

You can pass multiple `-t` / `-c` values. Open the result in **Adobe Acrobat Reader**; enter the PIN if the Digital ID is protected.

## Cipher options

| `--cipher` | PDF format |
|------------|------------|
| `aes128` (default) | `adbe.pkcs7.s5`, AES-128 (`AESV2`) |
| `aes256` | `adbe.pkcs7.s5`, AES-256 (`AESV3`) |

RC4 is intentionally disabled.

## How it works

1. A random seed and permission bits are wrapped for each recipient in a CMS envelope (RC2-CBC + RSA), matching the Apache PDFBox public-key encryption profile that Adobe Reader expects.
2. The file encryption key is derived from the seed and recipient blobs (SHA-1 for AES-128, SHA-256 for AES-256).
3. PDF streams and strings are encrypted with AES; the Encrypt dictionary uses `Filter /Adobe.PubSec` and `SubFilter /adbe.pkcs7.s5`.

## License note

This project uses [iText 7](https://itextpdf.com/) (AGPL) and BouncyCastle. If you distribute a closed-source product that embeds this tool, review the iText license / commercial options.

## Disclaimer

This tool targets Adobe Reader–compatible certificate security for RSA Digital IDs. Always verify encrypted output in Adobe Reader before relying on it in production.
