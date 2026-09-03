using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace RangeForge.Execution.Proxy;

/// <summary>
/// A local root CA + per-host leaf certificate factory for the intercepting proxy's
/// HTTPS MITM. The CA is generated once and persisted; the user installs its public
/// cert into their trust store so intercepted TLS validates. Authorized testing only.
/// </summary>
public sealed class CertAuthority
{
    private readonly X509Certificate2 _ca;
    private readonly ConcurrentDictionary<string, X509Certificate2> _leaves = new();

    public CertAuthority(string caPfxPath)
    {
        if (File.Exists(caPfxPath))
        {
            _ca = new X509Certificate2(File.ReadAllBytes(caPfxPath), "rangeforge",
                X509KeyStorageFlags.Exportable);
        }
        else
        {
            _ca = CreateCa();
            Directory.CreateDirectory(Path.GetDirectoryName(caPfxPath)!);
            File.WriteAllBytes(caPfxPath, _ca.Export(X509ContentType.Pfx, "rangeforge"));
        }
    }

    private static X509Certificate2 CreateCa()
    {
        using var rsa = RSA.Create(2048);
        var req = new CertificateRequest("CN=RangeForge Proxy CA, O=RangeForge", rsa,
            HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        req.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        req.CertificateExtensions.Add(new X509KeyUsageExtension(
            X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign | X509KeyUsageFlags.DigitalSignature, true));
        req.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(req.PublicKey, false));
        var cert = req.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddYears(10));
        // reimport so the private key is persisted/usable
        return new X509Certificate2(cert.Export(X509ContentType.Pfx, "rangeforge"), "rangeforge",
            X509KeyStorageFlags.Exportable);
    }

    /// <summary>Public CA certificate in DER form, for the user to install & trust.</summary>
    public byte[] ExportCaCer() => _ca.Export(X509ContentType.Cert);

    /// <summary>Get (or mint) a leaf certificate for a host, signed by the CA.</summary>
    public X509Certificate2 LeafFor(string host)
    {
        return _leaves.GetOrAdd(host, h =>
        {
            using var rsa = RSA.Create(2048);
            var req = new CertificateRequest($"CN={h}", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            req.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, false));
            req.CertificateExtensions.Add(new X509KeyUsageExtension(
                X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyEncipherment, false));
            req.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(
                new OidCollection { new Oid("1.3.6.1.5.5.7.3.1") }, false));   // server auth
            var san = new SubjectAlternativeNameBuilder();
            san.AddDnsName(h);
            req.CertificateExtensions.Add(san.Build());

            var serial = new byte[8];
            RandomNumberGenerator.Fill(serial);
            using var leaf = req.Create(_ca, DateTimeOffset.UtcNow.AddDays(-1),
                DateTimeOffset.UtcNow.AddYears(2), serial);
            using var withKey = leaf.CopyWithPrivateKey(rsa);
            // reimport so SslStream can use the private key on Windows
            return new X509Certificate2(withKey.Export(X509ContentType.Pfx), "",
                X509KeyStorageFlags.Exportable);
        });
    }
}
