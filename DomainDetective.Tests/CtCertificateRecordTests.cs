using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace DomainDetective.Tests;

public sealed class CtCertificateRecordTests {
    [Theory]
    [InlineData(CtCertificateRecordDetailLevel.Full)]
    [InlineData(CtCertificateRecordDetailLevel.NamesOnly)]
    public void FromVerifiedDer_PreservesRecordAndOwnsItsBytes(CtCertificateRecordDetailLevel detail) {
        byte[] der = CreateCertificateDer("reused.example.test", "api.reused.example.test");
        var parsed = CtCertificateDer.Parse(der);
        DateTimeOffset timestamp = DateTimeOffset.FromUnixTimeMilliseconds(1_770_000_000_000);
        CtCertificateRecord expected = CtCertificateRecord.FromDer("native", der, "entry42", timestamp,
            "aabb", true, detail);
        CtCertificateRecord actual = CtCertificateRecord.FromVerifiedDer("native", der, parsed, "entry42", timestamp,
            "aabb", true, detail);

        Assert.Equal(System.Text.Json.JsonSerializer.Serialize(expected), System.Text.Json.JsonSerializer.Serialize(actual));
        der[0] ^= 1;
        Assert.Equal(expected.CertificateDer, actual.CertificateDer);
        Assert.Equal(expected.Sha256Fingerprint, actual.EnsureFullDetails().Sha256Fingerprint);
        Assert.Equal(expected.DnsNames, actual.EnsureFullDetails().DnsNames);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void FromVerifiedDer_RejectsMismatchedOrExtendedBytes(bool trailingData) {
        byte[] der = CreateCertificateDer("verified.example.test", "api.verified.example.test");
        var parsed = CtCertificateDer.Parse(der);
        byte[] supplied = trailingData ? der.Concat(new byte[] { 0 }).ToArray()
            : CreateCertificateDer("different.example.test", "api.different.example.test");
        Assert.Throws<CryptographicException>(() => CtCertificateRecord.FromVerifiedDer("native", supplied, parsed));
    }

    [Theory]
    [InlineData(CtCertificateRecordDetailLevel.Full)]
    [InlineData(CtCertificateRecordDetailLevel.NamesOnly)]
    public void FromDer_UsesActualCommonNameAttributes(CtCertificateRecordDetailLevel detail) {
        using RSA key = RSA.Create(2048);
        var request = new CertificateRequest("CN=actual.example.test, O=\"Acme, CN=target.example.test, OU=Lab\"",
            key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        var san = new SubjectAlternativeNameBuilder();
        san.AddDnsName("san.example.test");
        request.CertificateExtensions.Add(san.Build());
        using X509Certificate2 certificate = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
        var record = CtCertificateRecord.FromDer("test", certificate.Export(X509ContentType.Cert), detailLevel: detail);
        Assert.Equal(new[] { "actual.example.test", "san.example.test" }, record.DnsNames);
    }

    [Theory]
    [InlineData(CtCertificateRecordDetailLevel.Full)]
    [InlineData(CtCertificateRecordDetailLevel.NamesOnly)]
    public void FromDer_QuotedOrganizationCannotInventCommonName(CtCertificateRecordDetailLevel detail) {
        using RSA key = RSA.Create(2048);
        var request = new CertificateRequest("O=\"Acme, CN=target.example.test, OU=Lab\"",
            key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        var san = new SubjectAlternativeNameBuilder();
        san.AddDnsName("san.example.test");
        request.CertificateExtensions.Add(san.Build());
        using X509Certificate2 certificate = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
        var record = CtCertificateRecord.FromDer("test", certificate.Export(X509ContentType.Cert), detailLevel: detail);
        Assert.Equal(new[] { "san.example.test" }, record.DnsNames);
    }

    [Theory]
    [InlineData("pkcs7")]
    [InlineData("pem")]
    [InlineData("trailing")]
    [InlineData("concatenated")]
    [InlineData("ber")]
    public void FromDer_RejectsAnythingExceptOneCompleteDerCertificate(string encoding) {
        byte[] der = CreateCertificateDer("boundary.example.test", "www.boundary.example.test");
        byte[] input;
        if (encoding == "pkcs7") {
            using X509Certificate2 certificate = Helpers.CertificateLoaderCompat.LoadCertificate(der);
            input = new X509Certificate2Collection(certificate).Export(X509ContentType.Pkcs7)!;
        } else if (encoding == "pem") {
            input = System.Text.Encoding.ASCII.GetBytes("-----BEGIN CERTIFICATE-----\n" + Convert.ToBase64String(der) + "\n-----END CERTIFICATE-----");
        } else if (encoding == "ber") {
            int headerLength = 2 + (der[1] & 0x7f);
            input = new byte[] { 0x30, 0x80 }.Concat(der.Skip(headerLength)).Concat(new byte[] { 0, 0 }).ToArray();
        } else {
            input = der.Concat(encoding == "trailing" ? new byte[] { 0 } : der).ToArray();
        }

        Assert.Throws<CryptographicException>(() => CtCertificateRecord.FromDer(
            CtProviderProfiles.NativeCtProviderId, input, detailLevel: CtCertificateRecordDetailLevel.NamesOnly));
    }

    [Fact]
    public void FromDer_NamesOnly_PopulatesDnsNames_WithoutFullMetadata() {
        byte[] certificateDer = CreateCertificateDer("names-only.example.test", "www.names-only.example.test");

        CtCertificateRecord record = CtCertificateRecord.FromDer(
            CtProviderProfiles.NativeCtProviderId,
            certificateDer,
            providerCertificateId: "test-cert",
            detailLevel: CtCertificateRecordDetailLevel.NamesOnly);

        Assert.Equal(CtCertificateRecordDetailLevel.NamesOnly, record.DetailLevel);
        Assert.Contains("names-only.example.test", record.DnsNames, StringComparer.OrdinalIgnoreCase);
        Assert.Contains("www.names-only.example.test", record.DnsNames, StringComparer.OrdinalIgnoreCase);
        Assert.NotNull(record.Sha256Fingerprint);
        Assert.Null(record.Subject);
        Assert.NotNull(record.CertificateDer);
        Assert.Equal(certificateDer, record.CertificateDer);
    }

    [Fact]
    public void EnsureFullDetails_HydratesNamesOnlyRecord() {
        byte[] certificateDer = CreateCertificateDer("hydrate.example.test", "api.hydrate.example.test");
        CtCertificateRecord namesOnlyRecord = CtCertificateRecord.FromDer(
            CtProviderProfiles.NativeCtProviderId,
            certificateDer,
            providerCertificateId: "test-cert",
            detailLevel: CtCertificateRecordDetailLevel.NamesOnly);

        CtCertificateRecord hydrated = namesOnlyRecord.EnsureFullDetails();

        Assert.Equal(CtCertificateRecordDetailLevel.Full, hydrated.DetailLevel);
        Assert.NotNull(hydrated.Sha256Fingerprint);
        Assert.NotNull(hydrated.Subject);
        Assert.NotNull(hydrated.NotBeforeUtc);
        Assert.NotNull(hydrated.NotAfterUtc);
        Assert.Contains("hydrate.example.test", hydrated.DnsNames, StringComparer.OrdinalIgnoreCase);
        Assert.Contains("api.hydrate.example.test", hydrated.DnsNames, StringComparer.OrdinalIgnoreCase);
    }

    [Theory]
    [InlineData("1.3.132.0.33", true)]
    [InlineData("1.3.132.0.8", true)]
    [InlineData("1.3.132.0.8", true, true)]
    [InlineData("1.2.840.10045.3.1.7", false)]
    [InlineData("1.3.101.112", false)]
    public void FromDer_JudgesCurveKeysLikeTheCertificateInventory(string oid, bool weak, bool explicitCurve = false) {
        // Built with BouncyCastle because some platforms cannot create P-224 and Ed25519 certificates.
        var random = new Org.BouncyCastle.Security.SecureRandom();
        Org.BouncyCastle.Crypto.IAsymmetricCipherKeyPairGenerator generator;
        if (oid == "1.3.101.112") {
            generator = new Org.BouncyCastle.Crypto.Generators.Ed25519KeyPairGenerator();
            generator.Init(new Org.BouncyCastle.Crypto.Parameters.Ed25519KeyGenerationParameters(random));
        } else {
            generator = new Org.BouncyCastle.Crypto.Generators.ECKeyPairGenerator();
            var curve = new Org.BouncyCastle.Asn1.DerObjectIdentifier(oid);
            generator.Init(explicitCurve
                ? new Org.BouncyCastle.Crypto.Parameters.ECKeyGenerationParameters(new Org.BouncyCastle.Crypto.Parameters.ECDomainParameters(Org.BouncyCastle.Asn1.X9.ECNamedCurveTable.GetByOid(curve)), random)
                : new Org.BouncyCastle.Crypto.Parameters.ECKeyGenerationParameters(curve, random));
        }
        var pair = generator.GenerateKeyPair();
        var name = new Org.BouncyCastle.Asn1.X509.X509Name("CN=curve.example.test");
        var builder = new Org.BouncyCastle.X509.X509V3CertificateGenerator();
        builder.SetSerialNumber(Org.BouncyCastle.Math.BigInteger.One);
        builder.SetIssuerDN(name);
        builder.SetSubjectDN(name);
        builder.SetNotBefore(DateTime.UtcNow.AddDays(-1));
        builder.SetNotAfter(DateTime.UtcNow.AddDays(1));
        builder.SetPublicKey(pair.Public);
        byte[] der = builder.Generate(new Org.BouncyCastle.Crypto.Operators.Asn1SignatureFactory(
            oid == "1.3.101.112" ? "Ed25519" : "SHA256WITHECDSA", pair.Private, random)).GetEncoded();
        using X509Certificate2 certificate = CertificateLoaderCompat.LoadCertificate(der);

        CertificateInventoryEntry inventory = CertificateInventoryCapture.ToInventoryEntry(
            new CertificateInventoryCapture.FtpTlsEndpointTarget { Host = "curve.example.test", Port = 21 },
            new FtpTlsResult { Certificate = certificate, TlsNegotiated = true });

        Assert.Equal(weak, CtCertificateRecord.FromDer("test", der).WeakKey);
        Assert.Equal(weak, inventory.WeakKey);
    }

    [Fact]
    public void FromDer_AcceptsACertificateWithAnImpossibleCurve() {
        // A binary field of degree 2^31, which does not fit the integer the curve parser reads it into.
        var field = new Org.BouncyCastle.Asn1.DerSequence(new Org.BouncyCastle.Asn1.DerObjectIdentifier("1.2.840.10045.1.2"),
            new Org.BouncyCastle.Asn1.DerSequence(new Org.BouncyCastle.Asn1.DerInteger(Org.BouncyCastle.Math.BigInteger.One.ShiftLeft(31)),
                new Org.BouncyCastle.Asn1.DerObjectIdentifier("1.2.840.10045.1.2.3.2"), Org.BouncyCastle.Asn1.DerInteger.ValueOf(1)));
        var element = new Org.BouncyCastle.Asn1.DerOctetString(new byte[] { 1 });
        byte[] curve = new Org.BouncyCastle.Asn1.DerSequence(Org.BouncyCastle.Asn1.DerInteger.ValueOf(1), field,
            new Org.BouncyCastle.Asn1.DerSequence(element, element), new Org.BouncyCastle.Asn1.DerOctetString(new byte[] { 4, 1, 1 }),
            Org.BouncyCastle.Asn1.DerInteger.ValueOf(7)).GetEncoded();
        var key = new PublicKey(new Oid("1.2.840.10045.2.1"), new AsnEncodedData(curve), new AsnEncodedData(new byte[] { 4, 1, 1 }));
        var name = new X500DistinguishedName("CN=curve.example.test");
        using RSA issuer = RSA.Create(2048);
        using X509Certificate2 certificate = new CertificateRequest(name, key, HashAlgorithmName.SHA256).Create(name,
            X509SignatureGenerator.CreateForRSA(issuer, RSASignaturePadding.Pkcs1), DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1), new byte[] { 1 });

        Assert.Equal("CN=curve.example.test", CtCertificateRecord.FromDer("test", certificate.RawData).Subject);
        Assert.Equal(0, CertificateKeyDescription.FromCertificate(certificate).KeySizeBits);
    }

    private static byte[] CreateCertificateDer(string commonName, string sanName) {
        using RSA rsa = RSA.Create(2048);
        var request = new CertificateRequest(
            $"CN={commonName}",
            rsa,
            HashAlgorithmName.SHA256,
            RSASignaturePadding.Pkcs1);
        var sanBuilder = new SubjectAlternativeNameBuilder();
        sanBuilder.AddDnsName(commonName);
        sanBuilder.AddDnsName(sanName);
        request.CertificateExtensions.Add(sanBuilder.Build());
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, false));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, false));

        using X509Certificate2 certificate = request.CreateSelfSigned(
            DateTimeOffset.UtcNow.AddDays(-1),
            DateTimeOffset.UtcNow.AddDays(30));
        return certificate.Export(X509ContentType.Cert);
    }
}
