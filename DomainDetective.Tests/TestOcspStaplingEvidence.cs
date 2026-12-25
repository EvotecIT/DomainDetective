using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace DomainDetective.Tests;

public class TestOcspStaplingEvidence {
    [Theory]
    [InlineData("", "", null)]
    [InlineData("CONNECTED(000001)", "", null)]
    [InlineData("", "TLS handshake failed", null)]
    [InlineData("OCSP Response Status: successful", "diagnostic", true)]
    [InlineData("", "ocsp response data:", true)]
    [InlineData("OCSP response: no response sent", "", false)]
    public void OnlyExplicitOcspEvidenceEstablishesPresenceOrAbsence(string output, string error, bool? expected) {
        Assert.Equal(expected, Helpers.OcspStaplingEvidence.Parse(output, error));
    }

    [Theory]
    [InlineData("1.3.6.1.5.5.7.48.1", true)]
    [InlineData("1.3.6.1.5.5.7.48.2", false)]
    [InlineData(null, false)]
    public void MissingStapleIsAWarningOnlyWhenTheCertificateNamesAResponder(string? accessMethod, bool warns) {
        using var key = RSA.Create(2048);
        var request = new CertificateRequest("CN=example.test", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        if (accessMethod != null) {
            var access = new Org.BouncyCastle.Asn1.X509.AuthorityInformationAccess(new Org.BouncyCastle.Asn1.DerObjectIdentifier(accessMethod),
                new Org.BouncyCastle.Asn1.X509.GeneralName(Org.BouncyCastle.Asn1.X509.GeneralName.UniformResourceIdentifier, "http://pki.example.test/"));
            request.CertificateExtensions.Add(new X509Extension("1.3.6.1.5.5.7.1.1", access.GetDerEncoded(), false));
        }
        using var certificate = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
        var warnings = new List<LogEventArgs>();
        var logger = new InternalLogger();
        logger.OnWarningMessage += (_, e) => warnings.Add(e);

        Helpers.OcspStaplingEvidence.ReportMissing(certificate, "example.test", 443, logger);

        Assert.Equal(warns ? 1 : 0, warnings.Count);
    }
}
