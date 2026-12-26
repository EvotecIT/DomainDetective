using DnsClientX;
using DomainDetective.Tests.Fixtures;
using RichardSzalay.MockHttp;
using System.Collections.Generic;
using System.Linq;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace DomainDetective.Tests {
    public partial class TestBimiAnalysis {
        [Fact]
        public async Task BimiNarrativeAndRecommendations() {
            using var vmc = CreateTrustedVmc(out var root);
            using var cert = CreateSelfSigned();
            var server = new TcpListenerFixture((l, t) => RunServer(l, cert, path =>
                path.EndsWith(".svg")
                    ? ("image/svg+xml", Encoding.UTF8.GetBytes("<svg xmlns='http://www.w3.org/2000/svg' version='1.2' baseProfile='tiny-ps' viewBox='0 0 64 64'><title>Example</title></svg>"))
                    : ("application/pkix-cert", vmc.Export(X509ContentType.Cert)), t));
            await server.InitializeAsync();
            var prefix = $"https://localhost:{server.Port}/";
            try {
                var record = $"v=BIMI1; l={prefix}logo.svg; a={prefix}vmc.cer";
                var answers = new List<DnsAnswer> { new() { DataRaw = record, Type = DnsRecordType.TXT } };
                var analysis = CreateBimiAnalysisIgnoreSsl();
                analysis.TrustedRoots.Add(root);
                await analysis.AnalyzeBimiRecords(answers, new InternalLogger());

                var codes = analysis.Recommendations.Select(r => r.Code).ToList();
                Assert.Contains(BimiCodes.SvgValid, codes);
                Assert.Contains(BimiCodes.VmcVerified, codes);

                var narrative = DomainDetective.Narratives.BimiNarrative.Build(analysis);
                Assert.Contains(narrative.Highlights, h => h.Contains("BIMI record is published"));
                Assert.Contains(narrative.Highlights, h => h.Contains("SVG"));
                Assert.Contains(narrative.Highlights, h => h.Contains("certificate"));
            } finally {
                await server.DisposeAsync();
            }
        }

        [Theory]
        [InlineData("example.com", "example.com", true)]
        [InlineData("news.example.com", "example.com", true)]
        [InlineData("example.com", "default._bimi.example.com", true)]
        [InlineData("notexample.com", "example.com", false)]
        [InlineData("example.com", "news.example.com", false)]
        public async Task CertificateMustNameTheDomain(string domain, string certificateName, bool accepted) {
            using var vmc = CreateTrustedVmc(out var root, certificateName);
            using var issuer = root;
            var mock = new MockHttpMessageHandler();
            mock.When("https://example.com/vmc.pem").Respond("application/x-pem-file", ToPem(vmc) + ToPem(root));
            var analysis = new BimiAnalysis { Subject = domain, HttpHandlerFactory = () => mock };
            analysis.TrustedRoots.Add(root);

            await analysis.AnalyzeBimiRecords(new[] { new DnsAnswer { DataRaw = "v=BIMI1; l=; a=https://example.com/vmc.pem", Type = DnsRecordType.TXT } }, new InternalLogger());

            Assert.Equal(accepted, analysis.ValidVmc);
            Assert.True(analysis.VmcSignedByKnownRoot);
            Assert.Equal(accepted, analysis.Assessments.Any(static a => a.Code == BimiCodes.VmcVerified));
            Assert.Equal(!accepted, analysis.Assessments.Any(static a => a.Code == BimiCodes.VmcRejected));
        }

        [Theory]
        [InlineData("example.com", false)]
        [InlineData(null, true)]
        public async Task AVerifiedCertificateSaysWhenItsNamesWereNotChecked(string? domain, bool notChecked) {
            using var vmc = CreateTrustedVmc(out var root, "example.com");
            using var issuer = root;
            var mock = new MockHttpMessageHandler();
            mock.When("https://example.com/vmc.pem").Respond("application/x-pem-file", ToPem(vmc) + ToPem(root));
            var analysis = new BimiAnalysis { Subject = domain, HttpHandlerFactory = () => mock };
            analysis.TrustedRoots.Add(root);
            await analysis.AnalyzeBimiRecords(new[] { new DnsAnswer { DataRaw = "v=BIMI1; l=; a=https://example.com/vmc.pem", Type = DnsRecordType.TXT } }, new InternalLogger());
            var verified = Assert.Single(analysis.Assessments, static a => a.Code == BimiCodes.VmcVerified);
            Assert.Equal(notChecked, verified.Message.Contains("not checked"));
        }

        [Fact]
        public async Task ARecordWithoutADomainIgnoresTheDomainCheckedBefore() {
            var healthCheck = new DomainHealthCheck();
            healthCheck.BimiAnalysis.Subject = "earlier.example";
            await healthCheck.CheckBIMI("v=BIMI1; l=; a=;");
            Assert.Null(healthCheck.BimiAnalysis.Subject);
        }

        [Fact]
        public async Task RecordsThatAreNotBimiAreNoBimiRecord() {
            var analysis = new BimiAnalysis();
            await analysis.AnalyzeBimiRecords(new[] { new DnsAnswer { DataRaw = "v=spf1 -all", Type = DnsRecordType.TXT } }, new InternalLogger());
            Assert.False(analysis.BimiRecordExists);
        }

        [Fact]
        public async Task DecliningToPublishALogoIsNoProblem() {
            var analysis = new BimiAnalysis();
            await analysis.AnalyzeBimiRecords(new[] { new DnsAnswer { DataRaw = "v=BIMI1; l=; a=;", Type = DnsRecordType.TXT } }, new InternalLogger());
            Assert.True(analysis.DeclinedToPublish);
            Assert.False(analysis.InvalidLocation);
            Assert.DoesNotContain(analysis.Assessments, static a => a.Severity != AssessmentSeverity.Info);
        }

        private static string ToPem(X509Certificate2 certificate) =>
            $"-----BEGIN CERTIFICATE-----\n{System.Convert.ToBase64String(certificate.RawData)}\n-----END CERTIFICATE-----\n";

        private static X509Certificate2 CreateTrustedVmc(out X509Certificate2 root, string? domain = null) {
            using var rootKey = RSA.Create(2048);
            var rootReq = new CertificateRequest("CN=RootCA", rootKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            rootReq.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
            rootReq.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(rootReq.PublicKey, false));
            var rootCert = rootReq.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddYears(1));
            root = CertificateLoaderCompat.LoadPkcs12(rootCert.Export(X509ContentType.Pfx));

            using var leafKey = RSA.Create(2048);
            var leafReq = new CertificateRequest("CN=example", leafKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            leafReq.CertificateExtensions.Add(new X509Extension("1.3.6.1.5.5.7.1.12", Encoding.ASCII.GetBytes("image/svg+xml"), false));
            leafReq.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection { new Oid("1.3.6.1.5.5.7.3.31") }, false));
            if (domain != null) {
                var names = new SubjectAlternativeNameBuilder();
                names.AddDnsName(domain);
                leafReq.CertificateExtensions.Add(names.Build());
            }
            var serial = new byte[8];
            using (var rng = RandomNumberGenerator.Create()) {
                rng.GetBytes(serial);
            }
            var leafCert = leafReq.Create(root, DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(30), serial);
            return CertificateLoaderCompat.LoadPkcs12(leafCert.Export(X509ContentType.Pfx));
        }
}
}
