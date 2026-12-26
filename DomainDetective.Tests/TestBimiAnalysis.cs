using DnsClientX;
using DomainDetective.Tests.Fixtures;
using RichardSzalay.MockHttp;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace DomainDetective.Tests {
    public partial class TestBimiAnalysis {
        [Theory]
        [InlineData("v=BIMI1; l=; a=;", true)]
        [InlineData(" v = BIMI1 ; l=; a=;", true)]
        [InlineData("v=BIMI 1; l=; a=;", false)]
        public void TheVersionMustBeExact(string record, bool valid) {
            var analysis = new BimiAnalysis();
            analysis.ParseBimiHeader(record, null);
            Assert.Equal(valid, analysis.StartsCorrectly);
        }

        [Fact]
        public async Task ParseBimiRecord() {
            using var cert = CreateSelfSigned();
            var server = new TcpListenerFixture((l, t) => RunServer(l, cert, _ => ("image/svg+xml", Encoding.UTF8.GetBytes("<svg xmlns='http://www.w3.org/2000/svg' version='1.2' baseProfile='tiny-ps' viewBox='0 0 64 64'><title>Example</title></svg>")), t));
            await server.InitializeAsync();
            var prefix = $"https://localhost:{server.Port}/";

            try {
                var record = $"v=BIMI1; l={prefix}logo.svg";
                var answers = new List<DnsAnswer> { new DnsAnswer { DataRaw = record, Type = DnsRecordType.TXT } };
                var analysis = CreateBimiAnalysisIgnoreSsl();
                await analysis.AnalyzeBimiRecords(answers, new InternalLogger());

                Assert.True(analysis.BimiRecordExists);
                Assert.True(analysis.StartsCorrectly);
                Assert.Equal($"{prefix}logo.svg", analysis.Location);
                Assert.True(analysis.LocationUsesHttps);
                Assert.True(analysis.SvgFetched);
                Assert.True(analysis.SvgValid);
                Assert.True(analysis.DimensionsValid);
                Assert.True(analysis.ViewBoxValid);
                Assert.True(analysis.SvgSizeValid);
            } finally {
                await server.DisposeAsync();
            }
        }

        [Fact]
        public async Task ParseBimiRecordHttp() {
            var record = "v=BIMI1; l=http://upload.wikimedia.org/wikipedia/commons/a/a7/React-icon.svg";
            var answers = new List<DnsAnswer> {
                new DnsAnswer {
                    DataRaw = record,
                    Type = DnsRecordType.TXT
                }
            };
            var logger = new InternalLogger();
            var warnings = new List<LogEventArgs>();
            logger.OnWarningMessage += (_, e) => warnings.Add(e);
            var analysis = new BimiAnalysis();
            await analysis.AnalyzeBimiRecords(answers, logger);

            Assert.True(analysis.BimiRecordExists);
            Assert.True(analysis.StartsCorrectly);
            Assert.Equal("http://upload.wikimedia.org/wikipedia/commons/a/a7/React-icon.svg", analysis.Location);
            Assert.False(analysis.LocationUsesHttps);
            Assert.True(analysis.InvalidLocation);
            Assert.False(analysis.SvgFetched);
            Assert.Contains(warnings, w => w.FullMessage.Contains("Invalid BIMI indicator location"));
        }

        [Fact]
        public async Task InvalidSchemeMarksLocationInvalid() {
            var record = "v=BIMI1; l=ftp://example.com/logo.svg";
            var answers = new List<DnsAnswer> {
                new DnsAnswer {
                    DataRaw = record,
                    Type = DnsRecordType.TXT
                }
            };
            var analysis = CreateBimiAnalysisIgnoreSsl();
            await analysis.AnalyzeBimiRecords(answers, new InternalLogger());

            Assert.True(analysis.InvalidLocation);
            Assert.False(analysis.SvgFetched);
        }

        [Fact]
        public async Task UnreachableIndicatorSetsFailureReason() {
            var port = GetFreePort();
            var record = $"v=BIMI1; l=https://localhost:{port}/logo.svg";
            var answers = new List<DnsAnswer> {
                new DnsAnswer { DataRaw = record, Type = DnsRecordType.TXT }
            };
            var analysis = new BimiAnalysis();
            await analysis.AnalyzeBimiRecords(answers, new InternalLogger());

            Assert.False(string.IsNullOrEmpty(analysis.FailureReason));
            Assert.False(analysis.SvgFetched);
            PortHelper.ReleasePort(port);
        }

        [Fact]
        public async Task InvalidSvgFailsValidation() {
            using var cert = CreateSelfSigned();
            var server = new TcpListenerFixture((l, t) => RunServer(l, cert, _ => ("image/svg+xml", Encoding.UTF8.GetBytes("<html></html>")), t));
            await server.InitializeAsync();
            var prefix = $"https://localhost:{server.Port}/";

            try {
                var record = $"v=BIMI1; l={prefix}logo.svg";
                var answers = new List<DnsAnswer> {
                    new DnsAnswer { DataRaw = record, Type = DnsRecordType.TXT }
                };
                var analysis = CreateBimiAnalysisIgnoreSsl();
                await analysis.AnalyzeBimiRecords(answers, new InternalLogger());

                Assert.True(analysis.SvgFetched);
                Assert.False(analysis.SvgValid);
                Assert.Equal("Root element is not 'svg'", analysis.SvgInvalidReason);
            } finally {
                await server.DisposeAsync();
            }
        }

        [Fact]
        public async Task IndicatorWithWrongMimeTypeIsRejected() {
            using var cert = CreateSelfSigned();
            var png = Convert.FromBase64String("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR4nGNgYAAAAAMAAWgmWQ0AAAAASUVORK5CYII=");
            var server = new TcpListenerFixture((l, t) => RunServer(l, cert, _ => ("image/png", png), t));
            await server.InitializeAsync();
            var prefix = $"https://localhost:{server.Port}/";

            try {
                var record = $"v=BIMI1; l={prefix}logo.svg";
                var answers = new List<DnsAnswer> { new DnsAnswer { DataRaw = record, Type = DnsRecordType.TXT } };
                var analysis = CreateBimiAnalysisIgnoreSsl();
                await analysis.AnalyzeBimiRecords(answers, new InternalLogger());

                Assert.False(analysis.SvgFetched);
                Assert.False(string.IsNullOrEmpty(analysis.FailureReason));
            } finally {
                await server.DisposeAsync();
            }
        }

        [Fact]
        public async Task MalformedSvgFailsValidation() {
            using var cert = CreateSelfSigned();
            var server = new TcpListenerFixture((l, t) => RunServer(l, cert, _ => ("image/svg+xml", Encoding.UTF8.GetBytes("<!DOCTYPE svg PUBLIC '-//W3C//DTD SVG 1.1//EN' 'http://www.w3.org/Graphics/SVG/1.1/DTD/svg11.dtd'><svg></svg>")), t));
            await server.InitializeAsync();
            var prefix = $"https://localhost:{server.Port}/";

            try {
                var record = $"v=BIMI1; l={prefix}logo.svg";
                var answers = new List<DnsAnswer> {
                    new DnsAnswer { DataRaw = record, Type = DnsRecordType.TXT }
                };
                var analysis = CreateBimiAnalysisIgnoreSsl();
                await analysis.AnalyzeBimiRecords(answers, new InternalLogger());

                Assert.True(analysis.SvgFetched);
                Assert.False(analysis.SvgValid);
                Assert.Equal("Malformed SVG", analysis.SvgInvalidReason);
            } finally {
                await server.DisposeAsync();
            }
        }

        [Fact]
        public async Task SvgThatIsNotSquareProducesWarning() {
            using var cert = CreateSelfSigned();
            var server = new TcpListenerFixture((l, t) => RunServer(l, cert, _ => ("image/svg+xml", Encoding.UTF8.GetBytes("<svg viewBox='0 0 64 32'></svg>")), t));
            await server.InitializeAsync();
            var prefix = $"https://localhost:{server.Port}/";

            try {
                var record = $"v=BIMI1; l={prefix}logo.svg";
                var answers = new List<DnsAnswer> { new DnsAnswer { DataRaw = record, Type = DnsRecordType.TXT } };
                var logger = new InternalLogger();
                var warnings = new List<LogEventArgs>();
                logger.OnWarningMessage += (_, e) => warnings.Add(e);
                var analysis = CreateBimiAnalysisIgnoreSsl();
                await analysis.AnalyzeBimiRecords(answers, logger);

                Assert.True(analysis.SvgFetched);
                Assert.False(analysis.ViewBoxValid);
                Assert.Contains(warnings, w => w.FullMessage.Contains("viewBox"));
            } finally {
                await server.DisposeAsync();
            }
        }

        [Fact]
        public async Task SvgLargerThan32KbInvalid() {
            using var cert = CreateSelfSigned();
            var big = "<svg width='64' height='64' viewBox='0 0 64 64'>" + new string('A', 33000) + "</svg>";
            var server = new TcpListenerFixture((l, t) => RunServer(l, cert, _ => ("image/svg+xml", Encoding.UTF8.GetBytes(big)), t));
            await server.InitializeAsync();
            var prefix = $"https://localhost:{server.Port}/";

            try {
                var record = $"v=BIMI1; l={prefix}logo.svg";
                var answers = new List<DnsAnswer> { new DnsAnswer { DataRaw = record, Type = DnsRecordType.TXT } };
                var logger = new InternalLogger();
                var warnings = new List<LogEventArgs>();
                logger.OnWarningMessage += (_, e) => warnings.Add(e);
                var analysis = CreateBimiAnalysisIgnoreSsl();
                await analysis.AnalyzeBimiRecords(answers, logger);

                Assert.True(analysis.SvgFetched);
                Assert.False(analysis.SvgSizeValid);
                Assert.False(analysis.SvgValid);
                Assert.Contains("32 KB", analysis.SvgInvalidReason);
                Assert.Contains(warnings, w => w.FullMessage.Contains("exceeds"));
            } finally {
                await server.DisposeAsync();
            }
        }

        [Fact]
        public async Task OrdinaryCertificateIsNoMarkCertificate() {
            using var cert = CreateSelfSigned();
            var server = new TcpListenerFixture((l, t) => RunServer(l, cert, path => path.EndsWith(".svg")
                ? ("image/svg+xml", Encoding.UTF8.GetBytes("<svg xmlns='http://www.w3.org/2000/svg' version='1.2' baseProfile='tiny-ps' viewBox='0 0 64 64'><title>Example</title></svg>"))
                : ("application/pkix-cert", cert.Export(X509ContentType.Cert)), t));
            await server.InitializeAsync();
            var prefix = $"https://localhost:{server.Port}/";

            try {
                var record = $"v=BIMI1; l={prefix}logo.svg; a={prefix}vmc.cer";
                var answers = new List<DnsAnswer> { new DnsAnswer { DataRaw = record, Type = DnsRecordType.TXT } };
                var analysis = CreateBimiAnalysisIgnoreSsl();
                await analysis.AnalyzeBimiRecords(answers, new InternalLogger());

                Assert.True(analysis.SvgValid);
                Assert.False(analysis.ValidVmc);
                Assert.Contains("it is not a mark certificate", analysis.VmcProblems);
                Assert.False(analysis.VmcSignedByKnownRoot);
            } finally {
                await server.DisposeAsync();
            }
        }

        [Fact]
        public async Task VmcWithLogoMetadata() {
            using var cert = CreateVmc();
            var server = new TcpListenerFixture((l, t) => RunServer(l, cert, path => path.EndsWith(".svg")
                ? ("image/svg+xml", Encoding.UTF8.GetBytes("<svg></svg>"))
                : ("application/pkix-cert", cert.Export(X509ContentType.Cert)), t));
            await server.InitializeAsync();
            var prefix = $"https://localhost:{server.Port}/";

            try {
                var record = $"v=BIMI1; l={prefix}logo.svg; a={prefix}vmc.cer";
                var answers = new List<DnsAnswer> { new DnsAnswer { DataRaw = record, Type = DnsRecordType.TXT } };
                var analysis = CreateBimiAnalysisIgnoreSsl();
                await analysis.AnalyzeBimiRecords(answers, new InternalLogger());

                Assert.True(analysis.VmcContainsLogo);
                Assert.True(analysis.ValidVmc);
            } finally {
                await server.DisposeAsync();
            }
        }

        [Fact]
        public async Task VmcFromFileServedOverHttp() {
            using var vmc = CreateVmc();
            var vmcPem = Convert.ToBase64String(vmc.Export(X509ContentType.Cert), Base64FormattingOptions.InsertLineBreaks);
            var vmcBytes = Encoding.ASCII.GetBytes($"-----BEGIN CERTIFICATE-----\r\n{vmcPem}\r\n-----END CERTIFICATE-----\r\n");
            using var cert = CreateSelfSigned();
            var server = new TcpListenerFixture((l, t) => RunServer(l, cert, path =>
                path.EndsWith(".svg")
                    ? ("image/svg+xml", Encoding.UTF8.GetBytes("<svg></svg>"))
                    : ("application/pkix-cert", vmcBytes), t));
            await server.InitializeAsync();
            var prefix = $"https://localhost:{server.Port}/";

            try {
                var record = $"v=BIMI1; l={prefix}logo.svg; a={prefix}vmc.cer";
                var answers = new List<DnsAnswer> { new DnsAnswer { DataRaw = record, Type = DnsRecordType.TXT } };
                var analysis = CreateBimiAnalysisIgnoreSsl();
                await analysis.AnalyzeBimiRecords(answers, new InternalLogger());

                Assert.True(analysis.ValidVmc);
                Assert.True(analysis.VmcContainsLogo);
            } finally {
                await server.DisposeAsync();
            }
        }

        [Fact]
        public async Task RedirectIsFollowedWhenDownloadingSvg() {
            var mock = new MockHttpMessageHandler();
            mock.When("https://example.com/logo.svg").Respond(_ => {
                var resp = new HttpResponseMessage(HttpStatusCode.Moved);
                resp.Headers.Location = new Uri("https://example.com/logo2.svg");
                return resp;
            });
            mock.When("https://example.com/logo2.svg")
                .Respond("image/svg+xml", "<svg xmlns='http://www.w3.org/2000/svg' version='1.2' baseProfile='tiny-ps' viewBox='0 0 64 64'><title>Example</title></svg>");

            var answers = new List<DnsAnswer> {
                new DnsAnswer {
                    DataRaw = "v=BIMI1; l=https://example.com/logo.svg",
                    Type = DnsRecordType.TXT
                }
            };

            var analysis = new BimiAnalysis {
                HttpHandlerFactory = () => new RedirectMockHandler(mock)
            };
            await analysis.AnalyzeBimiRecords(answers, new InternalLogger());

            Assert.True(analysis.SvgFetched);
            Assert.True(analysis.SvgValid);
        }

        [Theory]
        [InlineData("version='1.2' baseProfile='tiny-ps' width='400px' height='400px'", "<title>Example</title>", null)]
        [InlineData("version='1.2' baseProfile='tiny-ps' viewBox='0 0 100 100' zoomAndPan='disable'", "<title>Example</title><path focusable='false'/>", null)]
        [InlineData("version='1.2' baseProfile='tiny-ps' viewBox='0 0 100 100' zoomAndPan='magnify'", "<title>Example</title>", "zoomAndPan must be")]
        [InlineData("version='1.1' baseProfile='tiny-ps' viewBox='0 0 100 100'", "<title>Example</title>", "version")]
        [InlineData("version='1.2' viewBox='0 0 100 100'", "<title>Example</title>", "baseProfile")]
        [InlineData("version='1.2' baseProfile='tiny-ps' viewBox='0 0 100 100'", "<title> </title>", "title")]
        [InlineData("version='1.2' baseProfile='tiny-ps' viewBox='0 0 100 100' x='0'", "<title>Example</title>", "x and y")]
        [InlineData("version='1.2' baseProfile='tiny-ps' viewBox='0 0 100 100'", "<title>Example</title><g><script/></g>", "not allowed: script")]
        [InlineData("version='1.2' baseProfile='tiny-ps' viewBox='0 0 100 100'", "<title>Example</title><use href='https://example.net/a.svg'/>", "outside the file")]
        [InlineData("version='1.2' baseProfile='tiny-ps' viewBox='0 0 100 100'", "<title/><title>Example</title>", "exactly one title")]
        [InlineData("version='1.2' baseProfile='tiny-ps' viewBox='0 0 100 100' onload='alert(1)'", "<title>Example</title>", "onload")]
        [InlineData("version='1.2' baseProfile='tiny-ps' viewBox='0 0 100 100'", "<title>Example</title><path fill='url(https://example.net/a.svg#b)'/>", "outside the file")]
        [InlineData("version='1.2' baseProfile='tiny-ps' viewBox='0 0 100 100'", "<title>Example</title><style>@import 'a.css';</style>", "outside the file")]
        [InlineData("version='1.2' baseProfile='tiny-ps' viewBox='-50 -50 100 100'", "<title>Example</title><use href='#shape'/><path style='fill: url( \"#brand\" )'/>", null)]
        public async Task LogoHasToFollowTheTinyPsProfile(string attributes, string content, string? problem) {
            var mock = new MockHttpMessageHandler();
            mock.When("https://example.com/logo.svg").Respond("image/svg+xml", $"<svg xmlns='http://www.w3.org/2000/svg' {attributes}>{content}</svg>");
            var answers = new List<DnsAnswer> { new DnsAnswer { DataRaw = "v=BIMI1; l=https://example.com/logo.svg", Type = DnsRecordType.TXT } };
            var analysis = new BimiAnalysis { HttpHandlerFactory = () => mock };

            await analysis.AnalyzeBimiRecords(answers, new InternalLogger());

            Assert.True(analysis.SvgAttributesPresent && analysis.DimensionsValid && analysis.ViewBoxValid);
            Assert.Equal(problem == null, analysis.SvgValid);
            if (problem == null) {
                Assert.Empty(analysis.SvgProfileProblems);
            } else {
                Assert.Contains(problem, Assert.Single(analysis.SvgProfileProblems));
            }
        }

        [Fact]
        public void LongRunsOfSpacesInALogoAreCheckedQuickly() {
            string svg = $"<svg xmlns='http://www.w3.org/2000/svg' version='1.2' baseProfile='tiny-ps'><title>Example</title><path fill='url({new string(' ', 500_000)}#brand)'/></svg>";

            Assert.Empty(BimiSvgProfile.FindProblems(System.Xml.Linq.XDocument.Parse(svg)));
        }

        [Theory]
        [InlineData("width='100%' height='100%' viewBox='0 0 64 64'", true, true)]
        [InlineData("width='0' height='64' viewBox='0 0 64 64'", false, true)]
        [InlineData("width='wide' height='wide' viewBox='0 0 64 64'", false, true)]
        [InlineData("width='0.1' height='0.109' viewBox='0 0 64 64'", false, true)]
        [InlineData("width='1in' height='2in' viewBox='0 0 64 64'", false, true)]
        [InlineData("width='1in' height='2.54cm'", true, true)]
        [InlineData("width='2em' height='2em' viewBox='0 0 64 64'", true, true)]
        [InlineData("viewBox='a b 100 100'", true, false)]
        [InlineData("viewBox='0 0 100px 100px'", true, false)]
        public async Task LogoShapeHasToBeReadable(string attributes, bool dimensions, bool viewBox) {
            var mock = new MockHttpMessageHandler();
            mock.When("https://example.com/logo.svg").Respond("image/svg+xml", $"<svg {attributes}></svg>");
            var analysis = new BimiAnalysis { HttpHandlerFactory = () => mock };

            await analysis.AnalyzeBimiRecords(new[] { new DnsAnswer { DataRaw = "v=BIMI1; l=https://example.com/logo.svg", Type = DnsRecordType.TXT } }, new InternalLogger());

            Assert.Equal((dimensions, viewBox), (analysis.DimensionsValid, analysis.ViewBoxValid));
        }

        [Fact]
        public async Task SvgMissingAttributesReported() {
            var svg = File.ReadAllText(Path.Combine("Data", "bimi-missing-attrs.svg"));
            var mock = new MockHttpMessageHandler();
            mock.When("https://example.com/logo.svg").Respond("image/svg+xml", svg);

            var answers = new List<DnsAnswer> {
                new DnsAnswer {
                    DataRaw = "v=BIMI1; l=https://example.com/logo.svg",
                    Type = DnsRecordType.TXT
                }
            };

            var analysis = new BimiAnalysis { HttpHandlerFactory = () => mock };
            await analysis.AnalyzeBimiRecords(answers, new InternalLogger());

            Assert.True(analysis.SvgFetched);
            Assert.False(analysis.SvgAttributesPresent);
        }

        [Theory]
        [InlineData("https://example.com/logo.svg", false, false)]
        [InlineData("https://example.com/logo.svg", false, true)]
        [InlineData("https://example.com/logo.svgz", true, false)]
        public async Task OversizedIndicatorIsNotLoaded(string url, bool compressed, bool buffered) {
            byte[] body = Encoding.ASCII.GetBytes("<svg>" + new string(' ', 2 * 1024 * 1024) + "</svg>");
            if (compressed) {
                using var output = new MemoryStream();
                using (var gzip = new System.IO.Compression.GZipStream(output, System.IO.Compression.CompressionMode.Compress)) {
                    gzip.Write(body, 0, body.Length);
                }
                body = output.ToArray();
            }
            var analysis = new BimiAnalysis {
                HttpHandlerFactory = () => new HttpStubMessageHandler((_, _) => {
                    var content = new ByteArrayContent(body);
                    content.Headers.ContentType = new System.Net.Http.Headers.MediaTypeHeaderValue("image/svg+xml");
                    if (buffered) {
                        content.LoadIntoBufferAsync().GetAwaiter().GetResult();
                    }
                    return new HttpResponseMessage { Content = content };
                })
            };
            await analysis.AnalyzeBimiRecords(new[] {
                new DnsAnswer { DataRaw = "v=BIMI1; l=" + url, Type = DnsRecordType.TXT }
            }, new InternalLogger());

            Assert.False(analysis.SvgFetched);
        }

        [Fact]
        public async Task SkipDownloadOptionPreventsRetrieval() {
            var svg = File.ReadAllText(Path.Combine("Data", "bimi-valid.svg"));
            var mock = new MockHttpMessageHandler();
            mock.When("https://example.com/logo.svg").Respond("image/svg+xml", svg);

            var answers = new List<DnsAnswer> {
                new DnsAnswer {
                    DataRaw = "v=BIMI1; l=https://example.com/logo.svg",
                    Type = DnsRecordType.TXT
                }
            };

            var analysis = new BimiAnalysis { HttpHandlerFactory = () => mock, SkipIndicatorDownload = true };
            await analysis.AnalyzeBimiRecords(answers, new InternalLogger());

            Assert.False(analysis.SvgFetched);
        }

        private static BimiAnalysis CreateBimiAnalysisIgnoreSsl() {
            return new BimiAnalysis {
                HttpHandlerFactory = () => new HttpClientHandler {
                    ServerCertificateCustomValidationCallback = (_, _, _, _) => true
                }
            };
        }

        private sealed class RedirectMockHandler : DelegatingHandler {
            public RedirectMockHandler(HttpMessageHandler inner)
                : base(inner) { }

            protected override async Task<HttpResponseMessage> SendAsync(
                HttpRequestMessage request,
                CancellationToken cancellationToken) {
                var response = await base.SendAsync(request, cancellationToken);
                if ((int)response.StatusCode >= 300 && (int)response.StatusCode < 400
                    && response.Headers.Location != null) {
                    var follow = new HttpRequestMessage(request.Method, response.Headers.Location);
                    foreach (var header in request.Headers) {
                        follow.Headers.TryAddWithoutValidation(header.Key, header.Value);
                    }
                    response = await base.SendAsync(follow, cancellationToken);
                }
                return response;
            }
        }

        [Fact]
        public void ParseHeaderExtractsFields() {
            var analysis = new BimiAnalysis();
            var logger = new InternalLogger();

            analysis.ParseBimiHeader(
                "v=BIMI1; l=https://example.com/logo.svg; a=https://example.com/vmc.cer",
                logger);

            Assert.True(analysis.StartsCorrectly);
            Assert.Equal("https://example.com/logo.svg", analysis.Location);
            Assert.Equal("https://example.com/vmc.cer", analysis.Authority);
            Assert.True(analysis.LocationUsesHttps);
            Assert.True(analysis.AuthorityUsesHttps);
            Assert.False(analysis.InvalidLocation);
        }

        [Fact]
        public void ParseHeaderMarksInvalidLocation() {
            var analysis = new BimiAnalysis();
            var logger = new InternalLogger();

            analysis.ParseBimiHeader("v=BIMI1; l=http://example.com/logo.svg", logger);

            Assert.True(analysis.InvalidLocation);
            Assert.False(analysis.LocationUsesHttps);
        }

        private static X509Certificate2 CreateSelfSigned() {
            using var rsa = System.Security.Cryptography.RSA.Create(2048);
            var req = new System.Security.Cryptography.X509Certificates.CertificateRequest("CN=example", rsa, System.Security.Cryptography.HashAlgorithmName.SHA256, System.Security.Cryptography.RSASignaturePadding.Pkcs1);
            var cert = req.CreateSelfSigned(DateTimeOffset.Now.AddDays(-1), DateTimeOffset.Now.AddDays(30));
            return CertificateLoaderCompat.LoadPkcs12(cert.Export(X509ContentType.Pfx));
        }

        private static X509Certificate2 CreateVmc() {
            using var rsa = System.Security.Cryptography.RSA.Create(2048);
            var req = new System.Security.Cryptography.X509Certificates.CertificateRequest("CN=example", rsa, System.Security.Cryptography.HashAlgorithmName.SHA256, System.Security.Cryptography.RSASignaturePadding.Pkcs1);
            req.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new System.Security.Cryptography.OidCollection { new System.Security.Cryptography.Oid("1.3.6.1.5.5.7.3.31") }, false));
            var data = System.Text.Encoding.ASCII.GetBytes("image/svg+xml");
            req.CertificateExtensions.Add(new X509Extension("1.3.6.1.5.5.7.1.12", data, false));
            var cert = req.CreateSelfSigned(DateTimeOffset.Now.AddDays(-1), DateTimeOffset.Now.AddDays(30));
            return CertificateLoaderCompat.LoadPkcs12(cert.Export(X509ContentType.Pfx));
        }

        private static int GetFreePort() {
            return PortHelper.GetFreePort();
        }

        private static async Task RunServer(TcpListener listener, X509Certificate2 cert, Func<string, (string contentType, byte[] data)> response, CancellationToken token) {
            try {
                while (!token.IsCancellationRequested) {
                    var clientTask = listener.AcceptTcpClientAsync();
                    var completed = await Task.WhenAny(clientTask, Task.Delay(Timeout.Infinite, token));
                    if (completed != clientTask) {
                        try { await clientTask; } catch { }
                        break;
                    }

                    var client = await clientTask;
                    _ = Task.Run(async () => {
                        using var tcp = client;
                        using var ssl = new SslStream(tcp.GetStream());
                        await ssl.AuthenticateAsServerAsync(cert, false, SslProtocols.Tls12, false);
                        using var reader = new StreamReader(ssl);
                        using var writer = new StreamWriter(ssl) { AutoFlush = true, NewLine = "\r\n" };
                        var requestLine = await reader.ReadLineAsync();
                        if (requestLine == null) { return; }
                          string? line;
                          do { line = await reader.ReadLineAsync(); } while (!string.IsNullOrEmpty(line));
                        var path = requestLine.Split(' ')[1];
                        var resp = response(path);
                        await writer.WriteLineAsync("HTTP/1.1 200 OK");
                        await writer.WriteLineAsync($"Content-Type: {resp.contentType}");
                        await writer.WriteLineAsync($"Content-Length: {resp.data.Length}");
                        await writer.WriteLineAsync();
                        await ssl.WriteAsync(resp.data, 0, resp.data.Length, token);
                    }, token);
                }
            } catch {
                // ignore on shutdown
            }
        }

        [Fact]
        public async Task AliasAnswersAreNotPartOfTheRecord() {
            var analysis = new BimiAnalysis();
            await analysis.AnalyzeBimiRecords(new[] {
                new DnsAnswer { Type = DnsRecordType.CNAME, DataRaw = "bimi.provider.example." },
                new DnsAnswer { Type = DnsRecordType.TXT, DataRaw = "v=BIMI1; l=; a=" }
            }, new InternalLogger());

            Assert.Equal("v=BIMI1; l=; a=", analysis.BimiRecord);
            Assert.True(analysis.StartsCorrectly);
        }
    }
}
