using DnsClientX;
using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Threading;
using System.Threading.Tasks;

namespace DomainDetective.Tests;

public class TestAutodiscoverOutcome {
    private const string Domain = "example.test";

    [Fact]
    public async Task MissingRecordsAndSilentAddressesAreNoFinding() {
        Assert.Empty(await FindingsAsync(answers: false));
    }

    [Fact]
    public async Task AServiceThatAnswersNeedsNoOtherRecord() {
        Assert.DoesNotContain(await FindingsAsync(answers: true, (DnsRecordType.CNAME, "autodiscover." + Domain, "mail.example.test.")), finding => finding.Severity != AssessmentSeverity.Info);
    }

    [Theory]
    [InlineData(DnsRecordType.CNAME, "autodiscover.example.test", "mail.example.net.", "mail.example.net", AutodiscoverCodes.CheckFailed)]
    [InlineData(DnsRecordType.SRV, "_autodiscover._tcp.example.test", "0 0 443 mail.example.net.", "mail.example.net", AutodiscoverCodes.CheckFailed)]
    [InlineData(DnsRecordType.A, "autodiscover.example.test", "192.0.2.10", "autodiscover.example.test", AutodiscoverCodes.CheckFailed)]
    [InlineData(DnsRecordType.CNAME, "autodiscover.example.test", "autodiscover.outlook.com.", "Outlook", AutodiscoverCodes.Office365FlowFailed)]
    public async Task ARecordThatLeadsNowhereIsOneWarning(DnsRecordType type, string name, string data, string mentioned, string code) {
        Assessment finding = Assert.Single(await FindingsAsync(answers: false, (type, name, data)));

        Assert.Equal(AssessmentSeverity.Warning, finding.Severity);
        Assert.Equal(code, finding.Code);
        Assert.Contains(mentioned, finding.Message);
    }

    /// <summary>Microsoft 365 redirects over plain HTTP to a service that returns settings only after a sign-in.</summary>
    [Fact]
    public async Task AServiceThatAsksForASignInIsFound() {
        var analysis = new AutodiscoverHttpAnalysis { HttpHandlerFactory = () => new SignIn("autodiscover-s.outlook.com") };
        await analysis.Analyze(Domain, new InternalLogger());

        AutodiscoverEndpointResult found = analysis.Endpoints.Last();
        Assert.True(found.AuthenticationRequired);
        Assert.True(found.DiscoverySucceeded);
        Assert.Equal(AutodiscoverMethod.HttpRedirect, found.Method);
        Assert.Single(analysis.Assessments, finding => finding.Code == AutodiscoverCodes.EndpointDiscovered);
    }

    [Fact]
    public async Task AWebsiteWithAPasswordIsNoAutodiscoverService() {
        var analysis = new AutodiscoverHttpAnalysis { HttpHandlerFactory = () => new SignIn(Domain) };
        await analysis.Analyze(Domain, new InternalLogger());

        Assert.DoesNotContain(analysis.Endpoints, endpoint => endpoint.DiscoverySucceeded);
    }

    private sealed class SignIn : HttpMessageHandler {
        private readonly string _host;
        internal SignIn(string host) => _host = host;

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) {
            var uri = request.RequestUri!;
            var response = new HttpResponseMessage(uri.Host == _host && uri.AbsolutePath.EndsWith(".xml", StringComparison.Ordinal) ? HttpStatusCode.Unauthorized : HttpStatusCode.NotFound);
            if (uri.Scheme == Uri.UriSchemeHttp) {
                response.StatusCode = HttpStatusCode.Redirect;
                response.Headers.Location = new Uri($"https://{_host}/autodiscover/autodiscover.xml");
            }
            return Task.FromResult(response);
        }
    }

    /// <summary>Runs both parts of the check and returns everything that was logged or assessed.</summary>
    private static async Task<List<Assessment>> FindingsAsync(bool answers, params (DnsRecordType Type, string Name, string Data)[] records) {
        var logger = new InternalLogger();
        var errors = new List<string>();
        logger.OnErrorMessage += (_, args) => errors.Add(args.FullMessage);
        var dns = new AutodiscoverAnalysis {
            QueryDnsOverride = (name, type) => Task.FromResult(records.Where(record => record.Type == type && record.Name == name)
                .Select(record => new DnsAnswer { Name = record.Name, Type = record.Type, DataRaw = record.Data }).ToArray())
        };
        await dns.Analyze(Domain, new DnsConfiguration(), logger);
        var http = new AutodiscoverHttpAnalysis { SrvTarget = dns.SrvTarget, CnameTarget = dns.AutodiscoverTarget, HttpHandlerFactory = () => new Service(answers) };
        await http.Analyze(Domain, logger);
        await dns.AssessServiceAsync(http, new DnsConfiguration(), logger, CancellationToken.None);

        Assert.Empty(errors);
        Assert.All(http.Endpoints, endpoint => Assert.Equal(answers, endpoint.Error == null));
        return dns.Assessments.Concat(http.Assessments).ToList();
    }

    private sealed class Service : HttpMessageHandler {
        private readonly bool _answers;
        internal Service(bool answers) => _answers = answers;

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) => _answers
            ? Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(TestAutodiscoverAttemptBoundaries.RecognizedError) })
            : throw new OperationCanceledException();
    }
}
