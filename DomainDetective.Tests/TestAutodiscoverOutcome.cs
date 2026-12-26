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
        var analysis = new AutodiscoverHttpAnalysis { HttpHandlerFactory = () => new SignIn("autodiscover-s.outlook.com", exchange: true), MaxResponseBodyBytes = 10 };
        await analysis.Analyze(Domain, new InternalLogger());

        AutodiscoverEndpointResult found = analysis.Endpoints.Last();
        Assert.True(found.AuthenticationRequired);
        Assert.True(found.DiscoverySucceeded);
        Assert.Equal(AutodiscoverMethod.HttpRedirect, found.Method);
        Assert.Single(analysis.Assessments, finding => finding.Code == AutodiscoverCodes.EndpointDiscovered);
    }

    [Fact]
    public async Task ContentBelongsToTheReportedStatus() {
        var analysis = new AutodiscoverHttpAnalysis { HttpHandlerFactory = () => new PageThenSignIn() };
        await analysis.Analyze(Domain, new InternalLogger());

        AutodiscoverEndpointResult found = analysis.Endpoints.Last();
        Assert.True(found.AuthenticationRequired);
        Assert.False(found.ContentLooksHtml);
        Assert.Null(found.ContentSnippet);
    }

    private sealed class PageThenSignIn : HttpMessageHandler {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) {
            bool post = request.Method == HttpMethod.Post;
            var response = new HttpResponseMessage(post ? HttpStatusCode.Unauthorized : HttpStatusCode.OK) { Content = new StringContent(post ? string.Empty : "<html></html>") };
            if (post) response.Headers.Add("X-FEServer", "WA0P291CA0004");
            return Task.FromResult(response);
        }
    }

    /// <summary>A password on the whole website proves nothing, but it is an answer.</summary>
    [Theory]
    [InlineData(Domain, true)]
    [InlineData("autodiscover." + Domain, false)]
    public async Task ASignInWithoutExchangeIsNoAutodiscoverService(string host, bool warns) {
        var analysis = new AutodiscoverHttpAnalysis { HttpHandlerFactory = () => new SignIn(host, exchange: false) };
        await analysis.Analyze(Domain, new InternalLogger());
        var dns = new AutodiscoverAnalysis { QueryDnsOverride = (name, type) => Task.FromResult(type == DnsRecordType.A
            ? new[] { new DnsAnswer { Name = name, Type = type, DataRaw = "192.0.2.10" } } : Array.Empty<DnsAnswer>()) };
        await dns.Analyze(Domain, new DnsConfiguration(), new InternalLogger());
        await dns.AssessServiceAsync(analysis, new DnsConfiguration(), new InternalLogger(), CancellationToken.None);

        Assert.DoesNotContain(analysis.Endpoints, endpoint => endpoint.DiscoverySucceeded);
        Assert.Equal(warns, dns.Assessments.Any(finding => finding.Code == AutodiscoverCodes.CheckFailed));
    }

    /// <summary>A failed lookup is not a missing record, except for autoconfig, which Autodiscover does not use.</summary>
    [Theory]
    [InlineData("autodiscover.example.test", true)]
    [InlineData("autoconfig.example.test", false)]
    public async Task AFailedLookupIsReported(string failing, bool reported) {
        var config = new DnsConfiguration {
            QueryDnsResponseOverride = (name, type, _) => Task.FromResult(new DnsResponse { Status = name == failing ? DnsResponseCode.ServerFailure : DnsResponseCode.NXDomain, Answers = Array.Empty<DnsAnswer>() })
        };
        var dns = new AutodiscoverAnalysis();
        await dns.Analyze(Domain, config, new InternalLogger());
        Assert.Equal(failing, Assert.Single(dns.FailedLookups));
        var http = new AutodiscoverHttpAnalysis { HttpHandlerFactory = () => new Service(false) };
        await http.Analyze(Domain, new InternalLogger());
        await dns.AssessServiceAsync(http, config, new InternalLogger(), CancellationToken.None);

        Assert.Equal(reported ? new[] { AutodiscoverCodes.DnsLookupFailed } : Array.Empty<string>(), dns.Assessments.Select(finding => finding.Code));
    }

    private sealed class SignIn : HttpMessageHandler {
        private readonly string _host;
        private readonly bool _exchange;
        internal SignIn(string host, bool exchange) {
            _host = host;
            _exchange = exchange;
        }

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) {
            var uri = request.RequestUri!;
            var response = new HttpResponseMessage(uri.Host == _host && uri.AbsolutePath.EndsWith(".xml", StringComparison.Ordinal) ? HttpStatusCode.Unauthorized : HttpStatusCode.NotFound);
            if (response.StatusCode == HttpStatusCode.Unauthorized) response.Content = new StringContent("Sign in to continue");
            if (response.StatusCode == HttpStatusCode.Unauthorized && _exchange) response.Headers.Add("X-FEServer", "WA0P291CA0004");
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
