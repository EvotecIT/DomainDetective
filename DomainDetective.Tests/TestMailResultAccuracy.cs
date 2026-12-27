using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Threading.Tasks;
using DnsClientX;
using Xunit;

namespace DomainDetective.Tests;

public class TestMailResultAccuracy {
    // A mail server that greets in several lines and may answer EHLO with a bare "250".
    private static async Task WithServer(string greeting, string ehlo, Func<int, Task> check) {
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        int port = ((IPEndPoint)listener.LocalEndpoint).Port;
        Task server = Task.Run(async () => {
            using var client = await listener.AcceptTcpClientAsync();
            using var stream = client.GetStream();
            using var reader = new StreamReader(stream);
            using var writer = new StreamWriter(stream) { AutoFlush = true, NewLine = "\r\n" };
            await writer.WriteLineAsync(greeting);
            string? line;
            while ((line = await reader.ReadLineAsync()) != null) {
                if (line.StartsWith("QUIT", StringComparison.OrdinalIgnoreCase)) {
                    await writer.WriteLineAsync("221 bye");
                    return;
                }
                await writer.WriteLineAsync(ehlo);
            }
        });
        try {
            await check(port);
        } finally {
            listener.Stop();
            await server;
        }
    }

    private const string Greeting = "220-mail.example.com ESMTP\r\n220-No unsolicited mail\r\n220 ready";

    [Theory]
    [InlineData("250-mail.example.com\r\n250-STARTTLS\r\n250 OK")]
    [InlineData("250-mail.example.com\r\n250-STARTTLS\r\n250")]
    public Task StartTlsIsFoundAfterAGreetingOfSeveralLines(string ehlo) => WithServer(Greeting, ehlo, async port => {
        var analysis = new STARTTLSAnalysis();
        await analysis.AnalyzeServer("localhost", port, new InternalLogger());
        Assert.True(analysis.ServerResults[$"localhost:{port}"]);
    });

    [Fact]
    public Task AuthenticationMethodsAreReadAfterAGreetingOfSeveralLines() =>
        WithServer(Greeting, "250-mail.example.com\r\n250-AUTH PLAIN LOGIN\r\n250", async port => {
            var analysis = new SmtpAuthAnalysis();
            await analysis.AnalyzeServer("localhost", port, new InternalLogger());
            Assert.Contains("PLAIN", analysis.ServerMechanisms[$"localhost:{port}"]);
        });

    [Fact]
    public Task BannerCoversEveryLineOfTheGreeting() => WithServer(Greeting, "250 OK", async port => {
        var analysis = new SMTPBannerAnalysis();
        await analysis.AnalyzeServer("localhost", port, new InternalLogger());
        var result = analysis.ServerResults[$"localhost:{port}"];
        Assert.Equal("220 mail.example.com ESMTP No unsolicited mail ready", result.Banner);
        Assert.True(result.ValidFormat);
        Assert.True(result.ContainsDomain);
    });

    private static SpfAnalysis Spf(Func<string, DnsRecordType, DnsResponse> answer) => new() {
        DnsConfiguration = new DnsConfiguration { QueryDnsResponseOverride = (name, type, _) => Task.FromResult(answer(name, type)) }
    };

    private static DnsResponse Answer(string name, DnsRecordType type, params string[] data) => new() {
        Status = DnsResponseCode.NoError,
        Answers = data.Select(value => new DnsAnswer { Name = name, Type = type, DataRaw = value, TTL = 300 }).ToArray()
    };

    private static Task<SpfHostEvaluation> Evaluate(SpfAnalysis analysis, string ip = "192.0.2.1") =>
        analysis.EvaluateHostAsync("example.com", IPAddress.Parse(ip), "sender@example.com", "mail.example.com");

    [Fact]
    public async Task FirstTenPtrNamesDecideAnSpfPtrMechanism() {
        string[] names = new[] { "mail.example.com." }.Concat(Enumerable.Range(1, 11).Select(i => $"h{i}.example.net.")).ToArray();
        var analysis = Spf((name, type) => type switch {
            DnsRecordType.TXT => Answer(name, type, "v=spf1 ptr -all"),
            DnsRecordType.PTR => Answer(name, type, names),
            DnsRecordType.A when name.StartsWith("mail.", StringComparison.Ordinal) => Answer(name, type, "192.0.2.1"),
            _ => Answer(name, type)
        });
        Assert.Equal("pass", (await Evaluate(analysis)).Verdict, ignoreCase: true);
    }

    [Theory]
    [InlineData(DnsRecordType.PTR)]
    [InlineData(DnsRecordType.A)]
    public async Task FailedPtrLookupDoesNotMatchAndEvaluationContinues(DnsRecordType failing) {
        var analysis = Spf((name, type) => type == failing ? new DnsResponse { Status = DnsResponseCode.ServerFailure, Answers = Array.Empty<DnsAnswer>() }
            : type switch {
                DnsRecordType.TXT => Answer(name, type, "v=spf1 ptr -all"),
                DnsRecordType.PTR => Answer(name, type, "mail.example.com."),
                _ => Answer(name, type)
            });
        Assert.Equal("fail", (await Evaluate(analysis)).Verdict, ignoreCase: true);
    }

    [Fact]
    public async Task MappedIpv4AddressMatchesAnIpv4Range() {
        var analysis = Spf((name, type) => type == DnsRecordType.TXT ? Answer(name, type, "v=spf1 ip4:192.0.2.0/24 -all") : Answer(name, type));
        Assert.Equal("pass", (await Evaluate(analysis, "::ffff:192.0.2.1")).Verdict, ignoreCase: true);
    }

    [Theory]
    [InlineData("v=spf1 -all exp=explain.example.com", false)]
    [InlineData("v=spf1 -all ip4:192.0.2.1", true)]
    [InlineData("v=spf1 -all redirect=example.net", true)]
    [InlineData("v=spf1 ip4:192.0.2.1 -all", false)]
    public async Task OnlyIgnoredTermsAfterAllAreReported(string record, bool expected) {
        var analysis = Spf((name, type) => Answer(name, type));
        await analysis.AnalyzeSpfRecords(new[] { new DnsAnswer { DataRaw = record, Type = DnsRecordType.TXT } }, new InternalLogger());
        Assert.Equal(expected, analysis.ContainsCharactersAfterAll);
    }

    [Fact]
    public async Task IncludeWithAMacroIsNotLookedUpLiterally() {
        var asked = new List<string>();
        var analysis = Spf((name, type) => {
            lock (asked) asked.Add(name);
            return Answer(name, type);
        });
        await analysis.AnalyzeSpfRecords(new[] { new DnsAnswer { DataRaw = "v=spf1 include:%{i}._spf.example.com -all", Type = DnsRecordType.TXT } }, new InternalLogger());
        Assert.DoesNotContain(asked, name => name.Contains("%{"));
        Assert.Equal(1, analysis.DnsLookupsCount);
    }

    [Theory]
    [InlineData("31557600", true)]
    [InlineData("31557601", false)]
    [InlineData("-1", false)]
    [InlineData("+86400", false)]
    public void MaxAgeHasLimits(string value, bool valid) {
        var analysis = new MTASTSAnalysis();
        analysis.AnalyzePolicyText($"version: STSv1\nmode: enforce\nmx: mail.example.com\nmax_age: {value}");
        Assert.Equal(valid, analysis.PolicyValid);
    }

    [Fact]
    public void FirstOfARepeatedPolicyFieldCounts() {
        var analysis = new MTASTSAnalysis();
        analysis.AnalyzePolicyText("version: STSv1\nmode: enforce\nmode: none\nmx: mail.example.com\nmax_age: 86400");
        Assert.True(analysis.PolicyValid);
        Assert.Equal("enforce", analysis.Mode);
        Assert.DoesNotContain("No MTA-STS record", analysis.Advisory ?? string.Empty);
    }

    private sealed class NoPage : System.Net.Http.HttpMessageHandler {
        protected override Task<System.Net.Http.HttpResponseMessage> SendAsync(System.Net.Http.HttpRequestMessage request, System.Threading.CancellationToken cancellationToken) =>
            Task.FromResult(new System.Net.Http.HttpResponseMessage(HttpStatusCode.NotFound) { RequestMessage = request });
    }

    [Theory]
    [InlineData("20260101T000000", true)]
    [InlineData("2026-01-01", false)]
    [InlineData("123456789012345678901234567890123", false)]
    public async Task PolicyIdConsistsOfUpTo32LettersAndDigits(string id, bool valid) {
        var analysis = new MTASTSAnalysis {
            QueryDnsOverride = (_, _) => Task.FromResult(new[] { new DnsAnswer { DataRaw = $"v=STSv1; id={id}", Type = DnsRecordType.TXT } }),
            DnsConfiguration = new DnsConfiguration(),
            HttpHandlerFactory = () => new NoPage()
        };
        await analysis.AnalyzePolicy("example.invalid", new InternalLogger());
        Assert.Equal(valid, analysis.DnsRecordValid);
    }

    private static async Task<MXAnalysis> Mx(params string[] records) {
        var analysis = new MXAnalysis { DnsConfiguration = new DnsConfiguration { QueryDnsOverride = (_, _) => Task.FromResult(Array.Empty<DnsAnswer>()) } };
        await analysis.AnalyzeMxRecords(records.Select(value => new DnsAnswer { DataRaw = value, Type = DnsRecordType.MX }).ToList(), new InternalLogger());
        return analysis;
    }

    [Fact]
    public async Task OrderAndEqualPreferencesOfMxRecordsAreNotProblems() {
        var reversed = await Mx("20 mail2.example.com", "10 mail1.example.com");
        Assert.DoesNotContain(reversed.Assessments, item => item.Code == MxCodes.PrioritiesOutOfOrder);
        var equal = await Mx("10 mail1.example.com", "10 mail2.example.com");
        Assert.DoesNotContain(equal.Assessments, item => item.Code == MxCodes.NoBackupServers);
        var single = await Mx("10 mail1.example.com");
        Assert.Contains(single.Assessments, item => item.Code == MxCodes.NoBackupServers);
    }

    [Fact]
    public async Task NullMxIsAStatementAndNotAWarning() {
        var alone = await Mx("0 .");
        Assert.Equal(AssessmentSeverity.Info, Assert.Single(alone.Assessments, item => item.Code == MxCodes.NullMxPresent).Severity);
        var mixed = await Mx("0 .", "10 mail1.example.com");
        Assert.Equal(AssessmentSeverity.Warning, Assert.Single(mixed.Assessments, item => item.Code == MxCodes.NullMxPresent).Severity);
    }

    [Fact]
    public async Task UnansweredForwardLookupIsNotAMismatch() {
        var analysis = new ReverseDnsAnalysis {
            DnsConfiguration = new DnsConfiguration {
                QueryDnsResponseOverride = (name, type, _) => Task.FromResult(name switch {
                    "mail.example.com" when type == DnsRecordType.A => Answer(name, type, "192.0.2.1"),
                    "ptr.example.net" when type == DnsRecordType.A => new DnsResponse { Status = DnsResponseCode.ServerFailure, Answers = Array.Empty<DnsAnswer>() },
                    _ when type == DnsRecordType.PTR => Answer(name, type, "ptr.example.net."),
                    _ => Answer(name, type)
                })
            }
        };
        await analysis.AnalyzeHosts(new[] { "mail.example.com" }, new InternalLogger());
        var result = Assert.Single(analysis.Results);
        Assert.False(result.FcrDnsValid);
        Assert.True(result.ForwardLookupFailed);
        Assert.DoesNotContain(analysis.Assessments, item => item.Code == ReverseDnsCodes.ForwardMismatch);
        Assert.Contains(analysis.Assessments, item => item.Code == ReverseDnsCodes.ForwardLookupFailed);
    }

    [Theory]
    [InlineData("2001:db8::1", true)]
    [InlineData("fd42::1", false)]
    [InlineData("fe80::1", false)]
    public void OnlyAPublicAddressCountsAsAnIpv6Connection(string address, bool expected)
        => Assert.Equal(expected, DomainDetective.Helpers.Ipv6Route.IsPublic(IPAddress.Parse(address)));

    [Theory]
    [InlineData("3 1 1", true)]
    [InlineData("2 0 1", true)]
    [InlineData("2 1 1", true)]
    [InlineData("2 1 2", false)]
    [InlineData("3 0 1", false)]
    public async Task RecommendedTlsaFormsAreAccepted(string form, bool recommended) {
        var analysis = new DANEAnalysis();
        // Zone files often split the data into groups.
        int half = form.EndsWith("2", StringComparison.Ordinal) ? 64 : 32;
        string data = form + " " + new string('A', half) + " " + new string('B', half);
        await analysis.AnalyzeDANERecords(new[] { new DnsAnswer { Name = "_25._tcp.mail.example.com", DataRaw = data, Type = DnsRecordType.TLSA } }, new InternalLogger());
        var record = Assert.Single(analysis.AnalysisResults);
        Assert.True(record.ValidDANERecord);
        Assert.Equal(recommended, record.IsValidChoiceForSmtp);
    }

    [Fact]
    public async Task SubdomainUsesTheBimiRecordOfItsOrganizationalDomain() {
        var health = new DomainHealthCheck();
        health.DnsConfiguration.QueryDnsOverride = (name, type) => Task.FromResult(
            type == DnsRecordType.TXT && name == "default._bimi.example.com"
                ? new[] { new DnsAnswer { Name = name, Type = type, DataRaw = "v=BIMI1; l=; a=;" } }
                : Array.Empty<DnsAnswer>());
        await health.VerifyBIMI("news.example.com");
        Assert.True(health.BimiAnalysis.BimiRecordExists);
        Assert.Equal("example.com", health.BimiAnalysis.RecordDomain);
    }

    [Theory]
    [InlineData("none", false)]
    [InlineData("fail", true)]
    public void MissingDmarcPolicyIsNotAFailedMessage(string result, bool failed) {
        var analysis = new MessageHeaderAnalysis();
        analysis.Parse($"From: Sender <sender@example.com>\r\nTo: user@example.net\r\nAuthentication-Results: mx.example.net; dmarc={result} header.from=example.com\r\n\r\n");
        Assert.Equal(failed, analysis.DmarcFailed);
    }

    [Fact]
    public Task AReplyWithoutAnEndIsNotTakenAsAnAnswer() =>
        WithServer(Greeting, string.Join("\r\n", Enumerable.Repeat("250-more", 200)) + "\r\n250 OK", async port => {
            var analysis = new SmtpRecipientAcceptanceAnalysis();
            await analysis.AnalyzeServers(new[] { "localhost" }, port, "test@example.com", new InternalLogger());
            Assert.False(Assert.Single(analysis.ServerResults).Value.Accepted);
        });

    [Fact]
    public Task GreetingLimitAppliesToEachLine() =>
        WithServer("220-mail.example.com ESMTP\r\n220-" + new string('a', 300) + "\r\n220 " + new string('b', 300), "250 OK", async port => {
            var analysis = new SMTPBannerAnalysis();
            await analysis.AnalyzeServer("localhost", port, new InternalLogger());
            var result = Assert.Single(analysis.ServerResults).Value;
            Assert.False(result.Truncated);
            Assert.EndsWith("b", result.Banner);
            Assert.True(result.Banner!.Length > 600);
        });

    [Fact]
    public async Task NullMxNextToMailServersIsNotReportedAsAcceptingNoMail() {
        const string noMail = "The domain states that it accepts no mail.";
        Assert.Contains(noMail, DomainDetective.Narratives.MxNarrative.Build(await Mx("0 .")).Highlights);
        var mixed = DomainDetective.Narratives.MxNarrative.Build(await Mx("0 .", "10 mail.example.com"));
        Assert.DoesNotContain(noMail, mixed.Highlights);
        Assert.Contains(mixed.Details, text => text.Contains("null MX"));
        Assert.Contains("Only a single MX host detected.", mixed.Details);
    }

    [Fact]
    public void ServersNotAskedOverIpv6AreNoGoodNews() =>
        Assert.False(RecommendationEngine.IsPositive(new Assessment { Severity = AssessmentSeverity.Info, Code = DnsHealthCodes.Ipv6NotUsed, Message = "x" }));
}
