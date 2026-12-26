using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Threading.Tasks;
using DnsClientX;
using DomainDetective.Reports;
using DomainDetective.Views;
using Xunit;

namespace DomainDetective.Tests;

public class TestHttpsRecords {
    // Published by a public ECH test site, with the public name cloudflare-ech.com.
    private const string Ech = "AEX+DQBBpQAgACB/RU5hAC5mXe3uOZtNY58Bc8UU1cd4QBxQzqirMlWZeQAEAAEAAQASY2xvdWRmbGFyZS1lY2guY29tAAA=";

    [Fact]
    public async Task ACorrectRecordPassesAndShowsEch() {
        DomainHealthCheck health = Create(new() {
            ["example.com HTTPS"] = new[] { $"1 . alpn=\"h3,h2\" ipv4hint=104.16.1.1 ech={Ech}" },
            ["example.com A"] = new[] { "104.16.1.1", "104.16.2.2" }
        });
        await health.VerifyHttpsRecordsAsync("example.com");

        HttpsServiceRecord record = Assert.Single(health.HttpsRecordsAnalysis.Records);
        Assert.Equal(("example.com", "104.16.1.1", true, true), (record.Target, record.CheckedAddress, record.Http2Negotiated, record.EchPublicNameTrusted));
        EchConfig ech = Assert.Single(record.EchConfigs);
        Assert.Equal(("cloudflare-ech.com", "X25519", true), (ech.PublicName, ech.KeyMechanism, ech.Usable));
        Assert.DoesNotContain(health.HttpsRecordsAnalysis.Assessments, static item => item.Severity != AssessmentSeverity.Info);

        CheckAssessment check = Assert.Single(Assert.Single(DomainAssessmentBuilder.Build(Converters.ConvertChecks(health, new[] { HealthCheckType.HTTPSRECORDS })).Domains).Checks);
        Assert.Equal(CheckOutcome.Pass, check.Outcome);
        Assert.Equal(new[] { "example.com", "1", "example.com", "h3, h2", "", "Yes", "cloudflare-ech.com", "Yes" },
            Assert.Single(check.Evidence, static evidence => evidence.Title == "HTTPS records").Rows.Single());
    }

    [Theory]
    [InlineData("1 . no-default-alpn", "HTTPSRECORDS.Malformed", AssessmentSeverity.Error)]
    [InlineData("1 . alpn=h3 ipv4hint=104.16.9.9", "HTTPSRECORDS.Hint.Mismatch", AssessmentSeverity.Warning)]
    [InlineData("1 . alpn=h3 ipv4hint=10.0.0.1,104.16.1.1", "HTTPSRECORDS.Hint.NotPublic", AssessmentSeverity.Warning)]
    [InlineData("1 gone.example.net. alpn=h2", "HTTPSRECORDS.Target.Unresolved", AssessmentSeverity.Error)]
    [InlineData("0 gone.example.net.", "HTTPSRECORDS.Target.Unresolved", AssessmentSeverity.Error)]
    [InlineData("1 . ech=AAAA", "HTTPSRECORDS.Ech.Malformed", AssessmentSeverity.Error)]
    [InlineData("1 . ech=ACb+DQAipQAgAAEHAAQAAQABABJjbG91ZGZsYXJlLWVjaC5jb20AAA==", "HTTPSRECORDS.Ech.Malformed", AssessmentSeverity.Error)]
    [InlineData("1 . ech=AAj+CAAEAAAAAA==", "HTTPSRECORDS.Ech.Unusable", AssessmentSeverity.Warning)]
    [InlineData("1 . ech=AEX+DQBBpQAgACB/RU5hAC5mXe3uOZtNY58Bc8UU1cd4QBxQzqirMlWZeQAEAGMAYwASY2xvdWRmbGFyZS1lY2guY29tAAA=", "HTTPSRECORDS.Ech.Unusable", AssessmentSeverity.Warning)]
    [InlineData("0 example.com.", "HTTPSRECORDS.Alias.Conflict", AssessmentSeverity.Error)]
    [InlineData("1 . alpn=h3 port=8443", "HTTPSRECORDS.Endpoint.Refused", AssessmentSeverity.Error)]
    public async Task AWrongRecordIsReported(string value, string code, AssessmentSeverity severity) {
        DomainHealthCheck health = Create(new() { ["example.com HTTPS"] = new[] { value }, ["example.com A"] = new[] { "104.16.1.1" } });
        await health.VerifyHttpsRecordsAsync("example.com");
        Assessment finding = Assert.Single(health.HttpsRecordsAnalysis.Assessments, static item => item.Severity != AssessmentSeverity.Info);
        Assert.Equal((code, severity), (finding.Code, finding.Severity));
    }

    [Fact]
    public async Task AServerThatDoesNotKeepThePromiseIsReported() {
        DomainHealthCheck health = Create(new() { ["example.com HTTPS"] = new[] { $"1 . alpn=h2 ech={Ech}" }, ["example.com A"] = new[] { "104.16.1.1" } });
        health.HttpsRecordsAnalysis.QuicOverride = static (_, _) => Task.FromResult(HttpsRecordProbeResult.Confirmed);
        health.HttpsRecordsAnalysis.Http2Override = static (_, _, _) => Task.FromResult(HttpsRecordProbeResult.Denied);
        health.HttpsRecordsAnalysis.CertificateOverride = static (_, _, name) => Task.FromResult(name == "cloudflare-ech.com" ? HttpsRecordProbeResult.Denied : HttpsRecordProbeResult.Confirmed);
        await health.VerifyHttpsRecordsAsync("example.com");
        Assert.Equal(new[] { "HTTPSRECORDS.Http2.NotNegotiated", "HTTPSRECORDS.Ech.PublicNameUntrusted" }, health.HttpsRecordsAnalysis.Assessments.Select(static item => item.Code));
    }

    [Fact]
    public async Task AliasesAreFollowedToTheServiceRecord() {
        DomainHealthCheck health = Create(new() {
            ["example.com HTTPS"] = new[] { "0 a.example.net." }, ["a.example.net HTTPS"] = new[] { "0 b.example.net." },
            ["b.example.net HTTPS"] = new[] { "1 . alpn=h2 port=8443" }, ["b.example.net A"] = new[] { "104.16.1.1" }
        });
        await health.VerifyHttpsRecordsAsync("example.com");
        Assert.Equal(new[] { "a.example.net", "b.example.net", "b.example.net" }, health.HttpsRecordsAnalysis.Records.Select(static record => record.Target));
        Assert.Equal("HTTPSRECORDS.Endpoint.Refused", Assert.Single(health.HttpsRecordsAnalysis.Assessments).Code);
    }

    [Fact]
    public async Task ATargetWithoutAPublicAddressIsNotReportedAsCorrect() {
        DomainHealthCheck health = Create(new() { ["example.com HTTPS"] = new[] { "1 . alpn=h2" }, ["example.com A"] = new[] { "10.0.0.1" } });
        await health.VerifyHttpsRecordsAsync("example.com");
        Assert.Equal("HTTPSRECORDS.ProbeFailed", Assert.Single(health.HttpsRecordsAnalysis.Assessments).Code);
    }

    [Fact]
    public async Task RecordsNextToAnAliasAreNotChecked() {
        DomainHealthCheck health = Create(new() {
            ["example.com HTTPS"] = new[] { "0 a.example.net.", "1 gone.example.net. alpn=h2" }, ["a.example.net HTTPS"] = new[] { "1 . alpn=h2" }, ["a.example.net A"] = new[] { "104.16.1.1" }
        });
        await health.VerifyHttpsRecordsAsync("example.com");
        Assert.Equal("HTTPSRECORDS.Alias.Conflict", Assert.Single(health.HttpsRecordsAnalysis.Assessments).Code);
    }

    [Theory]
    [InlineData(4, null)]
    [InlineData(3, true)]
    public async Task EveryEchPublicNameHasToBeChecked(int names, bool? trusted) {
        DomainHealthCheck health = Create(new() { ["example.com HTTPS"] = new[] { "1 . ech=" + EchList(names) }, ["example.com A"] = new[] { "104.16.1.1" } });
        await health.VerifyHttpsRecordsAsync("example.com");
        Assert.Equal(trusted, Assert.Single(health.HttpsRecordsAnalysis.Records).EchPublicNameTrusted);
        Assert.Equal(trusted == null, health.HttpsRecordsAnalysis.Assessments.Any(static item => item.Code == "HTTPSRECORDS.ProbeFailed"));
    }

    [Fact]
    public async Task EchThatRequiresAnUnknownParameterIsNotUsable() {
        DomainHealthCheck health = Create(new() {
            ["example.com HTTPS"] = new[] { $"1 . mandatory=key777 ech={Ech} key777=x" }, ["example.com A"] = new[] { "10.0.0.1" }
        });
        await health.VerifyHttpsRecordsAsync("example.com");
        HttpsRecordsInfo info = Converters.Convert(health.HttpsRecordsAnalysis);
        Assert.Equal((true, false), (info.EchPublished, info.EchUsable));
        Assert.Equal(new[] { "HTTPSRECORDS.Malformed" }, info.Assessments.Select(static item => item.Code));
    }

    [Fact]
    public async Task EchNextToAnAliasIsNotUsable() {
        DomainHealthCheck health = Create(new() {
            ["example.com HTTPS"] = new[] { "0 a.example.net.", $"1 . ech={Ech}" }, ["a.example.net A"] = new[] { "10.0.0.1" }
        });
        await health.VerifyHttpsRecordsAsync("example.com");
        HttpsRecordsInfo info = Converters.Convert(health.HttpsRecordsAnalysis);
        Assert.Equal((true, false), (info.EchPublished, info.EchUsable));
        Assert.Equal(new[] { "HTTPSRECORDS.Alias.Conflict", "HTTPSRECORDS.ProbeFailed" }, info.Assessments.Select(static item => item.Code));
    }

    [Theory]
    [InlineData("127.0.0.1", "", false)]
    [InlineData("a.example", "0001000000020000", true)]
    [InlineData("a.example", "0001000000010000", false)]
    public void OneUnsuitableConfigurationDoesNotSpoilTheOthers(string publicName, string extensions, bool usable) {
        byte[] good = Convert.FromBase64String(Ech).Skip(2).ToArray();
        byte[] extra = Enumerable.Range(0, extensions.Length / 2).Select(i => Convert.ToByte(extensions.Substring(i * 2, 2), 16)).ToArray();
        // Everything up to the public name stays the same.
        byte[] body = good.Skip(4).Take(44).Concat(new[] { (byte)publicName.Length }).Concat(System.Text.Encoding.ASCII.GetBytes(publicName))
            .Concat(new byte[] { 0, (byte)extra.Length }).Concat(extra).ToArray();
        byte[] all = new byte[] { 0xfe, 0x0d, 0, (byte)body.Length }.Concat(body).Concat(good).ToArray();
        Assert.True(EchConfig.TryParseList(new byte[] { 0, (byte)all.Length }.Concat(all).ToArray(), out IReadOnlyList<EchConfig> configs, out _));
        Assert.Equal(new[] { usable, true }, configs.Select(static config => config.Usable));
    }

    [Fact]
    public void AListThatIsCutOffHasNoUsableConfiguration() {
        byte[] list = Convert.FromBase64String(EchList(2));
        byte[] cut = list.Take(list.Length - 5).ToArray();
        cut[1] -= 5;
        Assert.False(EchConfig.TryParseList(cut, out IReadOnlyList<EchConfig> configs, out _));
        Assert.Empty(configs);
    }

    /// <summary>The configuration above several times, each with a public name of its own.</summary>
    private static string EchList(int count) {
        byte[] config = Convert.FromBase64String(Ech).Skip(2).ToArray();
        int name = Array.IndexOf(config, (byte)'c', 48);
        byte[] all = Enumerable.Range(0, count).SelectMany(i => {
            byte[] copy = (byte[])config.Clone();
            copy[name] = (byte)('a' + i);
            return copy;
        }).ToArray();
        return Convert.ToBase64String(new[] { (byte)(all.Length >> 8), (byte)all.Length }.Concat(all).ToArray());
    }

    [Fact]
    public async Task AServerThatCannotBeCheckedIsNotReportedAsCorrect() {
        DomainHealthCheck health = Create(new() { ["example.com HTTPS"] = new[] { "1 . alpn=h2" }, ["example.com A"] = new[] { "104.16.1.1" } });
        health.HttpsRecordsAnalysis.QuicOverride = static (_, _) => Task.FromResult(HttpsRecordProbeResult.Confirmed);
        health.HttpsRecordsAnalysis.Http2Override = static (_, _, _) => Task.FromResult(HttpsRecordProbeResult.Unknown);
        await health.VerifyHttpsRecordsAsync("example.com");
        Assert.Equal("HTTPSRECORDS.ProbeFailed", Assert.Single(health.HttpsRecordsAnalysis.Assessments).Code);
    }

    [Fact]
    public async Task ThePreferredRecordIsCheckedWhereverItIsInTheAnswer() {
        string[] values = Enumerable.Repeat("2 . alpn=h2", 8).Append("1 gone.example.net. alpn=h2").ToArray();
        DomainHealthCheck health = Create(new() { ["example.com HTTPS"] = values, ["example.com A"] = new[] { "104.16.1.1" } });
        await health.VerifyHttpsRecordsAsync("example.com");
        Assert.Equal(new[] { "HTTPSRECORDS.Target.Unresolved", "HTTPSRECORDS.ProbeFailed" }, health.HttpsRecordsAnalysis.Assessments.Select(static item => item.Code));
    }

    [Fact]
    public async Task AFailedLookupIsNotReadAsNoRecords() {
        var health = new DomainHealthCheck();
        health.DnsConfiguration.QueryDnsResponseOverride = static (_, _, _) => Task.FromResult(new DnsResponse { Status = DnsResponseCode.ServerFailure });
        await health.VerifyHttpsRecordsAsync("example.com");
        Assert.False(health.HttpsRecordsAnalysis.LookupComplete);
        Assert.All(health.HttpsRecordsAnalysis.Assessments, static item => Assert.Equal("HTTPSRECORDS.QueryFailed", item.Code));
        CheckAssessment check = Assert.Single(Assert.Single(DomainAssessmentBuilder.Build(Converters.ConvertChecks(health, new[] { HealthCheckType.HTTPSRECORDS })).Domains).Checks);
        Assert.Equal(CheckOutcome.Incomplete, check.Outcome);
    }

    private static DomainHealthCheck Create(Dictionary<string, string[]> records) {
        var health = new DomainHealthCheck();
        health.DnsConfiguration.QueryDnsResponseOverride = (name, type, _) => Task.FromResult(new DnsResponse {
            Status = DnsResponseCode.NoError,
            Answers = records.TryGetValue($"{name} {type}", out string[]? values)
                ? values.Select(value => new DnsAnswer { Name = name, Type = type, DataRaw = value }).ToArray() : Array.Empty<DnsAnswer>()
        });
        health.HttpsRecordsAnalysis.QuicOverride = static (_, _) => Task.FromResult(HttpsRecordProbeResult.Confirmed);
        health.HttpsRecordsAnalysis.Http2Override = static (_, port, _) => Task.FromResult(port == 443 ? HttpsRecordProbeResult.Confirmed : HttpsRecordProbeResult.Refused);
        health.HttpsRecordsAnalysis.CertificateOverride = static (_, port, _) => Task.FromResult(port == 443 ? HttpsRecordProbeResult.Confirmed : HttpsRecordProbeResult.Refused);
        return health;
    }

    [Theory]
    [InlineData(HttpsRecordProbeResult.Confirmed, true, null)]
    [InlineData(HttpsRecordProbeResult.Denied, false, "HTTPSRECORDS.Http3.NotAnswered")]
    [InlineData(HttpsRecordProbeResult.Refused, false, "HTTPSRECORDS.Http3.NotAnswered")]
    [InlineData(HttpsRecordProbeResult.Unknown, null, "HTTPSRECORDS.Http3.Unknown")]
    internal async Task OfferedHttp3IsCheckedOverUdp(HttpsRecordProbeResult reply, bool? answered, string? code) {
        using var health = new DomainHealthCheck();
        health.DnsConfiguration.QueryDnsResponseOverride = (name, type, _) => Task.FromResult(new DnsResponse {
            Status = DnsResponseCode.NoError,
            Answers = name != "example.com" ? Array.Empty<DnsAnswer>()
                : type == DnsRecordType.HTTPS ? new[] { new DnsAnswer { Name = name, Type = type, DataRaw = "1 . alpn=\"h3\"" } }
                : type == DnsRecordType.A ? new[] { new DnsAnswer { Name = name, Type = type, DataRaw = "93.184.216.34" } } : Array.Empty<DnsAnswer>()
        });
        health.HttpsRecordsAnalysis.QuicOverride = (_, _) => Task.FromResult(reply);

        await health.VerifyHttpsRecordsAsync("example.com");

        Assert.Equal(answered, Assert.Single(health.HttpsRecordsAnalysis.Records).QuicAnswered);
        Assert.Equal(code, health.HttpsRecordsAnalysis.Assessments.Select(finding => finding.Code).SingleOrDefault(found => found!.Contains("Http3")));
    }

    [Fact]
    public async Task TheUdpAnswerIsKeptWhenTcpIsRefused() {
        using DomainHealthCheck health = Create(new() { ["example.com HTTPS"] = new[] { "1 . alpn=h3,h2" }, ["example.com A"] = new[] { "104.16.1.1" } });
        health.HttpsRecordsAnalysis.Http2Override = static (_, _, _) => Task.FromResult(HttpsRecordProbeResult.Refused);
        await health.VerifyHttpsRecordsAsync("example.com");
        Assert.True(Assert.Single(health.HttpsRecordsAnalysis.Records).QuicAnswered);
        Assert.Equal(HttpsRecordCodes.EndpointRefused, Assert.Single(health.HttpsRecordsAnalysis.Assessments).Code);
    }

    [Fact]
    public async Task ARecordForHttp3AloneIsCheckedOverUdpOnly() {
        using DomainHealthCheck health = Create(new() { ["example.com HTTPS"] = new[] { $"1 . alpn=h3,h3-29 no-default-alpn port=8443 ech={Ech}" }, ["example.com A"] = new[] { "104.16.1.1" } });
        health.HttpsRecordsAnalysis.QuicOverride = static (_, _) => Task.FromResult(HttpsRecordProbeResult.Refused);
        health.HttpsRecordsAnalysis.Http2Override = static (_, _, _) => throw new InvalidOperationException("TCP was used");
        health.HttpsRecordsAnalysis.CertificateOverride = static (_, _, _) => throw new InvalidOperationException("TCP was used");
        await health.VerifyHttpsRecordsAsync("example.com");
        Assert.False(Assert.Single(health.HttpsRecordsAnalysis.Records).QuicAnswered);
        Assert.Contains(health.HttpsRecordsAnalysis.Assessments, static item => item.Code == "HTTPSRECORDS.Http3.NotAnswered");
        Assert.DoesNotContain(health.HttpsRecordsAnalysis.Assessments, static item => item.Code == HttpsRecordCodes.EndpointRefused);
    }

    [Theory]
    [InlineData(1, HttpsRecordProbeResult.Confirmed)]
    [InlineData(0x1D, HttpsRecordProbeResult.Denied)]
    internal async Task QuicVersionsAreReadFromTheServer(byte version, HttpsRecordProbeResult expected) {
        using var server = new System.Net.Sockets.UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        Task<HttpsRecordProbeResult> probe = HttpsRecordProbe.QuicAsync(IPAddress.Loopback, ((IPEndPoint)server.Client.LocalEndPoint!).Port, TimeSpan.FromSeconds(10), default);
        Task<System.Net.Sockets.UdpReceiveResult> receive = server.ReceiveAsync();
        Assert.Same(receive, await Task.WhenAny(receive, Task.Delay(TimeSpan.FromSeconds(10))));
        var request = await receive;
        Assert.Equal(1200, request.Buffer.Length);

        byte[] reply = new byte[] { 0x80, 0, 0, 0, 0, 8 }.Concat(request.Buffer.Skip(15).Take(8)).Concat(new byte[] { 8 })
            .Concat(request.Buffer.Skip(6).Take(8)).Concat(new byte[] { 0, 0, 0, version }).ToArray();
        await server.SendAsync(reply, reply.Length, request.RemoteEndPoint);

        Assert.Equal(expected, await probe);
    }
}
