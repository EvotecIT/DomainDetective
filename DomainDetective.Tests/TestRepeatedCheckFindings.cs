using System.IO;
using System.Net;
using System.Net.Sockets;
using DnsClientX;

namespace DomainDetective.Tests;

/// <summary>A repeated check reports its latest run only, while one run keeps the findings of all its calls.</summary>
public class TestRepeatedCheckFindings {
    private const string Stale = "Test.Stale";

    [Fact]
    public async Task RepeatedCaaCheckDropsEarlierWarning() {
        var health = new DomainHealthCheck();
        await health.CheckCAA("1 issue \"ca.example\"");
        Assert.Contains(health.CAAAnalysis.Assessments, item => item.Code == CaaCodes.ReservedFlagBits);

        await health.CheckCAA("0 issue \"ca.example\"");
        Assert.DoesNotContain(health.CAAAnalysis.Assessments, item => item.Code == CaaCodes.ReservedFlagBits);
    }

    [Fact]
    public async Task RepeatedSoaCheckDropsEarlierWarning() {
        var health = new DomainHealthCheck();
        await health.CheckSOA("ns1.example.com. hostmaster.example.com. 1 7200 3600 1209600 3600");
        Assert.Contains(health.SOAAnalysis.Assessments, item => item.Code == SOACodes.SerialFormatNonStandard);

        await health.CheckSOA("ns1.example.com. hostmaster.example.com. 2024010101 7200 3600 1209600 3600");
        Assert.DoesNotContain(health.SOAAnalysis.Assessments, item => item.Code == SOACodes.SerialFormatNonStandard);
    }

    [Fact]
    public async Task RepeatedTlsRptCheckDropsEarlierWarning() {
        var health = new DomainHealthCheck();
        await health.CheckTLSRPT("v=TLSRPTv1;");
        Assert.Contains(health.TLSRPTAnalysis.Assessments, item => item.Code == TlsRptCodes.MissingRua);

        await health.CheckTLSRPT("v=TLSRPTv1; rua=mailto:tls@example.com");
        Assert.DoesNotContain(health.TLSRPTAnalysis.Assessments, item => item.Code == TlsRptCodes.MissingRua);
    }

    [Fact]
    public async Task RepeatedMtaStsAnalysisDropsEarlierWarning() {
        bool published = false;
        var analysis = new MTASTSAnalysis {
            DnsConfiguration = Dns((_, type) => published && type == DnsRecordType.TXT ? new[] { "v=STSv1; id=20240101" } : Array.Empty<string>())
        };
        await analysis.AnalyzeDnsBootstrap("example.com", new InternalLogger());
        Assert.Contains(analysis.Assessments, item => item.Code == MtaStsCodes.MissingRecord);

        published = true;
        await analysis.AnalyzeDnsBootstrap("example.com", new InternalLogger());
        Assert.DoesNotContain(analysis.Assessments, item => item.Code == MtaStsCodes.MissingRecord);
    }

    [Fact]
    public async Task RepeatedVerifyDropsEarlierWarning() {
        var record = "1 issue \"ca.example\"";
        var health = Health((_, type) => type == DnsRecordType.CAA ? new[] { record } : Array.Empty<string>());
        await health.Verify("example.com", new[] { HealthCheckType.CAA });
        Assert.Contains(health.CAAAnalysis.Assessments, item => item.Code == CaaCodes.ReservedFlagBits);

        record = "0 issue \"ca.example\"";
        await health.Verify("example.com", new[] { HealthCheckType.CAA });
        Assert.DoesNotContain(health.CAAAnalysis.Assessments, item => item.Code == CaaCodes.ReservedFlagBits);
    }

    [Fact]
    public async Task FailedLookupDropsFindingsOfEarlierRun() {
        bool fail = false;
        var health = new DomainHealthCheck();
        health.DnsConfiguration.QueryDnsResponseOverride = (_, type, _) => Task.FromResult(new DnsResponse {
            Status = fail ? DnsResponseCode.ServerFailure : DnsResponseCode.NoError,
            Answers = type == DnsRecordType.CAA && !fail
                ? new[] { new DnsAnswer { Type = type, DataRaw = "1 issue \"ca.example\"" } } : Array.Empty<DnsAnswer>()
        });
        await health.VerifyCAA("example.com");
        Assert.NotEmpty(health.CAAAnalysis.Assessments);

        fail = true;
        await Assert.ThrowsAsync<DnsQueryFailureException>(() => health.VerifyCAA("example.com"));
        Assert.Empty(health.CAAAnalysis.Assessments);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task OneRunKeepsFindingsOfEveryHostAndTheNextRunReplacesThem(bool fullRun) {
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var server = ServeRelayDeniedAsync(listener);
        try {
            int port = ((IPEndPoint)listener.LocalEndpoint).Port;
            var hosts = new[] { "localhost", "127.0.0.1" };
            var health = Health((_, type) => type == DnsRecordType.MX ? hosts.Select(host => $"10 {host}").ToArray() : Array.Empty<string>());
            // A stored full run takes the other path through the direct check.
            if (fullRun) { await health.Verify("example.com", new[] { HealthCheckType.MX }); }

            for (int run = 0; run < 2; run++) {
                await health.VerifyOpenRelay("example.com", port);
                Assert.Equal(hosts.Select(host => $"{host}:{port}").OrderBy(target => target, StringComparer.Ordinal),
                    health.OpenRelayAnalysis.Assessments.Where(item => item.Code == OpenRelayCodes.Denied)
                        .Select(item => item.Target!).OrderBy(target => target, StringComparer.Ordinal));
            }

            // Without mail hosts no analyzer runs, and the earlier hosts must still disappear.
            hosts = Array.Empty<string>();
            await health.VerifyOpenRelay("nomail.example", port);
            Assert.Empty(health.OpenRelayAnalysis.Assessments);
        } finally {
            listener.Stop();
            await server;
        }
    }

    [Fact]
    public async Task UniformityKeepsTtlFindingsOfTheSameAnalysis() {
        var analysis = new DnsTtlAnalysis { DnsConfiguration = Dns((_, _) => Array.Empty<string>()) };
        await analysis.Analyze("example.com", new InternalLogger());
        analysis.Assessments.Add(new Assessment { Code = "Test.Value", Category = "DNS" });
        analysis.Assessments.Add(new Assessment { Code = Stale, Category = "TTL" });

        await analysis.AnalyzeUniformityAcrossServers("example.com", new InternalLogger());
        Assert.Contains(analysis.Assessments, item => item.Code == "Test.Value");
        Assert.DoesNotContain(analysis.Assessments, item => item.Code == Stale);
    }

    [Fact]
    public async Task RepeatedMxNeighborsKeepApexFindings() {
        int shared = 60;
        var analysis = new IPNeighborAnalysis {
            QueryDnsOverride = (name, type) => Task.FromResult(type switch {
                DnsRecordType.MX => new[] { new DnsAnswer { Name = name, Type = type, DataRaw = "10 mx.example.com" } },
                DnsRecordType.A => new[] { new DnsAnswer { Name = name, Type = type, DataRaw = "192.0.2.1" } },
                _ => Array.Empty<DnsAnswer>()
            }),
            PassiveDnsLookupOverride = _ => Task.FromResult(Enumerable.Range(0, shared).Select(index => $"site{index}.example").ToList()),
            RPKIValidationOverride = _ => Task.FromResult(true)
        };
        await analysis.Analyze("example.com", new InternalLogger());
        await analysis.AnalyzeMx("example.com", new InternalLogger());
        await analysis.AnalyzeMx("example.com", new InternalLogger());
        Assert.Single(analysis.Assessments, item => item.Code == IpNeighborCodes.ExcessiveCoHosts);
        Assert.Single(analysis.Assessments, item => item.Code == IpNeighborCodes.MailOnSharedIp);

        shared = 1;
        await analysis.AnalyzeMx("example.com", new InternalLogger());
        Assert.Single(analysis.Assessments, item => item.Code == IpNeighborCodes.ExcessiveCoHosts);
        Assert.DoesNotContain(analysis.Assessments, item => item.Code == IpNeighborCodes.MailOnSharedIp);
    }

    [Fact]
    public void FilteredSnapshotOwnsItsFindings() {
        var health = new DomainHealthCheck();
        var snapshot = health.FilterAnalyses((HealthCheckType[])Enum.GetValues(typeof(HealthCheckType)));
        var shared = typeof(DomainHealthCheck).GetProperties()
            .Where(property => property.GetIndexParameters().Length == 0 && typeof(IHasAssessments).IsAssignableFrom(property.PropertyType))
            .Select(property => (property.Name, Source: (IHasAssessments?)property.GetValue(health), Copy: (IHasAssessments?)property.GetValue(snapshot)))
            .Where(item => item.Source?.Assessments != null && ReferenceEquals(item.Source.Assessments, item.Copy?.Assessments))
            .Select(item => item.Name);
        Assert.Empty(shared);
    }

    [Fact]
    public async Task FilteredSnapshotKeepsFindingsWhenTheSourceRunsAgain() {
        var health = new DomainHealthCheck();
        await health.CheckCAA("1 issue \"ca.example\"");
        var snapshot = health.FilterAnalyses(new[] { HealthCheckType.CAA });

        await health.CheckCAA("0 issue \"ca.example\"");
        Assert.Contains(snapshot.CAAAnalysis.Assessments, item => item.Code == CaaCodes.ReservedFlagBits);
    }

    [Fact]
    public void ConvertedViewsOwnTheirFindings() {
        var shared = new List<string>();
        int converted = 0;
        foreach (var convert in typeof(DomainDetective.Views.Converters).GetMethods().Where(method => method.Name == "Convert")) {
            var parameters = convert.GetParameters();
            var findings = convert.ReturnType.GetProperty("Assessments");
            if (parameters.Length != 1 || findings == null || !typeof(IHasAssessments).IsAssignableFrom(parameters[0].ParameterType)
                || parameters[0].ParameterType.GetConstructor(Type.EmptyTypes) == null) { continue; }
            var analysis = (IHasAssessments)Activator.CreateInstance(parameters[0].ParameterType)!;
            var view = convert.Invoke(null, new object[] { analysis });
            if (ReferenceEquals(analysis.Assessments, findings.GetValue(view))) { shared.Add(convert.ReturnType.Name); }
            (analysis as IDisposable)?.Dispose();
            converted++;
        }
        Assert.True(converted > 40, $"Only {converted} views were checked.");
        Assert.Empty(shared);
    }

    [Fact]
    public async Task RejectedPortKeepsTheEarlierFindings() {
        var health = Health((_, _) => Array.Empty<string>());
        var checks = new (IHasAssessments Analysis, Func<Task> Run)[] {
            (health.OpenRelayAnalysis, () => health.VerifyOpenRelay("example.com", 0)),
            (health.SmtpBannerAnalysis, () => health.VerifySMTPBanner("example.com", 0)),
            (health.SmtpAuthAnalysis, () => health.VerifySmtpAuth("example.com", 0)),
            (health.MailLatencyAnalysis, () => health.VerifyMailLatency("example.com", 0))
        };
        foreach (var (analysis, run) in checks) {
            analysis.Assessments.Add(new Assessment { Code = Stale, Category = "SMTP" });
            await Assert.ThrowsAsync<ArgumentOutOfRangeException>(run);
            Assert.Single(analysis.Assessments, item => item.Code == Stale);
        }
    }

    [Fact]
    public async Task RunCancelledBeforeItStartsKeepsTheEarlierFindings() {
        var analysis = new TLSRPTAnalysis();
        analysis.Assessments.Add(new Assessment { Code = Stale, Category = "TLSRPT" });
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            analysis.AnalyzeTlsRptRecords(Array.Empty<DnsAnswer>(), new InternalLogger(), new CancellationToken(true)));
        Assert.Single(analysis.Assessments, item => item.Code == Stale);
    }

    [Fact]
    public async Task FailedMxLookupKeepsTheApexResult() {
        bool fail = false;
        var analysis = new IPNeighborAnalysis {
            QueryDnsOverride = (_, type) => fail && type == DnsRecordType.MX
                ? throw new InvalidOperationException("lookup failed") : Task.FromResult(Array.Empty<DnsAnswer>())
        };
        await analysis.Analyze("example.com", new InternalLogger());
        Assert.Single(analysis.Assessments, item => item.Code == IpNeighborCodes.NoMaliciousNeighbors);

        fail = true;
        await Assert.ThrowsAsync<InvalidOperationException>(() => analysis.AnalyzeMx("example.com", new InternalLogger()));
        Assert.Single(analysis.Assessments, item => item.Code == IpNeighborCodes.NoMaliciousNeighbors);
    }

    [Fact]
    public async Task FailedWhoisQueryIsRecordedAndReplacesEarlierFindings() {
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        int port = ((IPEndPoint)listener.LocalEndpoint).Port;
        listener.Stop();
        var analysis = new WhoisAnalysis { IanaQueryOverride = _ => Task.FromResult($"whois: localhost:{port}\n") };
        analysis.Assessments.Add(new Assessment { Code = Stale, Category = "WHOIS" });

        await analysis.QueryWhoisServer("example.refused");
        Assert.Contains(analysis.Assessments, item => item.Code == WhoisCodes.QueryFailed);
        Assert.DoesNotContain(analysis.Assessments, item => item.Code == Stale);
    }

    public static IEnumerable<object[]> DirectAnalyses() {
        var logger = new InternalLogger();
        var answers = Array.Empty<DnsAnswer>();
        var hosts = Array.Empty<string>();
        Func<string, DnsRecordType, Task<DnsAnswer[]>> noAnswers = (_, _) => Task.FromResult(Array.Empty<DnsAnswer>());
        yield return Case(new BimiAnalysis(), item => item.AnalyzeBimiRecords(answers, logger));
        yield return Case(new CAAAnalysis(), item => item.AnalyzeCAARecords(answers, logger));
        yield return Case(new CnameAnalysis { QueryDnsOverride = noAnswers }, item => item.Analyze("example.com", logger));
        yield return Case(new ContactInfoAnalysis(), item => item.AnalyzeContactRecords(answers, logger));
        yield return Case(new DANEAnalysis(), item => item.AnalyzeDANERecords(answers, logger));
        yield return Case(new DanglingCnameAnalysis { QueryDnsOverride = noAnswers }, item => item.Analyze("example.com", logger));
        yield return Case(new FlatteningServiceAnalysis { QueryDnsOverride = noAnswers }, item => item.Analyze("example.com", logger));
        yield return Case(new IPNeighborAnalysis { QueryDnsOverride = noAnswers }, item => item.Analyze("example.com", logger));
        yield return Case(new MTASTSAnalysis(), item => { item.AnalyzePolicyText("version: STSv1"); return Task.CompletedTask; });
        yield return Case(new MXAnalysis { QueryDnsOverride = noAnswers }, item => item.AnalyzeMxRecords(answers, logger));
        yield return Case(new OpenRelayAnalysis(), item => item.AnalyzeServers(hosts, new[] { 25 }, logger));
        yield return Case(new ReverseDnsAnalysis(), item => item.AnalyzeHosts(hosts, logger));
        yield return Case(new SMTPBannerAnalysis(), item => item.AnalyzeServers(hosts, 25, logger));
        yield return Case(new SmtpAuthAnalysis(), item => item.AnalyzeServers(hosts, 25, logger));
        yield return Case(new SmtpRecipientAcceptanceAnalysis(), item => item.AnalyzeServers(hosts, 25, "test@example.com", logger));
        yield return Case(new SOAAnalysis(), item => item.AnalyzeSoaRecords(answers, logger));
        yield return Case(new TakeoverCnameAnalysis { QueryDnsOverride = noAnswers }, item => item.Analyze("example.com", logger));
        yield return Case(new TLSRPTAnalysis(), item => item.AnalyzeTlsRptRecords(answers, logger));

        static object[] Case<T>(T analysis, Func<T, Task> analyze) where T : IHasAssessments =>
            new object[] { typeof(T).Name, analysis, (Func<Task>)(() => analyze(analysis)) };
    }

    [Theory]
    [MemberData(nameof(DirectAnalyses))]
    public async Task DirectAnalysisStartsWithoutEarlierFindings(string name, IHasAssessments analysis, Func<Task> analyze) {
        analysis.Assessments.Add(new Assessment { Code = Stale, Category = name });
        await analyze();
        Assert.DoesNotContain(analysis.Assessments, item => item.Code == Stale);
    }

    private static DomainHealthCheck Health(Func<string, DnsRecordType, string[]> records) {
        var health = new DomainHealthCheck();
        health.DnsConfiguration.QueryDnsResponseOverride = Dns(records).QueryDnsResponseOverride;
        return health;
    }

    private static DnsConfiguration Dns(Func<string, DnsRecordType, string[]> records) => new() {
        QueryDnsResponseOverride = (name, type, _) => Task.FromResult(new DnsResponse {
            Status = DnsResponseCode.NoError,
            Answers = records(name, type).Select(data => new DnsAnswer { Name = name, Type = type, DataRaw = data }).ToArray()
        })
    };

    private static async Task ServeRelayDeniedAsync(TcpListener listener) {
        while (true) {
            TcpClient client;
            try { client = await listener.AcceptTcpClientAsync(); } catch (Exception exception) when (exception is SocketException or InvalidOperationException) { return; }
            using (client) {
                using var reader = new StreamReader(client.GetStream());
                using var writer = new StreamWriter(client.GetStream()) { AutoFlush = true, NewLine = "\r\n" };
                await writer.WriteLineAsync("220 test");
                foreach (var reply in new[] { "250 hello", "250 ok", "550 relay denied", "221 bye" }) {
                    await reader.ReadLineAsync();
                    await writer.WriteLineAsync(reply);
                }
            }
        }
    }
}
