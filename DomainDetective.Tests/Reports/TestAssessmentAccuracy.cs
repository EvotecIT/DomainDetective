using DnsClientX;
using DomainDetective.Reports;
using DomainDetective.Views;

namespace DomainDetective.Tests.Reports;

public class TestAssessmentAccuracy {
    private const string Domain = "example.test";

    private static Assessment Finding(string code, string message = "Finding.", AssessmentSeverity severity = AssessmentSeverity.Warning) =>
        new() { Severity = severity, Code = code, Message = message };

    private static DomainAssessment Assess(params object[] views) => Assert.Single(DomainAssessmentBuilder.Build(views).Domains);

    private static CheckAssessment Check(DomainAssessment domain, HealthCheckType kind) => domain.Checks.Single(check => check.Check == kind);

    private static DomainAssessment AssessMail(string spf, Assessment mxFinding, bool nullMx = false) => Assess(
        new SpfRecordInfo { Check = HealthCheckType.SPF, Subject = Domain, SpfRecordExists = true, SpfRecord = spf },
        new MxInfo { Check = HealthCheckType.MX, Subject = Domain, HasNullMx = nullMx, Assessments = new[] { mxFinding } },
        new MtastsInfo { Check = HealthCheckType.MTASTS, Subject = Domain, Assessments = new[] { Finding("MTASTS.Record.Missing") } });

    [Theory]
    [InlineData("v=spf1 -all", CheckOutcome.Info)]
    [InlineData("v=spf1 include:_spf.example.net -all", CheckOutcome.Warning)]
    [InlineData("v=spf1 ~all", CheckOutcome.Warning)]
    public void MissingMxIsADefectUnlessSpfSaysTheDomainSendsNothing(string spf, CheckOutcome expected) {
        DomainAssessment domain = AssessMail(spf, Finding("MX.Missing"));

        Assert.Equal(expected, Check(domain, HealthCheckType.MX).Outcome);
        Assert.Equal(expected, Check(domain, HealthCheckType.MTASTS).Outcome);
        Assert.Equal(expected == CheckOutcome.Warning, Check(domain, HealthCheckType.MX).Scored);
        Assert.Equal(expected == CheckOutcome.Warning, AssessmentReportWording.FixOrder(domain.Checks).Any());
    }

    [Theory]
    [InlineData(AssessmentSeverity.Info, CheckOutcome.Info)]
    // A null MX next to other MX records is a mistake, not a statement.
    [InlineData(AssessmentSeverity.Warning, CheckOutcome.Warning)]
    public void NullMxMakesMailTransportPoliciesUnnecessary(AssessmentSeverity severity, CheckOutcome expected) {
        DomainAssessment domain = AssessMail("v=spf1 include:_spf.example.net -all", Finding("MX.NullMX.Present", severity: severity), nullMx: true);

        Assert.Equal(expected, Check(domain, HealthCheckType.MTASTS).Outcome);
    }

    [Theory]
    [InlineData("SMTP", 25, CheckOutcome.Info)]
    [InlineData("HTTPS", 443, CheckOutcome.Warning)]
    public void MissingDaneRecordsAreUnnecessaryOnlyForMailServices(string service, int port, CheckOutcome expected) {
        DomainAssessment domain = Assess(
            new MxInfo { Check = HealthCheckType.MX, Subject = Domain, HasNullMx = true, Assessments = new[] { Finding("MX.NullMX.Present", severity: AssessmentSeverity.Info) } },
            new DaneRecordInfo { Check = HealthCheckType.DANE, Subject = Domain, QueriedPorts = new[] { port }, QueriedServiceTypes = new[] { service },
                Assessments = new[] { Finding("DANE.NoRecords") } });

        Assert.Equal(expected, Check(domain, HealthCheckType.DANE).Outcome);
        // DANE is optional hardening, so its absence is never among the first things to fix.
        Assert.Equal(expected == CheckOutcome.Warning, AssessmentReportWording.CanWait(Check(domain, HealthCheckType.DANE)));
    }

    [Theory]
    [InlineData(ServiceType.SMTP, true, CheckOutcome.Info)]
    // An unsigned zone adds a warning about its MX records, which don't matter without mail either.
    [InlineData(ServiceType.SMTP, false, CheckOutcome.Info)]
    [InlineData(ServiceType.HTTPS, true, CheckOutcome.Warning)]
    public async Task ANullMxExcusesTheDaneCheckOfMailServersThatDoNotExist(ServiceType service, bool signed, CheckOutcome expected) {
        using var health = new DomainHealthCheck();
        health.DnsConfiguration.QueryDnsResponseOverride = (name, type, _) => {
            var response = new DnsResponse { Status = DnsResponseCode.NoError,
                Answers = type == DnsRecordType.MX ? new[] { new DnsAnswer { Name = name, Type = type, DataRaw = "0 ." } } : Array.Empty<DnsAnswer>() };
            typeof(DnsResponse).GetProperty(nameof(DnsResponse.DnsSecValidationStatus))!
                .SetValue(response, signed ? DnsSecValidationStatus.Secure : DnsSecValidationStatus.Insecure);
            return Task.FromResult(response);
        };
        await health.VerifyDANE(Domain, new[] { service });

        DomainAssessment domain = Assess(
            new MxInfo { Check = HealthCheckType.MX, Subject = Domain, HasNullMx = true, Assessments = new[] { Finding("MX.NullMX.Present", severity: AssessmentSeverity.Info) } },
            Converters.Convert(health.DaneAnalysis));

        Assert.Equal(expected, Check(domain, HealthCheckType.DANE).Outcome);
    }

    [Theory]
    [InlineData("v=spf1 -all", CheckOutcome.Info)]
    [InlineData("v=spf1 -all exp=one.example.test exp=two.example.test", CheckOutcome.Warning)]
    public async Task OnlyAValidSpfRecordSaysThatTheDomainSendsNothing(string record, CheckOutcome expected) {
        using var health = new DomainHealthCheck();
        health.DnsConfiguration.QueryDnsResponseOverride = (_, _, _) => Task.FromResult(new DnsResponse { Status = DnsResponseCode.NoError });
        await health.CheckSPF(record);
        SpfRecordInfo spf = Converters.Convert(health.SpfAnalysis);
        spf.Subject = Domain;

        DomainAssessment domain = Assess(spf, new MxInfo { Check = HealthCheckType.MX, Subject = Domain, Assessments = new[] { Finding("MX.Missing") } });

        Assert.Equal(expected, Check(domain, HealthCheckType.MX).Outcome);
    }

    [Fact]
    public void AnExcusedCheckNoLongerAsksToPublishTheRecord() {
        const string advice = "Publish MX records";
        DomainAssessmentReport Report(string spf) => DomainAssessmentBuilder.Build(new object[] {
            new SpfRecordInfo { Check = HealthCheckType.SPF, Subject = Domain, SpfRecordExists = true, SpfRecord = spf },
            new MxInfo { Check = HealthCheckType.MX, Subject = Domain, Assessments = new[] { Finding("MX.Missing") },
                Narrative = new DomainDetective.Narratives.MxNarrative.Sections { WhyItMatters = "Mail needs MX.", Remediations = { advice } } }
        });

        Assert.Contains(advice, DomainDetective.Reports.Markdown.AssessmentMarkdownReport.Render(Report("v=spf1 ~all")));
        Assert.DoesNotContain(advice, DomainDetective.Reports.Markdown.AssessmentMarkdownReport.Render(Report("v=spf1 -all")));
    }

    [Fact]
    public void MxResultsThatDisagreeDoNotExcuseMissingPolicies() {
        DomainAssessment domain = Assess(
            new MxInfo { Check = HealthCheckType.MX, Subject = Domain, HasNullMx = true, Assessments = new[] { Finding("MX.NullMX.Present", severity: AssessmentSeverity.Info) } },
            new MxInfo { Check = HealthCheckType.MX, Subject = Domain, MxRecordExists = true, MxRecords = new[] { "10 mail.example.test" } },
            new MtastsInfo { Check = HealthCheckType.MTASTS, Subject = Domain, Assessments = new[] { Finding("MTASTS.Record.Missing") } });

        Assert.Equal(CheckOutcome.Warning, Check(domain, HealthCheckType.MTASTS).Outcome);
    }

    [Fact]
    public void RevokedDkimRecordsAreNotWeakKeys() {
        DkimRecordInfo Selector(string name) => new() {
            Check = HealthCheckType.DKIM, Subject = Domain, Selector = name, DkimRecord = "v=DKIM1; p=", DkimRecordExists = true, StartsCorrectly = true
        };

        CheckAssessment dkim = Check(Assess(Selector("s1"), Selector("s2")), HealthCheckType.DKIM);

        Assert.Equal(CheckOutcome.Info, dkim.Outcome);
        Assert.Equal("Revoked", Assert.Single(dkim.Metrics).Value);
        Assert.Equal("Revoked", AssessmentReportWording.ControlValue(dkim));
    }

    [Theory]
    [InlineData("v=DKIM1; p=", CheckOutcome.Info, false)]
    [InlineData("v=DKIM1; p=; t=y; t=s", CheckOutcome.Error, true)]
    public async Task ARevokedKeyDoesNotHideAnotherDefectFromTheScore(string record, CheckOutcome outcome, bool scored) {
        using var health = new DomainHealthCheck();
        await health.CheckDKIM(record);
        var views = Converters.Convert(health.DKIMAnalysis).ToArray();
        foreach (DkimRecordInfo view in views) view.Subject = Domain;

        CheckAssessment dkim = Check(Assess(views), HealthCheckType.DKIM);

        Assert.Equal("Revoked", AssessmentReportWording.Metric(dkim, "Keys"));
        Assert.Equal(outcome, dkim.Outcome);
        Assert.Equal(scored, dkim.Scored);
    }

    [Theory]
    // A name server that did not answer takes nothing away from a null MX; one that publishes other records does.
    [InlineData("MX.Rrset.ComparisonIncomplete", AssessmentSeverity.Info, "Incomplete", CheckOutcome.Info)]
    [InlineData("MX.RRSet.InconsistentAcrossNS", AssessmentSeverity.Warning, "Warning", CheckOutcome.Warning)]
    public void OnlyContradictingNameServersCastDoubtOnANullMx(string code, AssessmentSeverity severity, string status, CheckOutcome expected) {
        DomainAssessment domain = Assess(
            new MxInfo { Check = HealthCheckType.MX, Subject = Domain, HasNullMx = true, Status = status, MxRrsetComparisonIncomplete = status == "Incomplete",
                Assessments = new[] { Finding("MX.NullMX.Present", severity: AssessmentSeverity.Info), Finding(code, severity: severity) } },
            new MtastsInfo { Check = HealthCheckType.MTASTS, Subject = Domain, Assessments = new[] { Finding("MTASTS.Record.Missing") } });

        Assert.Equal(status != "Incomplete", Check(domain, HealthCheckType.MX).EvidenceComplete);
        Assert.Equal(expected, Check(domain, HealthCheckType.MTASTS).Outcome);
    }

    [Theory]
    [InlineData(false, CheckOutcome.Info)]
    [InlineData(true, CheckOutcome.Warning)]
    public async Task AMissingMxExcusesNothingUntilEveryNameServerAnswered(bool silentServer, CheckOutcome expected) {
        var analysis = new MXAnalysis((server, _, type, _) => Task.FromResult(silentServer && server == "192.0.2.2" ? null
            : new DnsResponse { Status = DnsResponseCode.NoError, IsAuthoritativeAnswer = true })) { Subject = Domain };
        TestMxTtlScheduling.ConfigureMxDiscovery(analysis);
        await analysis.AnalyzeMxRecords(Array.Empty<DnsAnswer>(), new InternalLogger());
        MxInfo mx = Converters.Convert(analysis);

        DomainAssessment domain = Assess(mx,
            new SpfRecordInfo { Check = HealthCheckType.SPF, Subject = Domain, SpfRecordExists = true, SpfRecord = "v=spf1 -all" },
            new MtastsInfo { Check = HealthCheckType.MTASTS, Subject = Domain, Assessments = new[] { Finding("MTASTS.Record.Missing") } });

        Assert.Equal(silentServer, mx.MxRrsetComparisonIncomplete);
        Assert.Equal(expected, Check(domain, HealthCheckType.MX).Outcome);
        Assert.Equal(expected, Check(domain, HealthCheckType.MTASTS).Outcome);
    }

    [Fact]
    public void ARevokedSelectorStaysApartFromTheKeysInUse() {
        CheckAssessment dkim = Check(Assess(
            new DkimRecordInfo { Check = HealthCheckType.DKIM, Subject = Domain, Selector = "old", DkimRecord = "v=DKIM1; p=", DkimRecordExists = true, StartsCorrectly = true },
            new DkimRecordInfo { Check = HealthCheckType.DKIM, Subject = Domain, Selector = "new", DkimRecord = "v=DKIM1; p=AAAA", DkimRecordExists = true,
                StartsCorrectly = true, PublicKeyExists = true, ValidPublicKey = true, ValidKeyLength = true, KeyLength = 2048 }), HealthCheckType.DKIM);

        Assert.Equal("1", AssessmentReportWording.Metric(dkim, "Selectors found"));
        Assert.Equal("1", AssessmentReportWording.Metric(dkim, "Revoked keys"));
        Assert.Equal("0", AssessmentReportWording.Metric(dkim, "Weak keys"));
    }

    [Fact]
    public void ACheckWithAProblemAndMissingEvidenceIsCountedOnce() {
        DomainAssessmentReport report = DomainAssessmentBuilder.Build(new object[] {
            new SpfRecordInfo { Check = HealthCheckType.SPF, Subject = Domain, SpfRecordExists = true },
            new DnssecStatusInfo { Check = HealthCheckType.DNSSEC, Subject = Domain, ValidationStatus = DnssecValidationStatus.Indeterminate },
            new MxInfo { Check = HealthCheckType.MX, Subject = Domain, Status = "Incomplete", Assessments = new[] { Finding("MX.CNAME.Target") } }
        });
        List<CheckAssessment> checks = report.Domains.Single().Checks;

        Assert.False(checks.Single(check => check.Check == HealthCheckType.MX).EvidenceComplete);
        Assert.Equal(1, AssessmentReportWording.CouldNotCheck(checks));
        Assert.Equal(checks.Count, AssessmentReportWording.CouldNotCheck(checks) + checks.Count(check => check.Outcome is not CheckOutcome.Incomplete));
        Assert.Contains("1 passed, 1 couldn't be checked", AssessmentReportWording.ReportVerdictDetail(report));
        Assert.Equal("1 check: 1 couldn't be checked", AssessmentReportWording.AreaCounts(new[] { new CheckAssessment { Key = "dnsbl", Outcome = CheckOutcome.Incomplete, EvidenceComplete = false } }));
        Assert.EndsWith("1 scored check could not be judged and is left out; 1 check with a problem was only partly checked.", AssessmentReportWording.ScoreNote(report));
    }

    [Fact]
    public void FindingsThatCanWaitComeAfterTheOnesToFixNow() {
        DomainAssessment domain = Assess(
            new CertificateInfo { Check = HealthCheckType.CERT, Subject = Domain, Assessments = new[] {
                Finding("TLS.Chain.CaKeyP256", "Intermediate key."), Finding("TLS.LegacyOffered", "Legacy TLS.") } },
            new NsInfo { Check = HealthCheckType.NS, Subject = Domain, Assessments = new[] { Finding("NS.CHAOS.Version.Exposed") } },
            new MtastsInfo { Check = HealthCheckType.MTASTS, Subject = Domain, Assessments = new[] { Finding("MTASTS.Record.Missing") } });

        Assert.Equal("Legacy TLS.", AssessmentReportWording.TopFinding(Check(domain, HealthCheckType.CERT)));
        Assert.Equal(new HealthCheckType?[] { HealthCheckType.CERT, HealthCheckType.MTASTS, HealthCheckType.NS },
            AssessmentReportWording.FixOrder(domain.Checks).Select(static check => check.Check));
    }

    [Fact]
    public async Task LookalikesAreOneFindingWithoutTheProblemsOfTheirOwnServers() {
        var analysis = new TyposquattingAnalysis {
            DnsConfiguration = new DnsConfiguration { QueryDnsOverride = (_, _) => Task.FromResult(Array.Empty<DnsAnswer>()) },
            QueryDnsOverride = (_, type) => Task.FromResult(type == DnsRecordType.A
                ? new[] { new DnsAnswer { Type = type, DataRaw = "192.0.2.1" } } : Array.Empty<DnsAnswer>())
        };
        analysis.EnrichmentOptions.MaxCandidates = 2;
        analysis.EnrichmentOptions.IncludeWhois = false;
        analysis.EnrichmentOptions.IncludeHttp = false;
        analysis.EnrichmentOptions.IncludeThreatIntel = false;
        analysis.EnrichmentOptions.IncludeIpEnrichment = true;

        await analysis.Analyze("example.com", new InternalLogger());

        Assert.Contains(analysis.Candidates, candidate => candidate.Enrichment?.IpEnrichment?.Assessments.Any(item => item.Severity == AssessmentSeverity.Warning) == true);
        Assert.All(analysis.Assessments, item => Assert.StartsWith("TYPOSQUAT.", item.Code));
        CheckFinding finding = Assert.Single(Assess(Converters.Convert(analysis)).Checks.Single().Findings, static item => item.Severity == AssessmentSeverity.Warning);
        Assert.StartsWith($"{analysis.ActiveDomains.Count} look-alike domains are in use: ", finding.Message);
    }

    private static CheckAssessment Problem(string key, HealthCheckType kind, string code, string message) => new() {
        Key = key, Title = key.ToUpperInvariant(), Check = kind, Area = AnalysisArea.Mail, Outcome = CheckOutcome.Warning, WarningCount = 1,
        Findings = { new CheckFinding { Severity = AssessmentSeverity.Warning, Code = code, Message = message } }
    };

    private static DomainAssessment DomainWith(string name, params CheckAssessment[] checks) {
        var domain = new DomainAssessment { Domain = name };
        domain.Checks.AddRange(checks);
        return domain;
    }

    [Theory]
    [InlineData("reject", CheckOutcome.Pass, "Protected against spoofed mail, 1 thing to fix")]
    [InlineData("none", CheckOutcome.Warning, "Spoofed mail is not stopped, 2 things to fix")]
    [InlineData("reject", CheckOutcome.Error, "Spoofed mail is not stopped, 2 things to fix")]
    [InlineData("reject", CheckOutcome.Incomplete, "1 thing to fix")]
    public void HeadlineClaimsProtectionOnlyForAWorkingDmarcPolicy(string policy, CheckOutcome outcome, string expected) {
        var dmarc = new CheckAssessment { Key = "dmarc", Title = "DMARC", Check = HealthCheckType.DMARC, Area = AnalysisArea.Mail, Outcome = outcome,
            Metrics = { new CheckMetric { Label = "Policy", Value = policy } } };
        var report = new DomainAssessmentReport { Domains = { DomainWith(Domain, dmarc,
            Problem("dkim", HealthCheckType.DKIM, "DKIM.Key.Weak", "Weak key."),
            Problem("soa", HealthCheckType.SOA, "SOA.Serial.NonStandard", "Serial format.")) } };

        // The SOA serial can wait, so it is not one of the things to fix.
        Assert.Equal(expected, AssessmentReportWording.ReportHeadline(report));
    }

    [Theory]
    [InlineData(false, "Only small improvements left")]
    [InlineData(true, "1 thing to fix")]
    public void ACertificateCheckCanWaitOnlyWhenAllItsProblemsCan(bool legacyTls, string headline) {
        CheckAssessment certificate = Problem("cert", HealthCheckType.CERT, "TLS.Chain.CaKeyP256", "Intermediate key.");
        if (legacyTls) certificate.Findings.Insert(0, new CheckFinding { Severity = AssessmentSeverity.Warning, Code = "TLS.LegacyOffered", Message = "Legacy TLS." });
        var report = new DomainAssessmentReport { Domains = { DomainWith(Domain, certificate) } };

        Assert.Equal(!legacyTls, AssessmentReportWording.CanWait(certificate));
        Assert.Equal(headline, AssessmentReportWording.ReportHeadline(report));
    }

    [Fact]
    public void TheSameLegacyTlsActionIsListedOnceForAllDomains() {
        CheckAssessment Tls(string domain) => Problem("cert", HealthCheckType.CERT, "TLS.LegacyOffered", $"Server offers legacy TLS (1.0/1.1) on {domain}:443");
        var report = new DomainAssessmentReport { Domains = { DomainWith("one.test", Tls("one.test")), DomainWith("two.test", Tls("two.test")) } };

        var action = Assert.Single(AssessmentReportWording.DoFirstGroups(report));

        Assert.Equal("All 2 domains", action.AffectedDomains);
        Assert.Equal("Turn off old TLS versions", AssessmentReportWording.DoFirstTitle(action.Check));
        Assert.Equal("Server offers legacy TLS (1.0/1.1) on port 443", AssessmentReportWording.DoFirstMessage(action.Check));
        Assert.Equal("CERT", AssessmentReportWording.DoFirstSource(action.Check));
    }

    [Fact]
    public void AnotherBrandDoesNotCarryTheDomainDetectiveLogo() {
        var report = new DomainAssessmentReport { Domains = { DomainWith(Domain) } };

        Assert.NotNull(DomainDetective.Reports.Html.AssessmentHtmlReport.Build(report).Brand.Logo);
        Assert.Null(DomainDetective.Reports.Html.AssessmentHtmlReport.Build(report, new() { Brand = "Contoso" }).Brand.Logo);
    }
}
