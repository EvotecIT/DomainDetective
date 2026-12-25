using System;
using System.Collections.Generic;
using System.Linq;
using ConsoleMonster;
using ConsoleMonster.Capabilities;
using DomainDetective.Reports;
using DomainDetective.Reports.Console;
using DomainDetective.Reports.Html;
using Xunit;

namespace DomainDetective.Tests.Reports;

public class TestAssessmentComparer {
    private static CheckAssessment Check(HealthCheckType type, params CheckMetric[] metrics) => new() {
        Key = type.ToString().ToLowerInvariant(), Check = type, Title = type.ToString(), Scored = true, Metrics = metrics.ToList()
    };

    private static CheckMetric Metric(string label, string value, MetricState state = MetricState.Neutral) => new() { Label = label, Value = value, State = state };

    private static CheckFinding Finding(string? code, string message, AssessmentSeverity severity = AssessmentSeverity.Warning, bool gap = false) =>
        new() { Code = code, Message = message, Severity = severity, IsEvidenceGap = gap };

    private static CheckEvidence List(string title, params string[] items) => new() { Title = title, Kind = CheckEvidenceKind.List, Items = items.ToList() };

    private static DomainAssessmentReport Report(params CheckAssessment[] checks) => new() {
        Domains = { new DomainAssessment { Domain = "example.com", Checks = checks.ToList() } }
    };

    [Fact]
    public void WorstChangesComeFirst() {
        CheckAssessment oldMx = Check(HealthCheckType.MX);
        oldMx.Evidence.Add(List("Mail servers", "10 mx1.example.com", "20 mx2.example.com"));
        CheckAssessment newMx = Check(HealthCheckType.MX);
        newMx.Evidence.Add(List("Mail servers", "20 mx2.example.com", "10 mail.example.net"));
        CheckAssessment oldSpf = Check(HealthCheckType.SPF);
        oldSpf.Findings.Add(Finding("SPF.Loose", "Ends with ~all"));

        AssessmentChanges changes = AssessmentComparer.Compare(
            Report(oldSpf, oldMx, Check(HealthCheckType.DMARC, Metric("Policy", "reject", MetricState.Good))),
            Report(Check(HealthCheckType.SPF), newMx, Check(HealthCheckType.DMARC, Metric("Policy", "none", MetricState.Error))));

        Assert.Equal(new[] { "dmarc", "mx", "spf" }, changes.Changes.Select(static change => change.Key));
        Assert.Equal(new[] { ChangeDirection.Worse, ChangeDirection.Neutral, ChangeDirection.Better }, changes.Changes.Select(static change => change.Direction));
        Assert.Equal(new[] { ChangeImportance.High, ChangeImportance.Medium, ChangeImportance.Low }, changes.Changes.Select(static change => change.Importance));
        Assert.Equal("Policy: reject → none", changes.Changes[0].Summary);
        Assert.Equal("Mail servers: 10 mx1.example.com → 10 mail.example.net", changes.Changes[1].Summary);
        Assert.Equal("Resolved: Ends with ~all", changes.Changes[2].Summary);
    }

    [Fact]
    public void MissingEvidenceIsNotAChangeOfTheDomain() {
        CheckAssessment good = Check(HealthCheckType.DNSSEC, Metric("Chain", "valid", MetricState.Good));
        CheckAssessment broken = Check(HealthCheckType.DNSSEC);
        broken.Findings.Add(Finding("DNSSEC.Broken", "Chain is broken", AssessmentSeverity.Error));
        broken.Findings[0].Target = "example.com";
        CheckAssessment failed = Check(HealthCheckType.DNSSEC);
        failed.Outcome = CheckOutcome.Incomplete;
        failed.EvidenceComplete = false;
        failed.Findings.Add(Finding(null, "Lookup timed out", gap: true));

        CheckChange lost = AssessmentComparer.CompareCheck(broken, failed)!;
        Assert.Equal(ChangeDirection.Unknown, lost.Direction);
        Assert.Empty(lost.Details);

        CheckChange back = AssessmentComparer.CompareCheck(failed, broken)!;
        Assert.Equal(ChangeDirection.Unknown, back.Direction);
        Assert.Equal(ChangeImportance.High, back.Importance);
        Assert.Equal("Checked again: Chain is broken (example.com)", back.Summary);

        Assert.Null(AssessmentComparer.CompareCheck(failed, failed));
        Assert.Equal(ChangeImportance.Low, AssessmentComparer.CompareCheck(failed, good)!.Importance);
    }

    [Fact]
    public void ValuesThatMoveByThemselvesAreIgnored() {
        CheckAssessment before = Check(HealthCheckType.HTTP, Metric("Certificate expires in", "30 days", MetricState.Good));
        before.Findings.Add(Finding("TTL.Low", "TTL is 120 seconds"));
        before.Evidence.Add(new CheckEvidence { Title = "Replies", Kind = CheckEvidenceKind.List, Items = { "a" }, Volatile = true });
        before.Evidence.Add(new CheckEvidence { Title = "Names", Kind = CheckEvidenceKind.List, Items = { "a" }, Omitted = 4 });
        CheckAssessment after = Check(HealthCheckType.HTTP, Metric("Certificate expires in", "29 days", MetricState.Good));
        after.Findings.Add(Finding("TTL.Low", "TTL is 90 seconds"));
        after.Evidence.Add(new CheckEvidence { Title = "Replies", Kind = CheckEvidenceKind.List, Items = { "b" }, Volatile = true });
        after.Evidence.Add(new CheckEvidence { Title = "Names", Kind = CheckEvidenceKind.List, Items = { "b" }, Omitted = 4 });
        Assert.Null(AssessmentComparer.CompareCheck(before, after));

        after.Metrics[0] = Metric("Certificate expires in", "5 days", MetricState.Warning);
        Assert.Equal(ChangeDirection.Worse, AssessmentComparer.CompareCheck(before, after)!.Direction);
    }

    [Fact]
    public void HostsThatAnswerInAnotherOrderAreNotAChange() {
        static CheckFinding On(string message, string target) => new() { Code = "NS.CHAOS.Hostname.Exposed", Message = message, Target = target, Severity = AssessmentSeverity.Warning };
        CheckAssessment before = Check(HealthCheckType.NS);
        before.Findings.AddRange(new[] { On("Name exposed: a1", "ns1, ns2"), On("Name exposed: a2", "ns3") });
        CheckAssessment after = Check(HealthCheckType.NS);
        after.Findings.AddRange(new[] { On("Name exposed: a3", "ns3, ns1"), On("Name exposed: a1", "ns2") });
        Assert.Null(AssessmentComparer.CompareCheck(before, after));

        after.Findings[1].Target = "ns4";
        Assert.Equal(ChangeDirection.Neutral, AssessmentComparer.CompareCheck(before, after)!.Direction);

        after.Findings[1].Target = "ns2, ns4";
        CheckChange worse = AssessmentComparer.CompareCheck(before, after)!;
        Assert.Equal(ChangeDirection.Worse, worse.Direction);
        Assert.Equal("ns4", Assert.Single(worse.Details).Target);
    }

    [Fact]
    public void AnotherRegistrarIsReportedAndTheTimeOfTheLookupIsNot() {
        CheckAssessment Registration(string registrar, string servers, string updated) {
            CheckAssessment check = Check(HealthCheckType.RDAP);
            check.Facts.Add(new CheckFact { Label = "Registrar", Value = registrar });
            check.Evidence.Add(List("Name servers", servers));
            check.Evidence.Add(List("Event summaries", updated));
            return check;
        }
        Assert.Null(AssessmentComparer.CompareCheck(Registration("First Inc.", "NS1.EXAMPLE.COM", "10:00"), Registration("First Inc.", "ns1.example.com", "10:01")));
        Assert.Equal("Registrar: First Inc. → Second Ltd.",
            AssessmentComparer.CompareCheck(Registration("First Inc.", "ns1.example.com", "10:00"), Registration("Second Ltd.", "ns1.example.com", "10:01"))!.Summary);
    }

    [Fact]
    public void AWithdrawnPolicyIsReported() {
        CheckAssessment before = Check(HealthCheckType.CAA);
        before.Evidence.Add(List("Records", "0 issue \"ca.example.net\""));
        Assert.Equal("Records: removed 0 issue \"ca.example.net\"", AssessmentComparer.CompareCheck(before, Check(HealthCheckType.CAA))!.Summary);
    }

    [Fact]
    public void AReplacedDkimKeyIsReportedAndANewColumnIsNot() {
        static CheckAssessment Dkim(string key, bool fingerprint = true, string settings = "s=email") {
            var analysis = new DkimAnalysis { Subject = "example.com" };
            analysis.AnalyzeDkimRecords("s1", new[] { new DnsClientX.DnsAnswer { DataRaw = $"v=DKIM1; k=ed25519; {settings}; p={key}", Type = DnsClientX.DnsRecordType.TXT } }, new InternalLogger()).GetAwaiter().GetResult();
            CheckAssessment check = Assert.Single(Assert.Single(DomainAssessmentBuilder.Build(DomainDetective.Views.Converters.Convert(analysis).ToArray()).Domains).Checks);
            if (!fingerprint) {
                CheckEvidence table = check.Evidence.Single(static evidence => evidence.Title == "Selectors");
                table.Columns.Remove("Fingerprint");
                table.Rows[0].RemoveAt(5);
            }
            return check;
        }
        string first = Convert.ToBase64String(Enumerable.Repeat((byte)1, 32).ToArray());
        string second = Convert.ToBase64String(Enumerable.Repeat((byte)2, 32).ToArray());
        Assert.Contains("Selectors: s1", AssessmentComparer.CompareCheck(Dkim(first), Dkim(second))!.Summary);
        Assert.Null(AssessmentComparer.CompareCheck(Dkim(first, fingerprint: false), Dkim(first)));
        Assert.Contains("s=*", AssessmentComparer.CompareCheck(Dkim(first), Dkim(first, settings: "s=*"))!.Summary);
    }

    [Fact]
    public void AWorseResultWithoutFindingsIsReported() {
        CheckAssessment before = Check(HealthCheckType.MAILLATENCY);
        before.Outcome = CheckOutcome.Pass;
        CheckAssessment after = Check(HealthCheckType.MAILLATENCY);
        after.Outcome = CheckOutcome.Warning;
        CheckChange change = AssessmentComparer.CompareCheck(before, after)!;
        Assert.Equal((ChangeDirection.Worse, "Result: Pass → Warning"), (change.Direction, change.Summary));
    }

    [Fact]
    public void OneOldErrorDoesNotExplainTwoNewOnes() {
        static CheckAssessment Hosts(string errors, string? warning = null) {
            CheckAssessment check = Check(HealthCheckType.SMTPTLS);
            CheckFinding error = Finding("TLS.Weak", "Weak", AssessmentSeverity.Error);
            error.Target = errors;
            check.Findings.Add(error);
            if (warning != null) {
                CheckFinding other = Finding("TLS.Weak", "Weak");
                other.Target = warning;
                check.Findings.Add(other);
            }
            return check;
        }
        Assert.Equal(ChangeDirection.Worse, AssessmentComparer.CompareCheck(Hosts("a", "b"), Hosts("c, d"))!.Direction);
        Assert.Equal(ChangeDirection.Neutral, AssessmentComparer.CompareCheck(Hosts("a", "b"), Hosts("c", "d"))!.Direction);
    }

    [Fact]
    public void ASubdomainFindingWithAnotherSeverityIsNotCalledWorse() {
        CheckAssessment before = Check(HealthCheckType.SUBDOMAINS);
        before.Findings.Add(Finding("SUB.Dangling", "Dangling"));
        CheckAssessment after = Check(HealthCheckType.SUBDOMAINS);
        after.Findings.Add(Finding("SUB.Dangling", "Dangling", AssessmentSeverity.Error));
        Assert.Equal(ChangeDirection.Unknown, AssessmentComparer.CompareCheck(before, after)!.Direction);
    }

    [Fact]
    public void APolicyThatWasNotFetchedWasNotWithdrawn() {
        static CheckAssessment MtaSts(bool fetched, string id = "1", bool invalid = false) {
            var view = new DomainDetective.Views.MtastsInfo { Check = HealthCheckType.MTASTS, Subject = "example.com", DnsRecordPresent = true, PolicyId = id, PolicyFetchSkipped = !fetched };
            if (fetched) {
                view.PolicyValid = true;
                view.Mode = "testing";
                view.PolicyText = "mode: testing";
                view.Assessments = new[] { new Assessment { Severity = AssessmentSeverity.Warning, Code = "MTASTS.NotEnforcing", Message = "Not enforcing" } };
            }
            if (invalid) {
                view.Assessments = new[] { new Assessment { Severity = AssessmentSeverity.Warning, Code = "MTASTS.Policy.Invalid", Message = "Invalid" } };
            }
            return Assert.Single(Assert.Single(DomainAssessmentBuilder.Build(new object[] { view }).Domains).Checks);
        }
        Assert.Equal(ChangeDirection.Worse, AssessmentComparer.CompareCheck(MtaSts(fetched: true), MtaSts(fetched: false, invalid: true))!.Direction);
        Assert.Equal(ChangeDirection.Unknown, AssessmentComparer.CompareCheck(MtaSts(fetched: true, invalid: true), MtaSts(fetched: false))!.Direction);
        CheckChange change = AssessmentComparer.CompareCheck(MtaSts(fetched: true), MtaSts(fetched: false))!;
        Assert.Equal((ChangeDirection.Unknown, "Policy file: read → not read"), (change.Direction, change.Summary));
        Assert.Equal("Policy file: not read → read", AssessmentComparer.CompareCheck(MtaSts(fetched: false), MtaSts(fetched: true))!.Summary);
        Assert.Contains(AssessmentComparer.CompareCheck(MtaSts(fetched: true), MtaSts(fetched: false, id: "2"))!.Details, static detail => (detail.Label, detail.Current) == ("Policy id", "2"));
        Assert.Contains(AssessmentComparer.CompareCheck(MtaSts(fetched: false), MtaSts(fetched: true, id: "2"))!.Details, static detail => (detail.Label, detail.Current) == ("Policy id", "2"));
        Assert.Null(AssessmentComparer.CompareCheck(MtaSts(fetched: false), MtaSts(fetched: false)));
    }

    [Fact]
    public void ANewKeySigningKeyIsReportedUnlessALookupFailed() {
        static CheckAssessment Dnssec(string? ds, bool read = true, string zone = "example.com", DnssecValidationStatus status = DnssecValidationStatus.Secure) {
            var view = new DomainDetective.Views.DnssecStatusInfo {
                Check = HealthCheckType.DNSSEC, Subject = "example.com", ValidationStatus = status, ValidatedZone = zone,
                DsRecords = ds == null ? Array.Empty<string>() : new[] { ds }, DsRecordsRead = read, MetadataQueryFailures = new[] { "NSEC3: timed out" }
            };
            return Assert.Single(Assert.Single(DomainAssessmentBuilder.Build(new object[] { view }).Domains).Checks);
        }
        Assert.Contains("2371 13 2 AA → 4242 13 2 BB", AssessmentComparer.CompareCheck(Dnssec("2371 13 2 AA"), Dnssec("4242 13 2 BB"))!.Summary);
        Assert.Null(AssessmentComparer.CompareCheck(Dnssec("2371 13 2 AA"), Dnssec("2371 13 2 aa")));
        Assert.Null(AssessmentComparer.CompareCheck(Dnssec("2371 13 2 AA"), Dnssec(null, read: false)));
        Assert.DoesNotContain(AssessmentComparer.CompareCheck(Dnssec("2371 13 2 AA"), Dnssec("4242 13 2 BB", zone: "com"))?.Details ?? new(), static detail => detail.Label == "DS records");
        Assert.Equal("Could not be checked this time", AssessmentComparer.CompareCheck(Dnssec("2371 13 2 AA"), Dnssec(null, status: DnssecValidationStatus.NotChecked))!.Summary);
        Assert.Contains("removed 2371", AssessmentComparer.CompareCheck(Dnssec("2371 13 2 AA"), Dnssec(null))!.Summary);
    }

    [Fact]
    public void ServicesThatWereNotCheckedAgainWereNotFixed() {
        static CheckAssessment Dane(params int[] ports) {
            var view = new DomainDetective.Views.DaneRecordInfo { Check = HealthCheckType.DANE, Subject = "example.com", QueriedPorts = ports };
            CheckAssessment check = Assert.Single(Assert.Single(DomainAssessmentBuilder.Build(new object[] { view }).Domains).Checks);
            check.Findings.AddRange(ports.Select(static port => Finding("DANE", "Invalid on port " + port + "/tcp")));
            return check;
        }
        CheckChange change = AssessmentComparer.CompareCheck(Dane(25, 443), Dane(25))!;
        Assert.Equal((ChangeDirection.Unknown, 0), (change.Direction, change.Details.Count));
        Assert.Null(AssessmentComparer.CompareCheck(Dane(25, 443), Dane(443, 25)));
    }

    [Fact]
    public async Task DkimResultsForOtherSelectorsAreNotCompared() {
        async Task<CheckAssessment> Dkim(string[] selectors, string? failing = null) {
            var health = new DomainHealthCheck();
            health.DnsConfiguration.QueryDnsOverride = (name, type) => failing != null && name.StartsWith(failing + ".", StringComparison.Ordinal) ? throw new TimeoutException()
                : Task.FromResult(type == DnsClientX.DnsRecordType.TXT && !name.StartsWith("_adsp", StringComparison.Ordinal) && !name.StartsWith("none.", StringComparison.Ordinal)
                ? new[] { new DnsClientX.DnsAnswer { Name = name, Type = type, DataRaw = "v=DKIM1; k=ed25519; p=" + Convert.ToBase64String(new byte[32]) } } : Array.Empty<DnsClientX.DnsAnswer>());
            await health.VerifyDKIM("example.com", selectors);
            return Assert.Single(Assert.Single(DomainAssessmentBuilder.Build(DomainDetective.Views.Converters.Convert(health.DKIMAnalysis).ToArray()).Domains).Checks);
        }
        Assert.Null(AssessmentComparer.CompareCheck(await Dkim(new[] { "s1", "s2" }), await Dkim(new[] { "S2", "s1" })));
        string[] all = { "s1", "s2", "none" };
        foreach (CheckAssessment other in new[] { await Dkim(new[] { "s2" }), await Dkim(all, failing: "s1") }) {
            CheckChange change = AssessmentComparer.CompareCheck(await Dkim(all), other)!;
            Assert.Equal((ChangeDirection.Unknown, 0), (change.Direction, change.Details.Count));
        }
        // Neither result has a record for this one, so its failed lookup changes nothing.
        Assert.Null(AssessmentComparer.CompareCheck(await Dkim(all), await Dkim(all, failing: "none")));
    }

    [Theory]
    [InlineData("Potential typosquat detected: examp1e.com (Homoglyph)", "Potential typosquat detected: exampl3.com (Homoglyph)", 2)]
    [InlineData("Answered in 120 ms", "Answered in 98 ms", 0)]
    [InlineData("Expires in 12 days.", "Expires in 11 days.", 0)]
    [InlineData("Server offers legacy TLS (1.1)", "Server offers legacy TLS (1.0)", 2)]
    [InlineData("Listed: 192.0.2.1", "Listed: 192.0.2.2", 2)]
    public void OnlyMovingNumbersAreIgnoredInAFinding(string before, string after, int details) {
        static CheckAssessment With(string message) {
            CheckAssessment check = Check(HealthCheckType.TYPOSQUATTING);
            check.Findings.Add(Finding("TYPO", message));
            return check;
        }
        Assert.Equal(details, AssessmentComparer.CompareCheck(With(before), With(after))?.Details.Count ?? 0);
    }

    [Fact]
    public void ChecksAndDomainsInOnlyOneResultAreListedApart() {
        DomainAssessmentReport before = Report(Check(HealthCheckType.SPF), Check(HealthCheckType.CAA));
        before.Domains.Add(new DomainAssessment { Domain = "old.example" });
        DomainAssessmentReport after = Report(Check(HealthCheckType.SPF));
        after.Domains.Add(new DomainAssessment { Domain = "new.example" });

        AssessmentChanges changes = AssessmentComparer.Compare(before, after);
        Assert.Empty(changes.Changes);
        Assert.Equal(new[] { "new.example" }, changes.AddedDomains);
        Assert.Equal(new[] { "old.example" }, changes.RemovedDomains);
        Assert.Equal(new[] { "caa" }, Assert.Single(changes.Domains).NotCompared);
    }

    [Fact]
    public void TerminalAndHtmlShowTheChanges() {
        DomainAssessmentReport before = Report(Check(HealthCheckType.DMARC, Metric("Policy", "reject", MetricState.Good)));
        DomainAssessmentReport after = Report(Check(HealthCheckType.DMARC, Metric("Policy", "none", MetricState.Error)));

        string text = Terminal.RenderText(AssessmentChangesConsoleView.Build(AssessmentComparer.Compare(before, after)),
            TerminalProfile.Fixed(140, 40, ColorDepth.None, GlyphTier.Ascii));
        Assert.Contains("1 change, 1 for the worse", text);
        Assert.Contains("Policy: reject", text);

        Assert.Contains("1 change, 1 for the worse", AssessmentHtmlReport.Render(after, new AssessmentHtmlOptions { Previous = before }));
        Assert.DoesNotContain("for the worse", AssessmentHtmlReport.Render(after));
    }
}
