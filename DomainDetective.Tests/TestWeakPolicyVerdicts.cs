using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;
using DnsClientX;
using DomainDetective.Views;

namespace DomainDetective.Tests;

public class TestWeakPolicyVerdicts {
    [Theory]
    [InlineData("v=spf1 +all")]
    [InlineData("v=spf1 mx all")]
    [InlineData("v=spf1 ip4:0.0.0.0/0 -all")]
    [InlineData("v=spf1 ip4:0.0.0.0/1 ip4:128.0.0.0/1 -all")]
    [InlineData("v=spf1 ip4:64.0.0.0/2 ip4:128.0.0.0/3 ip4:192.0.0.0/3 ~all")]
    [InlineData("v=spf1 ip6:::/0 -all")]
    [InlineData("v=spf1 ip6:2000::/3 -all")]
    [InlineData("v=spf1 ip6:2000::/5 ip6:2800::/5 -all")]
    [InlineData("v=spf1 a:mail.test/0 -all")]
    [InlineData("v=spf1 a:mail.test/1 -all")]
    [InlineData("v=spf1 a:v4only.test/1 -all")] // Only the AAAA lookup fails, and IPv4 senders do not need it.
    [InlineData("v=spf1 a:v4only.test ip4:0.0.0.0/1 -all")]
    [InlineData("v=spf1 exists:mail.test -all")]
    [InlineData("v=spf1 mx:mail.test/0 -all")]
    [InlineData("v=spf1 -ip4:192.0.0.0/8 +all")]
    [InlineData("v=spf1 include:open.test -all")]
    [InlineData("v=spf1 redirect=open.test")]
    public async Task SpfThatLetsAlmostAnyServerSendIsAnError(string record) {
        SpfAnalysis spf = await Spf(record);

        Assert.Contains(spf.Assessments, item => item.Code == "SPF.Policy.Open" && item.Severity == AssessmentSeverity.Error);
        Assert.DoesNotContain(spf.Assessments, item => item.Code is "SPF.All.Enforced" or "SPF.All.Soft");
        Assert.DoesNotContain("passed", spf.Advisory);
        SpfRecordInfo view = Converters.Convert(spf);
        Assert.Contains(view.Recommendations, item => item.Code == "SPF.Policy.Open");
        Assert.True(view.ErrorCount > 0);
    }

    [Theory]
    [InlineData("v=spf1 ip4:192.0.2.0/24 -all")]
    [InlineData("v=spf1 ip4:10.0.0.0/8 ip4:10.0.0.0/8 ip6:2001:db8::/32 -all")] // The same range twice is one range.
    [InlineData("v=spf1 -include:open.test ~all")]
    [InlineData("v=spf1 -ip4:0.0.0.0/0 ip4:0.0.0.0/0 -all")]
    [InlineData("v=spf1 -ip4:0.0.0.0/0 -ip6:::/0 include:open.test -all")]
    [InlineData("v=spf1 exists:empty.test exists:%{i}.mail.test -all")]
    [InlineData("v=spf1 -exists:mail.test +all")]
    [InlineData("v=spf1 include:broken.test -all")] // A permanent error.
    [InlineData("v=spf1 a:v4only.test ip6:2000::/3 -all")]
    [InlineData("v=spf1 mx:partly.test/1 ip4:0.0.0.0/1 -all")] // The second mail server cannot be looked up.
    [InlineData("v=spf1 mx:many.test/1 -all")] // More than 10 mail servers are a permanent error.
    [InlineData("v=spf1 a:empty.test/0 mx:mail.test//0 -all")] // Without an address of that kind, the term matches nobody.
    [InlineData("v=spf1 ?ip4:0.0.0.0/0 -all")]
    [InlineData("v=spf1 -all ip4:0.0.0.0/0")]
    [InlineData("v=spf1 include:closed.test -all")]
    public async Task SpfWithLimitedSendersIsNotCalledOpen(string record) {
        SpfAnalysis spf = await Spf(record);
        Assert.DoesNotContain(spf.Assessments, item => item.Code is "SPF.Policy.Open" or "SPF.Range.Broad");
    }

    [Theory]
    [InlineData("v=spf1 ip4:20.0.0.0/6 -all", true)]
    [InlineData("v=spf1 ip4:20.0.0.0/8 ip4:40.0.0.0/8 -all", true)]
    [InlineData("v=spf1 ip6:2600::/12 -all", true)]
    [InlineData("v=spf1 ip4:20.0.0.0/8 -all", false)]
    [InlineData("v=spf1 ip6:2600::/16 -all", false)]
    public async Task SpfWithVeryLargeRangesIsAWarning(string record, bool expected) {
        SpfAnalysis spf = await Spf(record);
        Assert.Equal(expected, spf.Assessments.Any(item => item.Code == "SPF.Range.Broad" && item.Severity == AssessmentSeverity.Warning));
        Assert.DoesNotContain(spf.Assessments, item => item.Code == "SPF.Policy.Open");
    }

    [Fact]
    public async Task SpfVerdictBelongsToTheLatestRecord() {
        var check = Check();
        await check.CheckSPF("v=spf1 +all");
        await check.CheckSPF("v=spf1 ip4:192.0.2.1 -all");
        Assert.Contains(check.SpfAnalysis.Assessments, item => item.Code == "SPF.All.Enforced");
        Assert.DoesNotContain(check.SpfAnalysis.Assessments, item => item.Code == "SPF.Policy.Open");
    }

    [Theory]
    [InlineData("p=none; rua=mailto:dmarc@example.com", "still delivered", "does not even report")]
    [InlineData("p=none", "does not even report", "test mode")]
    [InlineData("p=quarantine; t=y; rua=mailto:dmarc@example.com", "test mode", "does not even report")]
    public async Task DmarcThatOnlyMonitorsIsAWarning(string tags, string expected, string absent) {
        DmarcAnalysis dmarc = await Dmarc(tags);

        Assessment finding = Assert.Single(dmarc.Assessments, item => item.Code == "DMARC.Policy.Recommendation");
        Assert.Equal(AssessmentSeverity.Warning, finding.Severity);
        Assert.Contains(expected, finding.Message);
        Assert.DoesNotContain(absent, finding.Message);
        Assert.Contains(Converters.Convert(dmarc).Recommendations, item => item.Code == finding.Code);
        Assert.DoesNotContain(dmarc.Assessments, item => item.Code == "DMARC.SubdomainPolicy.None");
    }

    [Theory]
    [InlineData("p=reject; sp=none; np=none", "Subdomains")]
    [InlineData("p=reject; sp=none", "Subdomains")]
    [InlineData("p=reject; sp=none; np=reject", "Existing subdomains")]
    [InlineData("p=reject; np=none", "Subdomains that do not exist")]
    [InlineData("p=reject; sp=quarantine; t=y", "Subdomains")]
    public async Task DmarcThatLeavesSubdomainsOpenIsAWarning(string tags, string start) {
        DmarcAnalysis dmarc = await Dmarc(tags);

        Assessment finding = Assert.Single(dmarc.Assessments, item => item.Code == "DMARC.SubdomainPolicy.None");
        Assert.Equal(AssessmentSeverity.Warning, finding.Severity);
        Assert.StartsWith(start + " are not protected", finding.Message);
        Assert.Contains(Converters.Convert(dmarc).Recommendations, item => item.Code == finding.Code);
    }

    [Theory]
    [InlineData("p=reject")]
    [InlineData("p=reject; sp=quarantine; np=reject")]
    [InlineData("p=reject; t=y")]
    public async Task DmarcThatProtectsEverythingHasNoPolicyWarning(string tags) {
        DmarcAnalysis dmarc = await Dmarc(tags);
        Assert.DoesNotContain(dmarc.Assessments, item => item.Code is "DMARC.Policy.Recommendation" or "DMARC.SubdomainPolicy.None");
    }

    [Theory]
    [InlineData("mail.example.com", "_dmarc.example.com")] // The inherited sp=none is the policy of this name, reported once.
    [InlineData("mail.example.com", "_dmarc.mail.example.com")] // Receivers read sp= only from the organizational domain.
    public async Task DmarcSubdomainWarningIsForTheOrganizationalRecord(string domain, string published) {
        var check = Check(new() {
            ["_dmarc.example.com"] = "v=DMARC1; p=reject; psd=n",
            [published] = "v=DMARC1; p=reject; sp=none" + (published == "_dmarc.example.com" ? "; psd=n" : string.Empty)
        });
        await check.VerifyDMARC(domain);
        Assert.DoesNotContain(check.DmarcAnalysis.Assessments, item => item.Code == "DMARC.Policy.Recommendation");
        Assert.Equal(published == "_dmarc.example.com", check.DmarcAnalysis.Assessments.Any(item => item.Code == "DMARC.SubdomainPolicy.None"));
    }

    [Theory]
    // The organizational domain decides about its subdomains.
    [InlineData("example.com", null, "p=reject; sp=none", "Partly protected against spoofed mail", "none")]
    [InlineData("example.com", null, "p=reject; sp=quarantine", "Spoofed mail is kept out of the inbox", "quarantine")]
    // A subdomain with its own record does not.
    [InlineData("mail.example.com", "p=reject; sp=none; np=none", "p=reject", "Protected against spoofed mail", "Set by parent")]
    [InlineData("mail.example.com", "p=reject; sp=quarantine", "p=reject", "Protected against spoofed mail", "Set by parent")]
    [InlineData("mail.example.com", "p=reject; np=quarantine", "p=reject", "Protected against spoofed mail", "Set by parent")]
    [InlineData("mail.example.com", "p=quarantine; sp=none", "p=reject", "Spoofed mail is kept out of the inbox", "Set by parent")]
    [InlineData("mail.example.com", "p=reject; pct=50; sp=none", "p=reject", "Partly protected against spoofed mail", "Set by parent")]
    [InlineData("mail.example.com", "p=none; sp=reject", "p=reject", "Spoofed mail is not stopped", null)]
    // Without its own record, it gets what the organizational domain sets for subdomains.
    [InlineData("mail.example.com", null, "p=reject; sp=none", "Spoofed mail is not stopped", "none")]
    [InlineData("mail.example.com", null, "p=none; sp=reject", "Protected against spoofed mail", "reject")]
    public async Task SubdomainTagsCountOnlyInTheRecordReceiversReadThemFrom(string domain, string? own, string organizational, string headline, string? subdomains) {
        var records = new Dictionary<string, string> { ["_dmarc.example.com"] = "v=DMARC1; " + organizational };
        if (own != null) {
            records["_dmarc." + domain] = "v=DMARC1; " + own;
        }
        var check = Check(records);
        await check.VerifyDMARC(domain);

        var report = DomainDetective.Reports.DomainAssessmentBuilder.Build(new object[] { Converters.Convert(check.DmarcAnalysis) });

        Assert.StartsWith(headline + ", ", DomainDetective.Reports.AssessmentReportWording.ReportHeadline(report));
        if (subdomains != null) {
            Assert.Equal(subdomains, Assert.Single(report.Domains[0].Checks[0].Metrics, static metric => metric.Label == "Subdomains").Value);
        }
    }

    [Theory]
    [InlineData("ip4:1.255.0.0/17 ip4:1.255.128.0/17", true)]
    [InlineData("ip4:1.255.0.0/17 ip4:1.255.0.0/18", false)]
    [InlineData("a:mail.test/7", true)]
    public async Task SpfSmallRangesCompleteALargeOne(string ranges, bool broad) {
        SpfAnalysis spf = await Spf("v=spf1 ip4:0.0.0.0/8 ip4:1.0.0.0/9 ip4:1.128.0.0/10 ip4:1.192.0.0/11 ip4:1.224.0.0/12 ip4:1.240.0.0/13 ip4:1.248.0.0/14 ip4:1.252.0.0/15 ip4:1.254.0.0/16 " + ranges + " -all");
        Assert.Equal(broad, spf.Assessments.Any(item => item.Code == "SPF.Range.Broad"));
        Assert.Null(spf.OpenPolicyReason);
    }

    [Theory]
    [InlineData("v=spf1 include:down.test ip4:0.0.0.0/0 -all", false)]
    [InlineData("v=spf1 -a:down.test/1 a:mail.test/1 -all", false)]
    [InlineData("v=spf1 a:down.test ip4:0.0.0.0/0 -all", false)]
    [InlineData("v=spf1 mx:down.test ip4:0.0.0.0/0 -all", false)]
    [InlineData("v=spf1 -exists:down.test ip4:0.0.0.0/0 -all", false)]
    [InlineData("v=spf1 mx:down.test/1 ip4:0.0.0.0/0 -all", false)]
    [InlineData("v=spf1 ip4:0.0.0.0/0 include:down.test -all", true)]
    public async Task SpfTermsBehindAFailedLookupDecideNothing(string record, bool open) {
        var check = Check();
        await check.CheckSPF(record);
        Assert.Equal(open, check.SpfAnalysis.OpenPolicyReason != null);
        Assert.DoesNotContain(check.SpfAnalysis.Assessments, item => item.Code == "SPF.All.Enforced");
    }

    [Theory]
    [InlineData("v=spf1 -exists:%{d} ip4:0.0.0.0/0 -all", false)]
    [InlineData("v=spf1 exists:%{d} -all", true)]
    [InlineData("v=spf1 a:%{d}/1 -all", true)]
    [InlineData("v=spf1 -exists:%{i}.block.test ip4:0.0.0.0/0 -all", true)] // Blocking single senders leaves it open.
    public async Task SpfDomainMacroIsTheDomainOfThePolicy(string record, bool open) {
        var check = Check(new() { ["example.com"] = record });
        await check.VerifySPF("example.com");
        Assert.Equal(open, check.SpfAnalysis.OpenPolicyReason != null);
    }

    [Fact]
    public async Task SpfStopsWhenTheDomainOfThePolicyHasNoReadableAddress() {
        var check = Check(new() { ["example.com"] = "v=spf1 a:%{d} ip4:0.0.0.0/1 -all" });
        var answer = check.DnsConfiguration.QueryDnsResponseOverride!;
        check.DnsConfiguration.QueryDnsResponseOverride = (name, type, token) => type is DnsRecordType.A or DnsRecordType.AAAA
            ? throw new TimeoutException("no answer") : answer(name, type, token);
        await check.VerifySPF("example.com");
        Assert.Null(check.SpfAnalysis.OpenPolicyReason);
    }

    [Theory]
    [InlineData("p=reject; sp=none", "DMARC.SubdomainPolicy.None")]
    [InlineData("p=none; sp=none", "DMARC.Policy.Recommendation")]
    public async Task DmarcInheritedPolicyNamesTheTagToChange(string tags, string expected) {
        var check = Check(new() { ["_dmarc.example.com"] = "v=DMARC1; " + tags });
        await check.VerifyDMARC("mail.example.com");
        Assert.Equal(expected, Assert.Single(check.DmarcAnalysis.Assessments, item => item.Code is "DMARC.SubdomainPolicy.None" or "DMARC.Policy.Recommendation").Code);
    }

    [Fact]
    public async Task DmarcWarningsStayAwayAfterAFailedDiscovery() {
        DmarcAnalysis dmarc = await Dmarc("p=reject; sp=none");
        Assert.Contains(dmarc.Assessments, item => item.Code == "DMARC.SubdomainPolicy.None");
        dmarc.RecordDnsQueryFailure(new TimeoutException("no answer"), new InternalLogger());
        dmarc.EvaluatePolicyStrength();
        Assert.DoesNotContain(dmarc.Assessments, item => item.Code == "DMARC.SubdomainPolicy.None");
    }

    [Theory]
    [InlineData("example.com.", true)]
    [InlineData("mail.example.com.", false)]
    public async Task DmarcSubdomainWarningIgnoresATrailingDot(string domain, bool warns) {
        var dmarc = new DmarcAnalysis { QueryDnsOverride = (_, _) => Task.FromResult(Array.Empty<DnsAnswer>()) };
        await dmarc.AnalyzeDmarcRecords(new[] { new DnsAnswer { Type = DnsRecordType.TXT, DataRaw = "v=DMARC1; p=reject; sp=none" } },
            new InternalLogger(), domain, _ => "example.com");
        Assert.Equal(warns, dmarc.Assessments.Any(item => item.Code == "DMARC.SubdomainPolicy.None"));
    }

    [Theory]
    [InlineData("")]
    [InlineData("; rua=mailto:reports@example.com")]
    public async Task DmarcSubdomainWarningWaitsForTheOrganizationalDomain(string reports) {
        var dmarc = new DmarcAnalysis { QueryDnsOverride = (_, _) => Task.FromResult(Array.Empty<DnsAnswer>()) };
        await dmarc.AnalyzeDmarcRecords(new[] { new DnsAnswer { Type = DnsRecordType.TXT, DataRaw = "v=DMARC1; p=reject; sp=none" + reports } },
            new InternalLogger(), "mail.example.com", _ => "example.com");
        Assert.DoesNotContain(dmarc.Assessments, item => item.Code == "DMARC.SubdomainPolicy.None");
    }

    [Fact]
    public async Task DmarcPolicyStaysWhenTheOrganizationalDomainCannotBeRead() {
        var check = Check(new() { ["_dmarc.example.com"] = "v=DMARC1; p=reject; sp=none" });
        var answer = check.DnsConfiguration.QueryDnsResponseOverride!;
        check.DnsConfiguration.QueryDnsResponseOverride = (name, type, token) =>
            name.TrimEnd('.') == "_dmarc.com" ? throw new TimeoutException("no answer") : answer(name, type, token);
        await check.VerifyDMARC("example.com");
        Assert.Equal("reject", check.DmarcAnalysis.EffectivePolicyShort);
        Assert.False(check.DmarcAnalysis.DnsQueryFailed);
        Assert.Contains(check.DmarcAnalysis.Assessments, item => item.Code == "DMARC.SubdomainPolicy.None");
    }

    [Theory]
    [InlineData("0 issue \"ca.example.net; validationmethods=bogus-01\"", "CAA.ValidationMethods.Unknown", "bogus-01")]
    [InlineData("0 issuewild \"ca.example.net; ValidationMethods=dns-01,bogus-01\"", "CAA.ValidationMethods.Unknown", "bogus-01")]
    [InlineData("0 issue \"ca.example.net; validationmethods=\"", "CAA.ValidationMethods.Unknown", "empty")]
    [InlineData("0 issue \"ca.example.net; accounturi=notauri\"", "CAA.AccountUri.Invalid", "notauri")]
    [InlineData("0 issue \"ca.example.net; accounturi=/acct/1\"", "CAA.AccountUri.Invalid", "/acct/1")]
    [InlineData("0 issue \"ca.example.net; accounturi=https://ca.example.net/1; accounturi=https://ca.example.net/2\"", "CAA.AccountUri.Invalid", "more than once")]
    [InlineData("0 iodef \"notaurl\"", "CAA.Iodef.Invalid", "notaurl")]
    [InlineData("0 iodef \"security@example.com\"", "CAA.Iodef.Invalid", "security@example.com")]
    [InlineData("0 iodef \"mailto:\"", "CAA.Iodef.Invalid", "mailto:")]
    public async Task CaaValueThatNoCaCanUseIsAWarning(string record, string code, string detail) {
        CAAAnalysis caa = await Caa(record);

        Assessment finding = Assert.Single(caa.Assessments, item => item.Severity != AssessmentSeverity.Info);
        Assert.Equal((AssessmentSeverity.Warning, code), (finding.Severity, finding.Code));
        Assert.Contains(detail, finding.Message);
        Assert.Contains(Converters.Convert(caa).Recommendations, item => item.Code == code);
        Assert.Empty(caa.ReportViolationEmail);
        Assert.DoesNotContain(caa.Assessments, item => item.Code == "CAA.Iodef.Present");
    }

    [Theory]
    [InlineData("0 issue \"ca.example.net; validationmethods=dns-01,http-01,tls-alpn-01,dns-account-01,dns-persist-01\"")]
    [InlineData("0 issue \"ca.example.net; validationmethods=ca-tbr-7; accounturi=https://ca.example.net/acct/1\"")]
    [InlineData("0 issue \"ca.example.net; accounturi=urn:example:account:1; policy=ev\"")]
    [InlineData("0 iodef \"mailto:security@example.com\"")]
    [InlineData("0 iodef \"https://iodef.example.com/\"")]
    [InlineData("0 issue \";\"")]
    public async Task CaaValueThatCasUnderstandHasNoFinding(string record) {
        CAAAnalysis caa = await Caa(record);
        Assert.DoesNotContain(caa.Assessments, item => item.Severity != AssessmentSeverity.Info);
    }

    [Theory]
    [InlineData("nl")]
    [InlineData("co.uk")]
    public async Task DnssecIsCheckedForPublicSuffixes(string domain) {
        var asked = new System.Collections.Concurrent.ConcurrentBag<string>();
        var check = new DomainHealthCheck();
        check.DnsConfiguration.QueryDnsResponseOverride = (name, type, _) => {
            asked.Add(name.TrimEnd('.') + " " + type);
            return Task.FromResult(new DnsResponse { Status = DnsResponseCode.NoError });
        };

        await check.VerifyDNSSEC(domain);

        Assert.True(check.IsPublicSuffix);
        Assert.Contains(domain + " SOA", asked);
        Assert.Contains(domain + " DNSKEY", asked);
        Assert.Equal(domain, check.DnsSecAnalysis.Subject);
    }

    [Theory]
    [InlineData("io", true)]
    [InlineData("github.io", false)]
    public async Task DsRecordOfTheZoneAboveIsNotCreditedToTheName(string domain, bool expected) {
        var check = new DomainHealthCheck();
        check.DnsConfiguration.QueryDnsResponseOverride = (name, type, _) => Task.FromResult(new DnsResponse {
            Status = DnsResponseCode.NoError,
            Answers = name.TrimEnd('.') != "io" ? Array.Empty<DnsAnswer>()
                : type == DnsRecordType.DNSKEY ? new[] { new DnsAnswer { Name = name, Type = type, DataRaw = "257 3 8 AwEAAQ==" } }
                : type == DnsRecordType.DS ? new[] { new DnsAnswer { Name = name, Type = type, DataRaw = "57355 8 2 95A57C3BAB7849DBCDDF7C72ADA71A88146B141110318CA5BE672057E865C3E2" } }
                : Array.Empty<DnsAnswer>()
        });
        await check.VerifyDNSSEC(domain);
        Assert.Equal("io", check.DnsSecAnalysis.ValidatedZone);
        Assert.Equal(expected, check.DnsSecAnalysis.Assessments.Any(item => item.Code == "DNSSEC.DS.Present"));
    }

    private static async Task<SpfAnalysis> Spf(string record) {
        var check = Check(new() {
            ["open.test"] = "v=spf1 +all", ["broken.test"] = "v=spf1 bogus +all", ["closed.test"] = "v=spf1 ip4:192.0.2.0/24 ~all"
        });
        await check.CheckSPF(record);
        return check.SpfAnalysis;
    }

    private static async Task<DmarcAnalysis> Dmarc(string tags) {
        var check = Check();
        await check.CheckDMARC("v=DMARC1; " + tags);
        return check.DmarcAnalysis;
    }

    private static async Task<CAAAnalysis> Caa(string record) {
        var check = Check();
        await check.CheckCAA(record);
        return check.CAAAnalysis;
    }

    private static DomainHealthCheck Check(Dictionary<string, string>? txt = null) {
        var check = new DomainHealthCheck();
        check.DnsConfiguration.QueryDnsResponseOverride = (name, type, _) =>
            name.StartsWith("down.", StringComparison.Ordinal) || name.StartsWith("v4only.", StringComparison.Ordinal) && type == DnsRecordType.AAAA
            ? throw new TimeoutException("no answer") : Task.FromResult(new DnsResponse {
            Status = DnsResponseCode.NoError,
            Answers = type == DnsRecordType.TXT && txt != null && txt.TryGetValue(name.TrimEnd('.'), out string? value)
                ? new[] { new DnsAnswer { Name = name, Type = type, DataRaw = value } }
                : name.StartsWith("empty.", StringComparison.Ordinal) ? Array.Empty<DnsAnswer>()
                : name.StartsWith("many.", StringComparison.Ordinal) && type == DnsRecordType.MX
                    ? Enumerable.Range(1, 11).Select(i => new DnsAnswer { Name = name, Type = type, DataRaw = $"10 mail{i}.test" }).ToArray()
                : name.StartsWith("partly.", StringComparison.Ordinal) && type == DnsRecordType.MX
                    ? new[] { new DnsAnswer { Name = name, Type = type, DataRaw = "10 mail.test" }, new DnsAnswer { Name = name, Type = type, DataRaw = "20 down.test" } }
                : type == DnsRecordType.MX ? new[] { new DnsAnswer { Name = name, Type = type, DataRaw = "10 mail.test" } }
                : type == DnsRecordType.A ? new[] { new DnsAnswer { Name = name, Type = type, DataRaw = "192.0.2.1" } } : Array.Empty<DnsAnswer>()
        });
        return check;
    }
}
