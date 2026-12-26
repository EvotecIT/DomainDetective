using System;
using System.Collections.Generic;
using System.Linq;

namespace DomainDetective.Views;

public static partial class Converters {
    /// <summary>Executes the convert domain overview operation.</summary>
    public static DomainOverviewInfo ConvertDomainOverview(DomainHealthCheck health, string subject) {
        var dnsInventory = Convert(health.DnsInventoryAnalysis);
        var spf = Convert(health.SpfAnalysis);
        var dkim = Convert(health.DKIMAnalysis).ToArray();
        var dmarc = Convert(health.DmarcAnalysis);
        var mx = Convert(health.MXAnalysis);
        var mtasts = Convert(health.MTASTSAnalysis);
        var tlsRpt = Convert(health.TLSRPTAnalysis);
        var bimi = Convert(health.BimiAnalysis);
        var caa = Convert(health.CAAAnalysis);
        var dane = Convert(health.DaneAnalysis);
        var dnssec = DnsSecConverter.Convert(health.DnsSecAnalysis);
        var ns = Convert(health.NSAnalysis);
        var soa = Convert(health.SOAAnalysis);
        var http = Convert(health.HttpAnalysis);
        var certificate = Convert(health.CertificateAnalysis);
        var securityTxt = Convert(health.SecurityTXTAnalysis);
        var rdap = Convert(health.RdapAnalysis);
        var dnsbl = Convert(health.DNSBLAnalysis);
        var subdomains = Convert(health.SubdomainsAnalysis);
        var assessments = health.GetAllAssessments().ToArray();

        return ConvertDomainOverview(
            subject,
            dnsInventory,
            spf,
            dkim,
            dmarc,
            mx,
            mtasts,
            tlsRpt,
            bimi,
            caa,
            dane,
            dnssec,
            ns,
            soa,
            http,
            certificate,
            securityTxt,
            rdap,
            dnsbl,
            subdomains,
            assessments);
    }

    /// <summary>Executes the convert domain overview operation.</summary>
    public static DomainOverviewInfo ConvertDomainOverview(
        string subject,
        DnsInventoryInfo dnsInventory,
        SpfRecordInfo spf,
        IReadOnlyList<DkimRecordInfo> dkim,
        DmarcRecordInfo dmarc,
        MxInfo mx,
        MtastsInfo mtasts,
        TlsRptInfo tlsRpt,
        BimiRecordInfo bimi,
        CaaInfo caa,
        DaneRecordInfo dane,
        DnsSecInfo dnssec,
        NsInfo ns,
        SoaInfo soa,
        HttpInfo http,
        CertificateInfo certificate,
        SecurityTxtInfo securityTxt,
        RdapInfo rdap,
        DnsblInfo dnsbl,
        SubdomainsInfo subdomains,
        IEnumerable<Assessment> assessmentsSource,
        bool browserLimited = false) {
        // Read the failures first: the filter hides timeouts, which would turn a failed lookup back into a missing record.
        var allAssessments = assessmentsSource?.ToArray() ?? Array.Empty<Assessment>();
        var failures = new OverviewQueryFailures(allAssessments);
        var assessments = OverviewAssessmentFilter.ForOverview(allAssessments, browserLimited).ToArray();
        var summary = BuildDomainSummary(spf, dkim, dmarc, mx, dnssec, rdap, failures);

        int infoCount = 0;
        int warningCount = 0;
        int errorCount = 0;
        foreach (var assessment in assessments) {
            switch (assessment.Severity) {
                case AssessmentSeverity.Info:
                    infoCount++;
                    break;
                case AssessmentSeverity.Warning:
                    warningCount++;
                    break;
                case AssessmentSeverity.Error:
                    errorCount++;
                    break;
            }
        }

        var mailDnsChecks = new[] {
            BuildDomainSpfStatus(spf),
            BuildDomainDkimStatus(dkim),
            BuildDomainDmarcStatus(dmarc),
            BuildDomainMxStatus(mx),
            BuildDomainMtastsStatus(mtasts),
            BuildDomainTlsRptStatus(tlsRpt),
            BuildDomainBimiStatus(bimi),
            BuildDomainCaaStatus(caa),
            BuildDomainDaneStatus(dane),
            BuildDomainDnssecStatus(dnssec),
            BuildNsStatus(ns),
            BuildDomainSoaStatus(soa)
        };

        var webRegistrationChecks = new[] {
            BuildHttpStatus(http),
            BuildCertificateStatus(certificate),
            BuildSecurityTxtStatus(securityTxt),
            BuildRdapStatus(rdap),
            BuildDnsblStatus(dnsbl),
            BuildSubdomainStatus(subdomains)
        };

        var highlights = new List<string>();
        highlights.AddRange(summary.Hints ?? Array.Empty<string>());
        if (dnsInventory.MailProvider != Providers.Email.MailProviderKind.Unknown) {
            highlights.Add("Mail provider: " + dnsInventory.MailProvider);
        }
        if (dnsInventory.Provider != Providers.Dns.DnsProvider.Unknown) {
            highlights.Add("DNS provider: " + dnsInventory.Provider);
        }
        if (http.IsReachable) {
            highlights.Add($"Web posture: grade {http.Grade}");
        }
        if (subdomains.SubdomainCount > 0) {
            highlights.Add($"Discovered {subdomains.SubdomainCount} subdomain(s).");
        }

        return new DomainOverviewInfo {
            Subject = subject,
            Summary = summary,
            TotalAssessments = infoCount + warningCount + errorCount,
            InfoCount = infoCount,
            WarningCount = warningCount,
            ErrorCount = errorCount,
            DnsProvider = dnsInventory.Provider.ToString(),
            MailProvider = dnsInventory.MailProvider.ToString(),
            DetectedApplicationCount = dnsInventory.DetectedDnsApplications.Count,
            HttpGrade = http.Grade.ToString(),
            HttpReachable = http.IsReachable,
            SecurityTxtPublished = securityTxt.RecordPresent,
            DaysUntilExpiration = rdap.DaysUntilExpiration,
            SubdomainCount = subdomains.SubdomainCount,
            Spf = spf,
            Dkim = dkim,
            Dmarc = dmarc,
            Mx = failures.Evidence(HealthCheckType.MX, mx),
            Mtasts = failures.Evidence(HealthCheckType.MTASTS, mtasts),
            TlsRpt = failures.Evidence(HealthCheckType.TLSRPT, tlsRpt),
            Bimi = failures.Evidence(HealthCheckType.BIMI, bimi),
            Caa = failures.Evidence(HealthCheckType.CAA, caa),
            Dane = dane,
            Dnssec = dnssec,
            Ns = ns,
            Soa = failures.Evidence(HealthCheckType.SOA, soa),
            Http = http,
            Certificate = certificate,
            SecurityTxt = securityTxt,
            Rdap = rdap,
            Dnsbl = failures.Evidence(HealthCheckType.DNSBL, dnsbl),
            Subdomains = subdomains,
            DetectedApplications = dnsInventory.DetectedDnsApplications ?? Array.Empty<DetectedDnsApplication>(),
            SubdomainSample = (subdomains.Subdomains ?? Array.Empty<SubdomainDiscoveryEntry>()).Select(static item => item.Name).Where(static item => !string.IsNullOrWhiteSpace(item)).Take(12).ToArray(),
            MailDnsChecks = failures.Apply(mailDnsChecks),
            WebRegistrationChecks = failures.Apply(webRegistrationChecks),
            Highlights = highlights.Where(static value => !string.IsNullOrWhiteSpace(value)).Distinct(StringComparer.OrdinalIgnoreCase).ToArray(),
            Assessments = assessments.ToArray(),
            Recommendations = OverviewRecommendationFilter.ForProblems(assessments),
            Positives = OverviewRecommendationFilter.ForPositives(assessments)
        };
    }

    private static DomainSummary BuildDomainSummary(
        SpfRecordInfo spf,
        IReadOnlyList<DkimRecordInfo> dkim,
        DmarcRecordInfo dmarc,
        MxInfo mx,
        DnsSecInfo dnssec,
        RdapInfo rdap,
        OverviewQueryFailures failures) {
        var spfValid = spf.SpfRecordExists &&
                       spf.StartsCorrectly &&
                       !spf.ExceedsDnsLookups &&
                       !spf.ExceedsVoidLookups &&
                       !spf.MultipleSpfRecords &&
                       !spf.PermError;

        var dmarcValid = dmarc.DmarcRecordExists &&
                         dmarc.StartsCorrectly &&
                         dmarc.IsPolicyValid &&
                         dmarc.IsPctValid &&
                         dmarc.HasMandatoryTags &&
                         !dmarc.MultipleRecords &&
                         !dmarc.ExceedsCharacterLimit &&
                         dmarc.ValidDkimAlignment &&
                         dmarc.ValidSpfAlignment;

        var dkimValid = dkim.Any(static item =>
            item.DkimRecordExists && !item.MultipleRecords && item.VersionValid && item.PublicKeyExists &&
            item.ValidPublicKey && item.ValidKeyLength && item.ValidKeyType && item.ValidFlags);

        var hints = new List<string>();
        AddHintIfNeeded(hints, !spfValid && !spf.DnsQueryFailed, HealthCheckType.SPF);
        AddHintIfNeeded(hints, !dmarcValid && (!dmarc.DnsQueryFailed || dmarc.DmarcRecordExists), HealthCheckType.DMARC);
        AddHintIfNeeded(hints, !dkimValid && !failures.Contains(HealthCheckType.DKIM), HealthCheckType.DKIM);
        AddHintIfNeeded(hints, !mx.MxRecordExists && !failures.Contains(HealthCheckType.MX), HealthCheckType.MX);
        AddHintIfNeeded(hints, !dnssec.ChainValid, HealthCheckType.DNSSEC);

        var daysUntilExpiration = rdap.DaysUntilExpiration ?? 0;
        var isExpired = rdap.RecordAvailable && daysUntilExpiration < 0;
        var expiresSoon = rdap.RecordAvailable && daysUntilExpiration >= 0 && daysUntilExpiration <= 30;
        if (isExpired || expiresSoon) {
            hints.Add("Renew the domain registration.");
        }

        return new DomainSummary {
            HasSpfRecord = spf.SpfRecordExists,
            SpfDnsQueryFailed = spf.DnsQueryFailed,
            SpfValid = spfValid,
            HasDmarcRecord = dmarc.DmarcRecordExists,
            DmarcDnsQueryFailed = dmarc.DnsQueryFailed,
            DmarcPolicy = dmarc.Policy ?? string.Empty,
            DmarcValid = dmarcValid,
            HasDkimRecord = dkim.Any(static item => item.DkimRecordExists),
            DkimValid = dkimValid,
            HasMxRecord = mx.MxRecordExists,
            DnsSecValid = dnssec.ChainValid,
            DnsSecKeyExpiresSoon = dnssec.KeyExpiresSoon,
            IsPublicSuffix = false,
            ExpiryDate = rdap.ExpiryDate ?? string.Empty,
            DaysUntilExpiration = rdap.DaysUntilExpiration,
            ExpiresSoon = expiresSoon,
            IsExpired = isExpired,
            RegistrarLocked = false,
            PrivacyProtected = false,
            Hints = hints.ToArray()
        };
    }

    private static void AddHintIfNeeded(List<string> hints, bool condition, HealthCheckType type) {
        if (!condition) {
            return;
        }

        var hint = CheckDescriptions.Get(type)?.Remediation;
        if (!string.IsNullOrWhiteSpace(hint)) {
            hints.Add(hint!);
        }
    }

    private static AggregateCheckStatusInfo BuildDomainSpfStatus(SpfRecordInfo info) => new AggregateCheckStatusInfo {
        Key = "spf",
        Label = "SPF",
        State = info.DnsQueryFailed ? AggregateCheckState.Warning : !info.SpfRecordExists ? AggregateCheckState.Fail : info.ErrorCount > 0 || info.PermError ? AggregateCheckState.Fail : info.WarningCount > 0 ? AggregateCheckState.Warning : AggregateCheckState.Pass,
        Value = info.DnsQueryFailed ? "Query failed" : !info.SpfRecordExists ? "Missing" : info.AllMechanism ?? "Published",
        Detail = info.DnsQueryFailed ? "DNS lookup failed; SPF policy presence was not established." : info.SpfRecordExists ? $"{info.DnsLookupsCount}/10 lookups" : "No SPF policy published."
    };

    private static AggregateCheckStatusInfo BuildDomainDkimStatus(IReadOnlyList<DkimRecordInfo> selectors) => new AggregateCheckStatusInfo {
        Key = "dkim",
        Label = "DKIM",
        State = selectors.Count == 0 ? AggregateCheckState.Fail : selectors.Any(static item => item.ErrorCount > 0) ? AggregateCheckState.Fail : selectors.Any(static item => item.WarningCount > 0 || item.WeakKey) ? AggregateCheckState.Warning : AggregateCheckState.Pass,
        Value = selectors.Count == 0 ? "Missing" : $"{selectors.Count(static item => item.ValidPublicKey && !item.WeakKey)}/{selectors.Count} valid",
        Detail = selectors.Count == 0 ? "No selectors were discovered." : string.Join(", ", selectors.Select(static item => item.Selector).Take(3))
    };

    private static AggregateCheckStatusInfo BuildDomainDmarcStatus(DmarcRecordInfo info) => new AggregateCheckStatusInfo {
        Key = "dmarc",
        Label = "DMARC",
        State = info.DnsQueryFailed && !info.DmarcRecordExists ? AggregateCheckState.Warning : !info.DmarcRecordExists || info.ErrorCount > 0 || !info.IsPolicyValid ? AggregateCheckState.Fail : info.DnsQueryFailed || info.WarningCount > 0 || info.WeakPolicy ? AggregateCheckState.Warning : AggregateCheckState.Pass,
        Value = info.DnsQueryFailed && !info.DmarcRecordExists ? "Query failed" : !info.DmarcRecordExists ? "Missing" : string.IsNullOrWhiteSpace(info.Policy) ? "Published" : info.Policy.ToUpperInvariant(),
        Detail = info.DnsQueryFailed ? info.DmarcRecordExists ? "DMARC policy is published, but a DNS lookup needed for full evaluation failed." : "DNS lookup failed; DMARC policy presence was not established." : info.DmarcRecordExists ? $"{info.MailtoRua.Count + info.HttpRua.Count} report target(s)" : "No DMARC policy published."
    };

    private static AggregateCheckStatusInfo BuildDomainMxStatus(MxInfo info) => new AggregateCheckStatusInfo {
        Key = "mx",
        Label = "MX",
        State = !info.MxRecordExists ? AggregateCheckState.Fail : info.ErrorCount > 0 ? AggregateCheckState.Fail : info.WarningCount > 0 ? AggregateCheckState.Warning : AggregateCheckState.Pass,
        Value = info.MxRecordExists ? $"{info.MxRecords.Count} record(s)" : "Missing",
        Detail = info.MxRecordExists ? (info.ProviderPrimary ?? "Provider unknown") : "No MX routes published."
    };

    private static AggregateCheckStatusInfo BuildDomainMtastsStatus(MtastsInfo info) => new AggregateCheckStatusInfo {
        Key = "mta-sts",
        Label = "MTA-STS",
        State = !info.PolicyPresent ? AggregateCheckState.Fail : info.ErrorCount > 0 || !info.PolicyValid ? AggregateCheckState.Fail : info.WarningCount > 0 || !info.DnsRecordPresent ? AggregateCheckState.Warning : AggregateCheckState.Pass,
        Value = !info.PolicyPresent ? "Missing" : info.Mode ?? "Published",
        Detail = info.PolicyPresent ? $"{info.MxPatterns?.Count ?? 0} MX pattern(s)" : "No MTA-STS policy published."
    };

    private static AggregateCheckStatusInfo BuildDomainTlsRptStatus(TlsRptInfo info) => new AggregateCheckStatusInfo {
        Key = "tls-rpt",
        Label = "TLS-RPT",
        State = !info.TlsRptRecordExists ? AggregateCheckState.Fail : info.ErrorCount > 0 || !info.PolicyValid ? AggregateCheckState.Fail : info.WarningCount > 0 ? AggregateCheckState.Warning : AggregateCheckState.Pass,
        Value = !info.TlsRptRecordExists ? "Missing" : $"{info.MailtoRua.Count + info.HttpRua.Count} endpoint(s)",
        Detail = info.TlsRptRecordExists ? "TLS reporting configured." : "No TLS reporting record published."
    };

    private static AggregateCheckStatusInfo BuildDomainBimiStatus(BimiRecordInfo info) => new AggregateCheckStatusInfo {
        Key = "bimi",
        Label = "BIMI",
        State = !info.BimiRecordExists ? AggregateCheckState.Fail : info.ErrorCount > 0 || info.InvalidLocation ? AggregateCheckState.Fail : info.WarningCount > 0 ? AggregateCheckState.Warning : AggregateCheckState.Pass,
        Value = !info.BimiRecordExists ? "Missing" : info.ValidVmc ? "VMC present" : "Indicator only",
        Detail = info.BimiRecordExists ? (info.Location ?? "BIMI record published.") : "No BIMI record published."
    };

    private static AggregateCheckStatusInfo BuildDomainCaaStatus(CaaInfo info) => new AggregateCheckStatusInfo {
        Key = "caa",
        Label = "CAA",
        State = info.ValidRecords == 0 ? AggregateCheckState.Info : info.ErrorCount > 0 || info.InvalidRecords > 0 ? AggregateCheckState.Fail : info.WarningCount > 0 ? AggregateCheckState.Warning : AggregateCheckState.Pass,
        Value = info.ValidRecords > 0 ? $"{info.ValidRecords} valid" : "Missing",
        Detail = info.ValidRecords > 0 ? $"{info.CanIssueCertificatesForDomain.Count} issuer authorization(s)" : "No CAA restrictions published."
    };

    private static AggregateCheckStatusInfo BuildDomainDaneStatus(DaneRecordInfo info) => new AggregateCheckStatusInfo {
        Key = "dane",
        Label = "DANE",
        State = info.HasAuthenticationFailures || info.ErrorCount > 0 ? AggregateCheckState.Fail : info.DnsQueryFailed ? AggregateCheckState.Warning : info.NumberOfRecords == 0 ? AggregateCheckState.Info : DaneAuthenticationCheckState(info),
        Value = info.NumberOfRecords > 0 ? $"{info.ValidRecordCount} valid" : info.DnsQueryFailed ? "Query failed" : "Missing",
        Detail = info.DnsQueryFailed ? "DNS lookup failed; TLSA coverage was not established for every service." : info.NumberOfRecords > 0 ? $"{info.RecommendedRecordCount} recommended TLSA record(s)" : "No TLSA records published."
    };

    private static AggregateCheckStatusInfo BuildDomainDnssecStatus(DnsSecInfo info) => new AggregateCheckStatusInfo {
        Key = "dnssec",
        Label = "DNSSEC",
        State = info.ValidationStatus switch {
            DnssecValidationStatus.Secure => info.KeyExpiresSoon ? AggregateCheckState.Warning : AggregateCheckState.Pass,
            DnssecValidationStatus.Bogus => AggregateCheckState.Fail,
            DnssecValidationStatus.Insecure => AggregateCheckState.Info,
            _ => AggregateCheckState.Unknown
        },
        Value = info.ValidationStatus.ToString(),
        Detail = $"Zone {info.ValidatedZone}; {info.DsRecords.Count} DS, {info.DnsKeys.Count} DNSKEY"
    };

    private static AggregateCheckStatusInfo BuildDomainSoaStatus(SoaInfo info) => new AggregateCheckStatusInfo {
        Key = "soa",
        Label = "SOA",
        State = !info.RecordExists ? AggregateCheckState.Fail : info.ErrorCount > 0 ? AggregateCheckState.Fail : info.WarningCount > 0 ? AggregateCheckState.Warning : AggregateCheckState.Pass,
        Value = info.RecordExists ? info.SerialNumber.ToString() : "Missing",
        Detail = info.RecordExists ? $"{info.PrimaryNameServer} / refresh {info.Refresh}s" : "No SOA record published."
    };

    private static AggregateCheckStatusInfo BuildHttpStatus(HttpInfo info) => new AggregateCheckStatusInfo {
        Key = "http",
        Label = "HTTP",
        State = !info.IsReachable ? AggregateCheckState.Fail : info.ErrorCount > 0 ? AggregateCheckState.Fail : info.WarningCount > 0 ? AggregateCheckState.Warning : AggregateCheckState.Pass,
        Value = !info.IsReachable ? info.StatusCode is { } code ? $"HTTP {code}" : "Offline" : $"Grade {info.Grade}",
        Detail = info.IsReachable ? $"Status {(info.StatusCode?.ToString() ?? "?")} / HSTS {(info.HstsPresent ? "on" : "off")}" : (info.FailureReason ?? "Host was not reachable.")
    };

    private static AggregateCheckStatusInfo BuildCertificateStatus(CertificateInfo info) => new AggregateCheckStatusInfo {
        Key = "cert",
        Label = "Certificate",
        State = !info.IsReachable ? AggregateCheckState.Fail : info.ErrorCount > 0 || !info.IsValid ? AggregateCheckState.Fail : info.WarningCount > 0 || info.WeakKey ? AggregateCheckState.Warning : AggregateCheckState.Pass,
        Value = !info.IsReachable ? "Missing" : (string.IsNullOrWhiteSpace(info.TlsProtocol) ? "Present" : info.TlsProtocol),
        Detail = info.IsReachable ? (info.ValidTo.HasValue ? $"Expires {info.ValidTo.Value:yyyy-MM-dd}" : "Certificate published.") : "No TLS certificate was obtained."
    };

    private static AggregateCheckStatusInfo BuildSecurityTxtStatus(SecurityTxtInfo info) => new AggregateCheckStatusInfo {
        Key = "security-txt",
        Label = "Security.txt",
        State = !info.RecordPresent ? AggregateCheckState.Fail : info.ErrorCount > 0 || !info.RecordValid ? AggregateCheckState.Fail : info.WarningCount > 0 ? AggregateCheckState.Warning : AggregateCheckState.Pass,
        Value = info.RecordPresent ? "Published" : "Missing",
        Detail = info.RecordPresent ? $"{info.ContactEmail.Count + info.ContactWebsite.Count} contact(s)" : "No security.txt disclosure file found."
    };

    private static AggregateCheckStatusInfo BuildRdapStatus(RdapInfo info) => new AggregateCheckStatusInfo {
        Key = "rdap",
        Label = "RDAP",
        State = !info.RecordAvailable ? AggregateCheckState.Fail : info.ErrorCount > 0 || info.HasHoldStatus ? AggregateCheckState.Fail : info.WarningCount > 0 ? AggregateCheckState.Warning : AggregateCheckState.Pass,
        Value = !info.RecordAvailable ? "Unavailable" : (info.DaysUntilExpiration.HasValue ? $"{info.DaysUntilExpiration.Value} days" : "Available"),
        Detail = info.RecordAvailable ? (info.Registrar ?? "Registrar unknown") : "Registration data was not available."
    };

    private static AggregateCheckStatusInfo BuildDnsblStatus(DnsblInfo info) => new AggregateCheckStatusInfo {
        Key = "dnsbl",
        Label = "DNSBL",
        State = info.HostsListed > 0 ? AggregateCheckState.Fail : info.ErrorCount > 0 ? AggregateCheckState.Fail : info.WarningCount > 0 ? AggregateCheckState.Warning : AggregateCheckState.Pass,
        Value = info.HostsListed > 0 ? $"{info.HostsListed} listed" : info.Status == "Incomplete" ? "Incomplete" : "Clear",
        Detail = $"{info.Targets.Count} target(s), {info.Listings.Count} listing(s)"
    };

    private static AggregateCheckStatusInfo BuildSubdomainStatus(SubdomainsInfo info) => new AggregateCheckStatusInfo {
        Key = "subdomains",
        Label = "Subdomains",
        State = info.ErrorCount > 0 ? AggregateCheckState.Fail : info.WarningCount > 0 ? AggregateCheckState.Warning : AggregateCheckState.Info,
        Value = $"{info.SubdomainCount} found",
        Detail = $"{info.ResolvesCount} resolve, {info.DoesNotResolveCount} do not"
    };
}

/// <summary>Provides domain overview info functionality.</summary>
public sealed class DomainOverviewInfo {
    /// <summary>Gets or sets the subject value.</summary>
    public string Subject { get; set; } = string.Empty;
    /// <summary>Gets or sets the is partial value.</summary>
    public bool IsPartial { get; set; }
    /// <summary>Gets or sets the is browser limited value.</summary>
    public bool IsBrowserLimited { get; set; }
    /// <summary>Gets or sets the served from cache value.</summary>
    public bool ServedFromCache { get; set; }
    /// <summary>Gets or sets the stage label value.</summary>
    public string StageLabel { get; set; } = string.Empty;
    /// <summary>Gets or sets the generated at utc value.</summary>
    public DateTimeOffset GeneratedAtUtc { get; set; }
    /// <summary>Gets or sets the completed at utc value.</summary>
    public DateTimeOffset? CompletedAtUtc { get; set; }
    /// <summary>Gets or sets the summary value.</summary>
    public DomainSummary Summary { get; set; } = new DomainSummary();
    /// <summary>Gets or sets the total assessments value.</summary>
    public int TotalAssessments { get; set; }
    /// <summary>Gets or sets the info count value.</summary>
    public int InfoCount { get; set; }
    /// <summary>Gets or sets the warning count value.</summary>
    public int WarningCount { get; set; }
    /// <summary>Gets or sets the error count value.</summary>
    public int ErrorCount { get; set; }
    /// <summary>Gets or sets the dns provider value.</summary>
    public string DnsProvider { get; set; } = string.Empty;
    /// <summary>Gets or sets the mail provider value.</summary>
    public string MailProvider { get; set; } = string.Empty;
    /// <summary>Gets or sets the detected application count value.</summary>
    public int DetectedApplicationCount { get; set; }
    /// <summary>Gets or sets the http grade value.</summary>
    public string HttpGrade { get; set; } = string.Empty;
    /// <summary>Gets or sets the http reachable value.</summary>
    public bool HttpReachable { get; set; }
    /// <summary>Gets or sets the security txt published value.</summary>
    public bool SecurityTxtPublished { get; set; }
    /// <summary>Gets or sets the days until expiration value.</summary>
    public int? DaysUntilExpiration { get; set; }
    /// <summary>Gets or sets the subdomain count value.</summary>
    public int SubdomainCount { get; set; }
    /// <summary>Gets or sets the spf value.</summary>
    public SpfRecordInfo? Spf { get; set; }
    /// <summary>Gets or sets the dkim value.</summary>
    public IReadOnlyList<DkimRecordInfo> Dkim { get; set; } = Array.Empty<DkimRecordInfo>();
    /// <summary>Gets or sets the dmarc value.</summary>
    public DmarcRecordInfo? Dmarc { get; set; }
    /// <summary>Gets or sets the mx value.</summary>
    public MxInfo? Mx { get; set; }
    /// <summary>Gets or sets the mtasts value.</summary>
    public MtastsInfo? Mtasts { get; set; }
    /// <summary>Gets or sets the tls rpt value.</summary>
    public TlsRptInfo? TlsRpt { get; set; }
    /// <summary>Gets or sets the bimi value.</summary>
    public BimiRecordInfo? Bimi { get; set; }
    /// <summary>Gets or sets the caa value.</summary>
    public CaaInfo? Caa { get; set; }
    /// <summary>Gets or sets the dane value.</summary>
    public DaneRecordInfo? Dane { get; set; }
    /// <summary>Gets or sets the dnssec value.</summary>
    public DnsSecInfo? Dnssec { get; set; }
    /// <summary>Gets or sets the ns value.</summary>
    public NsInfo? Ns { get; set; }
    /// <summary>Gets or sets the soa value.</summary>
    public SoaInfo? Soa { get; set; }
    /// <summary>Gets or sets the http value.</summary>
    public HttpInfo? Http { get; set; }
    /// <summary>Gets or sets the certificate value.</summary>
    public CertificateInfo? Certificate { get; set; }
    /// <summary>Gets or sets the security txt value.</summary>
    public SecurityTxtInfo? SecurityTxt { get; set; }
    /// <summary>Gets or sets the rdap value.</summary>
    public RdapInfo? Rdap { get; set; }
    /// <summary>Gets or sets the dnsbl value.</summary>
    public DnsblInfo? Dnsbl { get; set; }
    /// <summary>Gets or sets the subdomains value.</summary>
    public SubdomainsInfo? Subdomains { get; set; }
    /// <summary>Gets or sets the pending sections value.</summary>
    public IReadOnlyList<string> PendingSections { get; set; } = Array.Empty<string>();
    /// <summary>Gets or sets the unavailable sections value.</summary>
    public IReadOnlyList<string> UnavailableSections { get; set; } = Array.Empty<string>();
    /// <summary>Gets or sets the detected applications value.</summary>
    public IReadOnlyList<DetectedDnsApplication> DetectedApplications { get; set; } = Array.Empty<DetectedDnsApplication>();
    /// <summary>Gets or sets the subdomain sample value.</summary>
    public IReadOnlyList<string> SubdomainSample { get; set; } = Array.Empty<string>();
    /// <summary>Gets or sets the mail dns checks value.</summary>
    public IReadOnlyList<AggregateCheckStatusInfo> MailDnsChecks { get; set; } = Array.Empty<AggregateCheckStatusInfo>();
    /// <summary>Gets or sets the web registration checks value.</summary>
    public IReadOnlyList<AggregateCheckStatusInfo> WebRegistrationChecks { get; set; } = Array.Empty<AggregateCheckStatusInfo>();
    /// <summary>Gets or sets the highlights value.</summary>
    public IReadOnlyList<string> Highlights { get; set; } = Array.Empty<string>();
    /// <summary>Gets or sets the assessments value.</summary>
    public IReadOnlyList<Assessment> Assessments { get; set; } = Array.Empty<Assessment>();
    /// <summary>Gets or sets the recommendations value.</summary>
    public IReadOnlyList<RecommendationAdvice> Recommendations { get; set; } = Array.Empty<RecommendationAdvice>();
    /// <summary>Gets or sets the positives value.</summary>
    public IReadOnlyList<RecommendationAdvice> Positives { get; set; } = Array.Empty<RecommendationAdvice>();
}
