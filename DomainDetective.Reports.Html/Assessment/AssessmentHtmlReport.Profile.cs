using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using DomainDetective.Reports;
using static DomainDetective.Reports.AssessmentReportWording;
using HtmlForgeX;
using Severity = HtmlForgeX.AssessmentSeverity;

namespace DomainDetective.Reports.Html;

/// <summary>
/// The domain profile: one summary per area, drawn from the checks' own metrics, facts and evidence, above the list
/// of every check. Areas without a summary still list their checks, so new checks need no layout work.
/// </summary>
public static partial class AssessmentHtmlReport {
    private static void RenderDomainProfile(AssessmentReportSection section, DomainAssessment domain, CheckIds ids, DateTimeOffset generatedAt) {
        CheckAssessment? Check(string key) => domain.Checks.FirstOrDefault(c => c.Key == key);
        string? Link(CheckAssessment? check) => check == null ? null : ids.Check(domain, check);

        CheckAssessment? spf = Check("spf"), dkim = Check("dkim"), dmarc = Check("dmarc"), bimi = Check("bimi");
        CheckAssessment? mx = Check("mx"), mtasts = Check("mtasts"), tlsrpt = Check("tlsrpt"), dane = Check("dane");
        if (spf != null || dkim != null || dmarc != null) {
            section.ReportPanel(panel => {
                panel.Title("Can anyone send as " + domain.Domain + "?").TitleIcon(TablerIconType.MailShare)
                    .Subtitle("How a receiving server decides, left to right. Open a step for its check.");
                panel.AssessmentFlow(flow => {
                    flow.Label("Outbound mail authentication");
                    if (spf != null) {
                        flow.Step("SPF · who may send", Metric(spf, "Ends with") ?? OutcomeLabel(spf.Outcome), OutcomeSeverity(spf.Outcome), s => s
                            .Caption(JoinText(Suffix(Metric(spf, "DNS lookups"), "lookups"), Suffix(Metric(spf, "Authorized addresses"), "addresses"), Fact(spf, "Sending services")))
                            .Link(Link(spf)));
                    }
                    if (dkim != null) {
                        flow.Step("DKIM · signed by", Suffix(Metric(dkim, "Selectors found"), "keys") ?? OutcomeLabel(dkim.Outcome), OutcomeSeverity(dkim.Outcome), s => {
                            s.Link(Link(dkim));
                            foreach (List<string> row in TableRows(dkim, "Selectors").Take(4)) {
                                string note = Cell(row, 4);
                                s.Line(JoinText(Cell(row, 0), Cell(row, 1), note) ?? string.Empty, Has(note, "weak") ? Severity.Elevated : null);
                            }
                        });
                    }
                    if (dmarc != null) {
                        flow.Step("DMARC · policy", Metric(dmarc, "Policy") ?? Metric(dmarc, "Record") ?? OutcomeLabel(dmarc.Outcome), PolicySeverity(Metric(dmarc, "Policy"), dmarc.Outcome), s => s
                            .Caption(JoinText(Prefix("subdomains", Metric(dmarc, "Subdomains")), Prefix("applied to", Metric(dmarc, "Applied to")), Prefix("alignment", Metric(dmarc, "Alignment"))))
                            .Emphasis()
                            .Link(Link(dmarc)));
                        List<List<string>> destinations = TableRows(dmarc, "Report destinations");
                        if (destinations.Count > 0) {
                            flow.Step("Reports go to", Metric(dmarc, "Aggregate reports") ?? destinations.Count.ToString(CultureInfo.InvariantCulture), null, s => {
                                s.Link(Link(dmarc));
                                foreach (List<string> row in destinations.Take(4)) {
                                    string authorization = Cell(row, 2);
                                    s.Line(JoinText(MiddleShorten(Cell(row, 1), 36), AuthorizationText(authorization)) ?? string.Empty,
                                        Has(authorization, "missing") || string.Equals(authorization, "No", StringComparison.OrdinalIgnoreCase) || Has(authorization, "not published") ? Severity.Elevated : null);
                                }
                            });
                        }
                    }
                    if (bimi != null) {
                        flow.Step("BIMI · brand logo", Metric(bimi, "Logo") ?? Metric(bimi, "Record") ?? OutcomeLabel(bimi.Outcome), OutcomeSeverity(bimi.Outcome), s => s
                            .Caption(Fact(bimi, "Logo problem") ?? TopFinding(bimi))
                            .Link(Link(bimi)));
                    }
                });
                if (mx != null || mtasts != null || tlsrpt != null || dane != null) {
                    panel.Add(new HtmlTag("h4").Value("How mail reaches " + domain.Domain));
                    panel.AssessmentFlow(flow => {
                        flow.Label("Inbound mail transport");
                        if (mx != null) {
                            flow.Step("MX · mail servers", !mx.EvidenceComplete && Metric(mx, "Provider") == null ? OutcomeLabel(CheckOutcome.Incomplete) : Metric(mx, "Provider") ?? Suffix(Metric(mx, "Mail servers"), "servers") ?? OutcomeLabel(mx.Outcome), OutcomeSeverity(mx.Outcome), s => {
                                s.Caption(mx.EvidenceComplete ? JoinText(Suffix(Metric(mx, "Mail servers"), "servers"), Prefix("IPv6", Metric(mx, "IPv6")), Prefix("backup", Metric(mx, "Backup server"))) : "Some mail-server lookups did not finish.").Link(Link(mx));
                                foreach (List<string> row in TableRows(mx, "Mail servers").Take(3)) s.Line(JoinText(Cell(row, 0), Cell(row, 1)) ?? string.Empty);
                            });
                        }
                        if (mtasts != null) {
                            flow.Step("MTA-STS · TLS required", Metric(mtasts, "Mode") ?? Metric(mtasts, "Policy") ?? OutcomeLabel(mtasts.Outcome), PolicySeverity(Metric(mtasts, "Mode"), mtasts.Outcome), s => s
                                .Caption(TopFinding(mtasts))
                                .Link(Link(mtasts)));
                        }
                        if (tlsrpt != null) {
                            flow.Step("TLS-RPT · failure reports", Suffix(Metric(tlsrpt, "Report addresses"), "addresses") ?? Metric(tlsrpt, "Record") ?? OutcomeLabel(tlsrpt.Outcome), OutcomeSeverity(tlsrpt.Outcome), s => {
                                s.Link(Link(tlsrpt));
                                foreach (string item in ListItems(tlsrpt, "Report addresses").Take(2)) s.Line(item);
                            });
                        }
                        if (dane != null) {
                            string records = Fact(dane, "Number of records") ?? "0";
                            flow.Step("DANE · pinned keys", !dane.EvidenceComplete ? OutcomeLabel(CheckOutcome.Incomplete) : records == "0" ? "none" : records + " records", OutcomeSeverity(dane.Outcome), s => s
                                .Caption(TopFinding(dane))
                                .Link(Link(dane)));
                        }
                    });
                }
            });
        }

        CheckAssessment? dnssec = Check("dnssec"), ns = Check("ns"), caa = Check("caa"), cert = Check("cert"), http = Check("http"), ttl = Check("ttl");
        // A website-only run carries the post-quantum result on the website check instead of a certificate check, and a
        // certificate check collected without the probe leaves it there too.
        CheckAssessment? site = HasReadiness(cert) ? null : Check("website");
        bool dns = dnssec != null || ns != null || caa != null;
        bool web = cert != null || http != null || site != null;
        if (dns || web) {
            section.ReportSplit(split => {
                split.Ratio(ReportSplitRatio.Equal);
                if (dns) split.Main(main => main.ReportPanel(panel => {
                    panel.Title("DNS foundation").TitleIcon(TablerIconType.Sitemap);
                    if (dnssec != null) {
                        string status = Fact(dnssec, "Validation status") ?? OutcomeLabel(dnssec.Outcome);
                        bool secure = string.Equals(status, "Secure", StringComparison.OrdinalIgnoreCase);
                        Severity tone = secure ? Severity.Good : OutcomeSeverity(dnssec.Outcome);
                        string tld = domain.Domain.IndexOf('.') >= 0 ? domain.Domain.Substring(domain.Domain.LastIndexOf('.') + 1) : domain.Domain;
                        // The chain is three names; one line of chips says it without a card per dot.
                        panel.AssessmentChips(chips => chips
                            .Label("DNSSEC chain of trust · " + (dnssec.EvidenceComplete ? status.ToLowerInvariant() : "couldn't check"))
                            .Chip("root", secure ? Severity.Good : null, Link(dnssec))
                            .Chip(tld, secure ? Severity.Good : null, Link(dnssec))
                            .Chip(domain.Domain + (dnssec.EvidenceComplete && Fact(dnssec, "DS match") is { } ds ? " · DS " + (ds == "Yes" ? "matches" : "does not match") : string.Empty), tone, Link(dnssec)));
                    }
                    if (ns != null) {
                        panel.AssessmentChips(chips => {
                            chips.Label("Name servers");
                            foreach (string server in ListItems(ns, "NS records").Take(8)) chips.Chip(server, null, Link(ns));
                        });
                    }
                    if (caa != null) {
                        string[] allowed = ListItems(caa, "Can issue certificates for domain").ToArray();
                        string[] wildcard = ListItems(caa, "Can issue wildcard certificates for domain").ToArray();
                        panel.AssessmentChips(chips => {
                            chips.Label("Captured certificate authority policy (CAA)");
                            if (!caa.EvidenceComplete) chips.Chip("Policy lookup incomplete", Severity.Skipped, Link(caa));
                            foreach (string issuer in allowed) chips.Chip(issuer + " · general issuance", null, Link(caa));
                            foreach (string issuer in wildcard) chips.Chip(issuer + " · wildcard issuance", null, Link(caa));
                            if (allowed.Length == 0 && wildcard.Length == 0) chips.Chip("No issuer names captured; inspect the CAA evidence", null, Link(caa));
                        });
                    }
                    if (ttl != null && TopFinding(ttl) is { } ttlNote) {
                        panel.AssessmentChips(chips => chips.Label("Record lifetimes").Chip(ttlNote, OutcomeSeverity(ttl.Outcome), Link(ttl)));
                    }
                }));
                if (web) split.Aside(aside => aside.ReportPanel(panel => {
                    panel.Title("Web front door").TitleIcon(TablerIconType.World);
                    if (cert != null && ParseUtc(Fact(cert, "Valid from")) is { } from && ParseUtc(Fact(cert, "Valid to")) is { } to) {
                        panel.AssessmentLifetime("Certificate lifetime", from, to, generatedAt, lifetime => lifetime
                            .Caption(JoinText(ListItems(cert, "Subject alternative names").Take(3).DefaultIfEmpty(Fact(cert, "Certificate subject") ?? string.Empty).ToArray().Aggregate((a, b) => a + ", " + b),
                                ServedIssuer(cert), LeafKey(cert) ?? JoinText(Fact(cert, "Key algorithm"), Fact(cert, "Key size"))))
                            .Link(Link(cert)));
                    }
                    if (cert != null) {
                        panel.AssessmentChips(chips => {
                            chips.Label("Protocols offered");
                            ProtocolChip(chips, cert, "Supports tls10", "TLS 1.0", legacy: true, Link(cert));
                            ProtocolChip(chips, cert, "Supports tls11", "TLS 1.1", legacy: true, Link(cert));
                            ProtocolChip(chips, cert, "Supports tls12", "TLS 1.2", legacy: false, Link(cert));
                            ProtocolChip(chips, cert, "Supports tls13", "TLS 1.3", legacy: false, Link(cert));
                            ProtocolChip(chips, cert, "Http2 supported", "HTTP/2", legacy: false, Link(cert));
                            ProtocolChip(chips, cert, "Http3 supported", "HTTP/3", legacy: false, Link(cert));
                            PostQuantumChip(chips, cert, Link(cert));
                        });
                    }
                    if (site != null && HasReadiness(site)) {
                        panel.AssessmentChips(chips => {
                            chips.Label("Key exchange");
                            PostQuantumChip(chips, site, Link(site));
                        });
                    }
                    if (http != null) {
                        string[] present = TableRows(http, "Security headers").Select(static r => Cell(r, 0)).Where(static h => h.Length > 0).ToArray();
                        var deprecated = new HashSet<string>(ListItems(http, "Missing deprecated headers"), StringComparer.OrdinalIgnoreCase);
                        string[] missing = ListItems(http, "Missing security headers").Where(h => !deprecated.Contains(h)).ToArray();
                        if (present.Length > 0 || missing.Length > 0) {
                            panel.AssessmentChips(chips => {
                                chips.Label("Security headers");
                                foreach (string header in present) {
                                    bool shortHsts = header.Equals("Strict-Transport-Security", StringComparison.OrdinalIgnoreCase) &&
                                                     string.Equals(Fact(http, "HSTS too short"), "Yes", StringComparison.OrdinalIgnoreCase);
                                    chips.Chip(shortHsts ? header + " · too short" : header, shortHsts ? Severity.Elevated : Severity.Good, Link(http));
                                }
                                foreach (string header in missing) chips.Chip("no " + header, Severity.Low, Link(http));
                            });
                        }
                    }
                }));
            });
        }

        CheckAssessment? dnsbl = Check("dnsbl");
        if (dnsbl != null && domain.RiskProfile == null) {
            string? listed = Fact(dnsbl, "Hosts listed");
            bool complete = dnsbl.EvidenceComplete && listed != null;
            section.ReportPanel(panel => panel
                .Title("Reputation").TitleIcon(TablerIconType.ShieldCheck)
                .Subtitle("The domain and every address behind its mail servers, checked against blocklists.")
                .Settings(s => s.Flush())
                .AssessmentStats(stats => stats
                    .Stat(!complete ? OutcomeLabel(CheckOutcome.Incomplete) : listed == "0" ? "No listings observed" : listed + " listed", "Blocklist result", !complete ? Severity.Skipped : listed == "0" ? Severity.Good : Severity.High, Link(dnsbl))
                    .Stat(Fact(dnsbl, "Providers checked") ?? "-", "Blocklists checked")
                    .Stat(Fact(dnsbl, "Hosts checked") ?? "-", "Hosts and addresses checked")));
        }
    }

    private static string MiddleShorten(string text, int max) {
        if (text.Length <= max) return text;
        int at = text.IndexOf('@');
        if (at > 0 && text.Length - at < max - 4) {
            int keep = max - (text.Length - at) - 1;
            return text.Substring(0, Math.Max(3, keep)) + "…" + text.Substring(at);
        }
        int half = (max - 1) / 2;
        return text.Substring(0, half) + "…" + text.Substring(text.Length - half);
    }

    private static string? AuthorizationText(string authorization) => authorization switch {
        "" => null,
        "Not needed" => "same organisation",
        "Published" => "authorized",
        "Missing" => "authorization missing",
        "Not checked" => "authorization not checked",
        _ => authorization.ToLowerInvariant()
    };

    private static void ProtocolChip(AssessmentChipList chips, CheckAssessment cert, string factLabel, string text, bool legacy, string? link) {
        string? value = Fact(cert, factLabel);
        if (value == null) return;
        bool on = string.Equals(value, "Yes", StringComparison.OrdinalIgnoreCase);
        if (legacy) chips.Chip(on ? text + " on" : text + " off", on ? Severity.High : Severity.Good, link);
        else chips.Chip(on ? text : "no " + text, on ? Severity.Good : null, link);
    }

    // Readiness, not a protocol defect: only a server that fails the hybrid ClientHello gets a warning colour.
    private static void PostQuantumChip(AssessmentChipList chips, CheckAssessment cert, string? link) {
        string? group = TlsNamedGroups.Label(Fact(cert, "Key exchange group"));
        switch (Fact(cert, "Post-quantum status")) {
            case nameof(PostQuantumKeyExchangeStatus.Supported):
                chips.Chip("Post-quantum " + group, Severity.Good, link);
                break;
            case nameof(PostQuantumKeyExchangeStatus.NotSupported) when string.Equals(Fact(cert, "Fails a ClientHello offering X25519MLKEM768"), "Yes", StringComparison.OrdinalIgnoreCase):
                chips.Chip("Fails post-quantum ClientHello", Severity.Elevated, link);
                break;
            case nameof(PostQuantumKeyExchangeStatus.NotSupported):
                chips.Chip(group == null ? "no post-quantum" : "no post-quantum · " + group, null, link);
                break;
        }
    }

    private static string? ServedIssuer(CheckAssessment cert) {
        string? issuer = Fact(cert, "Certificate issuer");
        if (issuer == null) return null;
        // "CN=WE1, O=Google Trust Services, C=US" -> "Google Trust Services"
        string? organization = issuer.Split(',').Select(static p => p.Trim()).FirstOrDefault(static p => p.StartsWith("O=", StringComparison.OrdinalIgnoreCase))?.Substring(2);
        return string.IsNullOrWhiteSpace(organization) ? issuer : organization;
    }

    private static Severity PolicySeverity(string? policy, CheckOutcome outcome) => (policy ?? string.Empty).ToLowerInvariant() switch {
        "reject" or "enforce" => Severity.Good,
        "quarantine" or "testing" => Severity.Elevated,
        "none" => Severity.High,
        _ => OutcomeSeverity(outcome)
    };

    private static IEnumerable<string> ListItems(CheckAssessment check, string title)
        => check.Evidence.FirstOrDefault(e => string.Equals(e.Title, title, StringComparison.OrdinalIgnoreCase))?.Items ?? Enumerable.Empty<string>();

    private static List<List<string>> TableRows(CheckAssessment check, string title)
        => check.Evidence.FirstOrDefault(e => string.Equals(e.Title, title, StringComparison.OrdinalIgnoreCase))?.Rows ?? new List<List<string>>();

    private static bool HasReadiness(CheckAssessment? check) =>
        check != null && Fact(check, "Post-quantum status") is nameof(PostQuantumKeyExchangeStatus.Supported) or nameof(PostQuantumKeyExchangeStatus.NotSupported);

    // The leaf's key as the chain table describes it ("EC P-256", "RSA 2048"), so the card and the findings use one label.
    private static string? LeafKey(CheckAssessment cert) {
        CheckEvidence? chain = cert.Evidence.FirstOrDefault(static e => string.Equals(e.Title, "Chain certificates", StringComparison.OrdinalIgnoreCase));
        int column = chain?.Columns.FindIndex(static c => string.Equals(c, "Key", StringComparison.OrdinalIgnoreCase)) ?? -1;
        string? key = column < 0 || chain!.Rows.Count == 0 ? null : Cell(chain.Rows[0], column);
        return string.IsNullOrWhiteSpace(key) ? null : key;
    }

    private static string Cell(List<string> row, int index) => index < row.Count ? row[index] ?? string.Empty : string.Empty;

    private static string? JoinText(params string?[] parts) {
        string joined = string.Join(" · ", parts.Where(static p => !string.IsNullOrWhiteSpace(p)));
        return joined.Length == 0 ? null : joined;
    }

    private static string? Suffix(string? value, string suffix) {
        if (string.IsNullOrWhiteSpace(value)) return null;
        // "1 keys" reads wrong: a count of one takes the singular.
        if (value!.Trim() == "1") {
            if (suffix.EndsWith("sses", StringComparison.Ordinal)) suffix = suffix.Substring(0, suffix.Length - 2);
            else if (suffix.EndsWith("s", StringComparison.Ordinal)) suffix = suffix.Substring(0, suffix.Length - 1);
        }
        return value + " " + suffix;
    }

    private static string? Prefix(string prefix, string? value) => string.IsNullOrWhiteSpace(value) ? null : prefix + " " + value;

    private static DateTimeOffset? ParseUtc(string? text) {
        if (string.IsNullOrWhiteSpace(text)) return null;
        string[] formats = { "yyyy-MM-dd HH:mm 'UTC'", "yyyy-MM-dd HH:mm:ss 'UTC'", "yyyy-MM-dd" };
        return DateTimeOffset.TryParseExact(text!.Trim(), formats, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out DateTimeOffset value)
            ? value
            : null;
    }
}
