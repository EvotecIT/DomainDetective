using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using DomainDetective.Reports;
using static DomainDetective.Reports.AssessmentReportWording;
using HtmlForgeX;

namespace DomainDetective.Reports.Html;

/// <summary>
/// The domain profile: one summary per area, drawn from the checks' own metrics, facts and evidence, above the list
/// of every check. Areas without a summary still list their checks, so new checks need no layout work.
/// </summary>
public static partial class AssessmentHtmlReport {
    private static void RenderDomainProfile(AppPage page, DomainAssessment domain, CheckIds ids, DateTimeOffset generatedAt) {
        CheckAssessment? Check(string key) => domain.Checks.FirstOrDefault(c => c.Key == key);
        string? Link(CheckAssessment? check) => check == null ? null : "#" + ids.Check(domain, check);
        void Step(KpiStrip steps, CheckAssessment check, string label, string value, Tone tone, params string?[] details) => steps.Kpi(label, value, kpi => {
            kpi.Tone = tone;
            kpi.Target = Link(check);
            foreach (string? detail in details) if (!string.IsNullOrWhiteSpace(detail)) kpi.DetailParts.Add(detail!);
        });

        CheckAssessment? spf = Check("spf"), dkim = Check("dkim"), dmarc = Check("dmarc"), bimi = Check("bimi");
        CheckAssessment? mx = Check("mx"), mtasts = Check("mtasts"), tlsrpt = Check("tlsrpt"), dane = Check("dane");
        if (spf != null || dkim != null || dmarc != null) {
            page.Section("Can anyone send as " + domain.Domain + "?", section => {
                section.Icon = Icons.Mail;
                section.Text("How a receiving server decides, left to right. Open a step for its check.", Quiet);
                section.KpiStrip(steps => {
                    if (spf != null) {
                        Step(steps, spf, "SPF · who may send", Metric(spf, "Ends with") ?? OutcomeLabel(spf.Outcome), OutcomeTone(spf.Outcome),
                            Suffix(Metric(spf, "DNS lookups"), "lookups"), Suffix(Metric(spf, "Authorized addresses"), "addresses"), Fact(spf, "Sending services"));
                    }
                    if (dkim != null) {
                        List<List<string>> selectors = TableRows(dkim, "Selectors");
                        // Weak keys first, so a short list never hides the ones to replace.
                        string?[] lines = selectors.OrderBy(static row => Has(Cell(row, 4), "weak") ? 0 : 1).Take(4)
                            .Select(static row => WithNote(Cell(row, 0), Cell(row, 1), Cell(row, 4))).ToArray();
                        Step(steps, dkim, "DKIM · signed by", Suffix(Metric(dkim, "Selectors found"), "keys") ?? OutcomeLabel(dkim.Outcome), OutcomeTone(dkim.Outcome),
                            selectors.Count > 4 ? lines.Concat(new[] { "and " + N(selectors.Count - 4) + " more" }).ToArray() : lines);
                    }
                    if (dmarc != null) {
                        Step(steps, dmarc, "DMARC · policy", Metric(dmarc, "Policy") ?? Metric(dmarc, "Record") ?? OutcomeLabel(dmarc.Outcome), PolicyTone(Metric(dmarc, "Policy"), dmarc.Outcome),
                            Prefix("subdomains", Metric(dmarc, "Subdomains")), Prefix("applied to", Metric(dmarc, "Applied to")), Prefix("alignment", Metric(dmarc, "Alignment")));
                        List<List<string>> destinations = TableRows(dmarc, "Report destinations");
                        if (destinations.Count > 0) {
                            bool blocked = destinations.Any(static row => Has(Cell(row, 2), "missing") || Has(Cell(row, 2), "not published")
                                || string.Equals(Cell(row, 2), "No", StringComparison.OrdinalIgnoreCase));
                            Step(steps, dmarc, "Reports go to", Metric(dmarc, "Aggregate reports") ?? N(destinations.Count), blocked ? Tone.Warning : Tone.None,
                                destinations.Take(4).Select(static row => WithNote(MiddleShorten(Cell(row, 1), 36), AuthorizationText(Cell(row, 2)))).ToArray());
                        }
                    }
                    if (bimi != null) {
                        Step(steps, bimi, "BIMI · brand logo", Metric(bimi, "Logo") ?? Metric(bimi, "Record") ?? OutcomeLabel(bimi.Outcome), OutcomeTone(bimi.Outcome),
                            Fact(bimi, "Logo problem") ?? TopFinding(bimi));
                    }
                });
            });
            if (mx != null || mtasts != null || tlsrpt != null || dane != null) {
                page.Section("How mail reaches " + domain.Domain, section => section.KpiStrip(steps => {
                    if (mx != null) {
                        string? provider = Metric(mx, "Provider");
                        string value = provider ?? (mx.EvidenceComplete ? Suffix(Metric(mx, "Mail servers"), "servers") ?? OutcomeLabel(mx.Outcome) : OutcomeLabel(CheckOutcome.Incomplete));
                        var details = new List<string?>();
                        if (mx.EvidenceComplete) {
                            details.Add(Suffix(Metric(mx, "Mail servers"), "servers"));
                            details.Add(Prefix("IPv6", Metric(mx, "IPv6")));
                            details.Add(Prefix("backup", Metric(mx, "Backup server")));
                        } else {
                            details.Add("Some mail-server lookups did not finish.");
                        }
                        details.AddRange(TableRows(mx, "Mail servers").Take(3).Select(static row => WithNote(Cell(row, 1), "priority " + Cell(row, 0))));
                        Step(steps, mx, "MX · mail servers", value, OutcomeTone(mx.Outcome), details.ToArray());
                    }
                    if (mtasts != null) {
                        Step(steps, mtasts, "MTA-STS · TLS required", Metric(mtasts, "Mode") ?? Metric(mtasts, "Policy") ?? OutcomeLabel(mtasts.Outcome), PolicyTone(Metric(mtasts, "Mode"), mtasts.Outcome), TopFinding(mtasts));
                    }
                    if (tlsrpt != null) {
                        Step(steps, tlsrpt, "TLS-RPT · failure reports", Suffix(Metric(tlsrpt, "Report addresses"), "addresses") ?? Metric(tlsrpt, "Record") ?? OutcomeLabel(tlsrpt.Outcome), OutcomeTone(tlsrpt.Outcome),
                            ListItems(tlsrpt, "Report addresses").Take(2).ToArray());
                    }
                    if (dane != null) {
                        string records = Fact(dane, "Number of records") ?? "0";
                        Step(steps, dane, "DANE · pinned keys", !dane.EvidenceComplete ? OutcomeLabel(CheckOutcome.Incomplete) : records == "0" ? "none" : records + " records", OutcomeTone(dane.Outcome), TopFinding(dane));
                    }
                }));
            }
        }

        CheckAssessment? dnssec = Check("dnssec"), ns = Check("ns"), caa = Check("caa"), cert = Check("cert"), http = Check("http"), ttl = Check("ttl");
        // A website-only run carries the post-quantum result on the website check instead of a certificate check, and a
        // certificate check collected without the probe leaves it there too.
        CheckAssessment? site = HasReadiness(cert) ? null : Check("website");
        bool dns = dnssec != null || ns != null || caa != null;
        bool web = cert != null || http != null || site != null;
        if (dns || web) {
            page.Columns(columns => {
                if (dns) columns.Section("DNS foundation", section => {
                    section.Icon = Icons.Sitemap;
                    section.Facts(facts => RenderDns(facts, domain, dnssec, ns, caa, ttl, Link));
                });
                if (web) columns.Section("Web front door", section => {
                    section.Icon = Icons.World;
                    RenderWeb(section, cert, site, http, generatedAt, Link);
                });
            });
        }

        CheckAssessment? dnsbl = Check("dnsbl");
        if (dnsbl == null || domain.RiskProfile != null) return;
        string? listed = Fact(dnsbl, "Hosts listed");
        bool complete = dnsbl.EvidenceComplete && listed != null;
        page.Section("Reputation", section => {
            section.Icon = Icons.ShieldCheck;
            section.Text("The domain and every address behind its mail servers, checked against blocklists.", Quiet);
            section.KpiStrip(kpis => kpis
                .Kpi("Blocklist result", !complete ? OutcomeLabel(CheckOutcome.Incomplete) : listed == "0" ? "No listings observed" : listed + " listed", kpi => {
                    kpi.Tone = !complete ? Tone.Muted : listed == "0" ? Tone.Success : Tone.Danger;
                    kpi.Target = Link(dnsbl);
                })
                .Kpi("Blocklists checked", Fact(dnsbl, "Providers checked") ?? "-")
                .Kpi("Hosts and addresses checked", Fact(dnsbl, "Hosts checked") ?? "-"));
        });
    }

    private static void RenderDns(Facts facts, DomainAssessment domain, CheckAssessment? dnssec, CheckAssessment? ns, CheckAssessment? caa, CheckAssessment? ttl,
        Func<CheckAssessment?, string?> link) {
        if (dnssec != null) {
            string status = Fact(dnssec, "Validation status") ?? OutcomeLabel(dnssec.Outcome);
            bool secure = string.Equals(status, "Secure", StringComparison.OrdinalIgnoreCase);
            string? match = dnssec.EvidenceComplete && Fact(dnssec, "DS match") is { } ds ? "DS " + (ds == "Yes" ? "matches" : "does not match") : null;
            string tld = domain.Domain.Substring(domain.Domain.LastIndexOf('.') + 1);
            facts.Fact("DNSSEC chain of trust", dnssec.EvidenceComplete ? status : OutcomeLabel(CheckOutcome.Incomplete), fact => {
                fact.Tone = secure ? Tone.Success : OutcomeTone(dnssec.Outcome);
                fact.Detail = JoinText("root → " + (tld == domain.Domain ? tld : tld + " → " + domain.Domain), match);
                fact.Target = link(dnssec);
            });
        }
        if (ns != null) {
            string[] servers = ListItems(ns, "NS records").ToArray();
            if (servers.Length > 0) facts.Fact("Name servers", More(servers, 8), fact => fact.Target = link(ns));
        }
        if (caa != null) {
            string[] allowed = ListItems(caa, "Can issue certificates for domain").ToArray();
            string[] wildcard = ListItems(caa, "Can issue wildcard certificates for domain").ToArray();
            if (!caa.EvidenceComplete) {
                facts.Fact("Certificate authority policy (CAA)", "Policy lookup incomplete", fact => {
                    fact.Tone = Tone.Muted;
                    fact.Target = link(caa);
                });
            }
            if (allowed.Length > 0) facts.Fact("CAA general issuance", string.Join(", ", allowed), fact => fact.Target = link(caa));
            if (wildcard.Length > 0) facts.Fact("CAA wildcard issuance", string.Join(", ", wildcard), fact => fact.Target = link(caa));
            if (allowed.Length == 0 && wildcard.Length == 0) facts.Fact("CAA issuers", "No issuer names captured; inspect the CAA evidence", fact => fact.Target = link(caa));
        }
        if (ttl != null && TopFinding(ttl) is { } ttlNote) {
            facts.Fact("Record lifetimes", ttlNote, fact => {
                fact.Tone = OutcomeTone(ttl.Outcome);
                fact.Target = link(ttl);
            });
        }
    }

    private static void RenderWeb(Section section, CheckAssessment? cert, CheckAssessment? site, CheckAssessment? http, DateTimeOffset generatedAt, Func<CheckAssessment?, string?> link) {
        if (cert != null && ParseUtc(Fact(cert, "Valid from")) is { } from && ParseUtc(Fact(cert, "Valid to")) is { } to && to > from) {
            double used = Math.Max(0, Math.Min(100, (generatedAt - from).TotalSeconds / (to - from).TotalSeconds * 100));
            int left = (int)Math.Floor((to - generatedAt).TotalDays);
            section.Progress("Certificate lifetime used", Math.Round(used), progress => progress.Tone = left < 0 ? Tone.Danger : left < 14 ? Tone.Warning : Tone.Success);
        }
        section.Facts(facts => {
            if (cert != null) {
                if (ParseUtc(Fact(cert, "Valid to")) is { } expiry) {
                    int days = (int)Math.Floor((expiry - generatedAt).TotalDays);
                    facts.Fact("Certificate", days < 0 ? "Expired " + expiry.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture)
                        : "Expires " + expiry.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture) + ", " + Plural(days, "day") + " left", fact => {
                        fact.Tone = days < 0 ? Tone.Danger : days < 14 ? Tone.Warning : Tone.None;
                        fact.Detail = JoinText(More(ListItems(cert, "Subject alternative names").DefaultIfEmpty(Fact(cert, "Certificate subject") ?? string.Empty).ToArray(), 3),
                            ServedIssuer(cert), LeafKey(cert) ?? JoinText(Fact(cert, "Key algorithm"), Fact(cert, "Key size")));
                        fact.Target = link(cert);
                    });
                }
                Protocols(facts, "TLS versions", link(cert), Offered(cert, "Supports tls13", "TLS 1.3"), Offered(cert, "Supports tls12", "TLS 1.2"));
                (string? Text, bool On) old10 = Offered(cert, "Supports tls10", "TLS 1.0"), old11 = Offered(cert, "Supports tls11", "TLS 1.1");
                if (old10.Text != null || old11.Text != null) {
                    string[] on = new[] { old10, old11 }.Where(static p => p.On).Select(static p => p.Text!).ToArray();
                    facts.Fact("Outdated TLS", on.Length == 0 ? "Off" : string.Join(", ", on) + " still on", fact => {
                        fact.Tone = on.Length == 0 ? Tone.Success : Tone.Danger;
                        fact.Target = link(cert);
                    });
                }
                Protocols(facts, "HTTP versions", link(cert), Offered(cert, "Http2 supported", "HTTP/2"), Offered(cert, "Http3 supported", "HTTP/3"));
                PostQuantum(facts, cert, link(cert));
            }
            if (site != null && HasReadiness(site)) PostQuantum(facts, site, link(site));
            if (http == null) return;
            string[] present = TableRows(http, "Security headers").Select(static r => Cell(r, 0)).Where(static h => h.Length > 0).ToArray();
            var deprecated = new HashSet<string>(ListItems(http, "Missing deprecated headers"), StringComparer.OrdinalIgnoreCase);
            string[] missing = ListItems(http, "Missing security headers").Where(h => !deprecated.Contains(h)).ToArray();
            bool shortHsts = string.Equals(Fact(http, "HSTS too short"), "Yes", StringComparison.OrdinalIgnoreCase);
            if (present.Length > 0) {
                facts.Fact("Security headers sent", string.Join(", ", present), fact => {
                    fact.Tone = shortHsts ? Tone.Warning : Tone.None;
                    if (shortHsts) fact.Detail = "Strict-Transport-Security is too short";
                    fact.Target = link(http);
                });
            }
            if (missing.Length > 0) facts.Fact("Security headers missing", string.Join(", ", missing), fact => fact.Target = link(http));
        });
    }

    // A tile joins its details with dots, so what belongs to one detail goes in brackets.
    private static string WithNote(string name, params string?[] notes) {
        string note = string.Join(", ", notes.Where(static n => !string.IsNullOrWhiteSpace(n)));
        return note.Length == 0 ? name : name + " (" + note + ")";
    }

    private static string More(string[] items, int max) => string.Join(", ", items.Take(max)) + (items.Length > max ? " and " + N(items.Length - max) + " more" : string.Empty);

    private static (string? Text, bool On) Offered(CheckAssessment cert, string factLabel, string text) {
        string? value = Fact(cert, factLabel);
        return value == null ? (null, false) : (text, string.Equals(value, "Yes", StringComparison.OrdinalIgnoreCase));
    }

    private static void Protocols(Facts facts, string label, string? link, params (string? Text, bool On)[] protocols) {
        var known = protocols.Where(static p => p.Text != null).ToArray();
        if (known.Length == 0) return;
        facts.Fact(label, string.Join(", ", known.Select(static p => p.On ? p.Text : "no " + p.Text)), fact => fact.Target = link);
    }

    // Readiness, not a protocol defect: only a server that fails the hybrid ClientHello gets a warning colour.
    private static void PostQuantum(Facts facts, CheckAssessment check, string? link) {
        string? group = TlsNamedGroups.Label(Fact(check, "Key exchange group"));
        (string? value, Tone tone) = Fact(check, "Post-quantum status") switch {
            nameof(PostQuantumKeyExchangeStatus.Supported) => ("Post-quantum " + group, Tone.Success),
            nameof(PostQuantumKeyExchangeStatus.NotSupported) when string.Equals(Fact(check, "Fails a ClientHello offering X25519MLKEM768"), "Yes", StringComparison.OrdinalIgnoreCase)
                => ("Fails post-quantum ClientHello", Tone.Warning),
            nameof(PostQuantumKeyExchangeStatus.NotSupported) => (group == null ? "no post-quantum" : "no post-quantum · " + group, Tone.None),
            _ => ((string?)null, Tone.None)
        };
        if (value == null) return;
        facts.Fact("Key exchange", value, fact => {
            fact.Tone = tone;
            fact.Target = link;
        });
    }

    private static Tone PolicyTone(string? policy, CheckOutcome outcome) => (policy ?? string.Empty).ToLowerInvariant() switch {
        "reject" or "enforce" => Tone.Success,
        "quarantine" or "testing" => Tone.Warning,
        "none" => Tone.Danger,
        _ => OutcomeTone(outcome)
    };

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

    private static string? ServedIssuer(CheckAssessment cert) {
        string? issuer = Fact(cert, "Certificate issuer");
        if (issuer == null) return null;
        // "CN=WE1, O=Google Trust Services, C=US" -> "Google Trust Services"
        string? organization = issuer.Split(',').Select(static p => p.Trim()).FirstOrDefault(static p => p.StartsWith("O=", StringComparison.OrdinalIgnoreCase))?.Substring(2);
        return string.IsNullOrWhiteSpace(organization) ? issuer : organization;
    }

    private static IEnumerable<string> ListItems(CheckAssessment check, string title)
        => check.Evidence.FirstOrDefault(e => string.Equals(e.Title, title, StringComparison.OrdinalIgnoreCase))?.Items ?? Enumerable.Empty<string>();

    private static List<List<string>> TableRows(CheckAssessment check, string title)
        => check.Evidence.FirstOrDefault(e => string.Equals(e.Title, title, StringComparison.OrdinalIgnoreCase))?.Rows ?? new List<List<string>>();

    private static bool HasReadiness(CheckAssessment? check) =>
        check != null && Fact(check, "Post-quantum status") is nameof(PostQuantumKeyExchangeStatus.Supported) or nameof(PostQuantumKeyExchangeStatus.NotSupported);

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
