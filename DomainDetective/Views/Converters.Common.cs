using System;
using System.Collections.Generic;
using System.Linq;

namespace DomainDetective.Views;

public static partial class Converters
{
    internal static AnalysisArea AreaForKind(HealthCheckType check)
    {
        switch (check)
        {
            // DNS group
            case HealthCheckType.NS:
            case HealthCheckType.DELEGATION:
            case HealthCheckType.SOA:
            case HealthCheckType.EDNSSUPPORT:
            case HealthCheckType.REVERSEDNS:
            case HealthCheckType.FCRDNS:
            case HealthCheckType.DNSSEC:
            case HealthCheckType.CAA:
            case HealthCheckType.TTL:
            case HealthCheckType.WILDCARDDNS:
            case HealthCheckType.ZONETRANSFER:
            case HealthCheckType.DNSHEALTH:
            case HealthCheckType.APEXADDRESS:
            case HealthCheckType.SUBDOMAINS:
            case HealthCheckType.DNSINVENTORY:
            case HealthCheckType.DNSTRACE:
            case HealthCheckType.DNSPROPAGATION:
            case HealthCheckType.DNSRESOLVERS:
            case HealthCheckType.DNSAMPLIFICATION:
            case HealthCheckType.DNSOVERTLS:
            case HealthCheckType.DANGLINGCNAME:
            case HealthCheckType.OPENRESOLVER:
            case HealthCheckType.FLATTENINGSERVICE:
                return AnalysisArea.DNS;

            // Mail group
            case HealthCheckType.MX:
            case HealthCheckType.SPF:
            case HealthCheckType.DKIM:
            case HealthCheckType.DMARC:
            case HealthCheckType.BIMI:
            case HealthCheckType.MTASTS:
            case HealthCheckType.TLSRPT:
            case HealthCheckType.STARTTLS:
            case HealthCheckType.SMTPTLS:
            case HealthCheckType.IMAPTLS:
            case HealthCheckType.POP3TLS:
            case HealthCheckType.SMTPAUTH:
            case HealthCheckType.SMTPBANNER:
            case HealthCheckType.MAILLATENCY:
            case HealthCheckType.SMIMEA:
            case HealthCheckType.AUTODISCOVER:
            case HealthCheckType.OPENRELAY:
            case HealthCheckType.SPFFLATTENED:
            case HealthCheckType.MAILCLASSIFICATION:
            case HealthCheckType.ARC:
            case HealthCheckType.DANE:
                return AnalysisArea.Mail;

            // Web group
            case HealthCheckType.HTTP:
            case HealthCheckType.HTTPSRECORDS:
            case HealthCheckType.CERT:
            case HealthCheckType.SECURITYTXT:
            case HealthCheckType.DIRECTORYEXPOSURE:
            case HealthCheckType.WEBSITE:
            case HealthCheckType.AGENTREADINESS:
            case HealthCheckType.SITEMAP:
            case HealthCheckType.ROBOTS:
            case HealthCheckType.HPKP:
            case HealthCheckType.CTTIMELINE:
                return AnalysisArea.Web;

            case HealthCheckType.IDENTITYPROVIDER:
            case HealthCheckType.MICROSOFT365:
                return AnalysisArea.Identity;

            // Registration, reputation and hosting: the risk profile's evidence.
            case HealthCheckType.RDAP:
            case HealthCheckType.WHOIS:
            case HealthCheckType.CONTACT:
            case HealthCheckType.DNSBL:
            case HealthCheckType.THREATINTEL:
            case HealthCheckType.THREATFEED:
            case HealthCheckType.TYPOSQUATTING:
            case HealthCheckType.IPNEIGHBOR:
            case HealthCheckType.IPENRICHMENT:
                return AnalysisArea.Reputation;

            // Network exposure and routing
            case HealthCheckType.RPKI:
            case HealthCheckType.PORTSCAN:
            case HealthCheckType.PORTAVAILABILITY:
            case HealthCheckType.DNSTUNNELING:
            case HealthCheckType.SNMP:
            case HealthCheckType.NTP:
                return AnalysisArea.Security;

            default:
                return AnalysisArea.General;
        }
    }

    // All converters now use enum-based mapping; string fallback removed.
    internal static IReadOnlyList<string> BuildReferences(IReadOnlyList<StandardReference> refs, IEnumerable<RecommendationAdvice> advices)
    {
        var list = new List<string>();
        if (refs != null)
        {
            foreach (var r in refs)
            {
                var url = r?.Url;
                if (url != null && !string.IsNullOrWhiteSpace(url))
                {
                    list.Add(url);
                    continue;
                }

                var reference = r?.Reference;
                if (reference != null && !string.IsNullOrWhiteSpace(reference))
                {
                    list.Add(reference);
                }
            }
        }
        if (advices != null)
        {
            foreach (var a in advices)
            {
                if (a?.Links != null)
                    foreach (var l in a.Links)
                        if (!string.IsNullOrWhiteSpace(l)) list.Add(l);
            }
        }
        return list.Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
    }

    internal static void Summarize(IReadOnlyList<Assessment> assessments, out int warningCount, out int errorCount, out string status)
    {
        warningCount = 0;
        errorCount = 0;
        if (assessments != null)
        {
            foreach (var a in assessments)
            {
                if (a == null) continue;
                if (a.Severity == AssessmentSeverity.Error) errorCount++;
                else if (a.Severity == AssessmentSeverity.Warning) warningCount++;
            }
        }
        status = errorCount > 0 ? "Error" : (warningCount > 0 ? "Warning" : "OK");
    }
}
