using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net.Sockets;
using System.Net;
using System.Net.Http;
using System.Text;
using System.Text.RegularExpressions;
using System.Globalization;
using System.Text.Json;
using DomainDetective.Helpers;
using DnsClientX;
using System.Threading;
using System.Threading.Tasks;

namespace DomainDetective;

public partial class WhoisAnalysis : IHasAssessments {
    private void ParseWhoisData() {
        WhoisData = Regex.Replace(WhoisData, "\r\n|\n|\r", "\n", RegexOptions.CultureInvariant);
        if (DomainName?.EndsWith(".uk", StringComparison.OrdinalIgnoreCase) == true ||
            string.Equals(TLD, "uk", StringComparison.OrdinalIgnoreCase) || string.Equals(TLD, "co.uk", StringComparison.OrdinalIgnoreCase)) {
            ParseWhoisDataCOUK();
        } else if (string.Equals(TLD, "de", StringComparison.OrdinalIgnoreCase)) {
            ParseWhoisDataDE();
        } else if (string.Equals(TLD, "cz", StringComparison.OrdinalIgnoreCase)) {
            ParseWhoisDataCZ();
        } else {
            ParseWhoisFields();
        }
        UpdateExpiryFlags();
        UpdateRegistrarLock();
        UpdatePrivacyFlag();

        // Emit assessments after parsing flags
        using (var _collector = AssessmentCollector.ForAnalysis(_logger!, this, category: "WHOIS", target: DomainName))
        {
            if (IsExpired)
            {
                _logger.WriteErrorCode(WhoisCodes.Expired, "Domain appears expired on {0}", ExpiryDate ?? "unknown");
            }
            else if (ExpiresSoon)
            {
                _logger.WriteWarningCode(WhoisCodes.ExpirySoon, "Domain expires in {0} days (on {1})", DaysUntilExpiration?.ToString() ?? "?", ExpiryDate ?? "unknown");
            }
            if (string.IsNullOrWhiteSpace(Registrar))
            {
                _logger.WriteInformationCode(WhoisCodes.NoRegistrar, "WHOIS registrar not identified");
            }
            if (!string.IsNullOrWhiteSpace(WhoisData) && string.IsNullOrWhiteSpace(ExpiryDate))
            {
                _logger.WriteInformationCode(WhoisCodes.ParseAnomaly, "WHOIS parse anomaly: expiry date not found");
            }
            if (!IsExpired && !ExpiresSoon && DaysUntilExpiration.HasValue &&
                DaysUntilExpiration.Value > ExpirationLongTermThreshold.TotalDays)
            {
                _logger.WriteInformationCode(
                    WhoisCodes.ExpiryFuture,
                    "Domain expires in {0} days (on {1})",
                    DaysUntilExpiration?.ToString() ?? "?",
                    ExpiryDate ?? "unknown");
            }
            if (!PrivacyProtected && (!string.IsNullOrWhiteSpace(RegisteredTo) || !string.IsNullOrWhiteSpace(RegistrarEmail)))
            {
                _logger.WriteInformationCode(
                    WhoisCodes.ContactValid,
                    "WHOIS contact data present for {0}",
                    DomainName ?? "(unknown)");
            }
        }
    }

    private void ParseWhoisDataCOUK() {
        string? currentSection = null;
        foreach (var line in WhoisData.Split('\n')) {
            var trimmedLine = line.Trim();
            ParseRegistrarLicense(trimmedLine);
            if (trimmedLine.EndsWith(":")) {
                currentSection = trimmedLine.TrimEnd(':');
            } else if (!string.IsNullOrWhiteSpace(trimmedLine)) {
                switch (currentSection) {
                    case "Domain name":
                        DomainName = trimmedLine;
                        break;
                    case "Registrar":
                        if (Registrar == null) {
                            Registrar = trimmedLine;
                        } else if (trimmedLine.StartsWith("URL:")) {
                            RegistrarWebsite = trimmedLine.Substring("URL:".Length).Trim();
                        }
                        break;
                    case "Relevant dates":
                        if (trimmedLine.StartsWith("Registered on:")) {
                            CreationDate = trimmedLine.Substring("Registered on:".Length).Trim();
                        } else if (trimmedLine.StartsWith("Expiry date:")) {
                            SetExpiryDate(trimmedLine.Substring("Expiry date:".Length).Trim());
                        } else if (trimmedLine.StartsWith("Last updated:")) {
                            LastUpdated = trimmedLine.Substring("Last updated:".Length).Trim();
                        }
                        break;
                    case "Name servers":
                        NameServers.Add(trimmedLine);
                        break;
                }
            } else {
                currentSection = null; // Reset current section when encountering an empty line
            }
        }
    }

    private void ParseWhoisDataCZ() {
        bool isParsingDomainSection = true;
        bool domainRead = false;
        bool isParsingRegistrantSection = false;
        string registrantId = "";

        foreach (var line in WhoisData.Split('\n')) {
            var trimmedLine = line.Trim();
            ParseRegistrarLicense(trimmedLine);

            if (string.IsNullOrWhiteSpace(trimmedLine)) {
                if (isParsingDomainSection && !domainRead) continue; // The reply opens with comments and an empty line.
                isParsingDomainSection = false; // Stop parsing the domain section when encountering an empty line
                isParsingRegistrantSection = false; // Stop parsing the registrant section when encountering an empty line
            }

            if (isParsingDomainSection) {
                if (trimmedLine.StartsWith("domain:")) {
                    DomainName = trimmedLine.Substring("domain:".Length).Trim();
                    domainRead = true;
                } else if (trimmedLine.StartsWith("changed:")) {
                    LastUpdated = trimmedLine.Substring("changed:".Length).Trim();
                } else if (trimmedLine.StartsWith("registered:")) {
                    CreationDate = trimmedLine.Substring("registered:".Length).Trim();
                } else if (trimmedLine.StartsWith("expire:")) {
                    SetExpiryDate(trimmedLine.Substring("expire:".Length).Trim());
                } else if (trimmedLine.StartsWith("registrar:")) {
                    Registrar = trimmedLine.Substring("registrar:".Length).Trim();
                } else if (trimmedLine.StartsWith("registrant:")) {
                    registrantId = trimmedLine.Substring("registrant:".Length).Trim();
                }
            } else if (trimmedLine.StartsWith("contact:") && trimmedLine.Substring("contact:".Length).Trim() == registrantId) {
                isParsingRegistrantSection = true;
            } else if (isParsingRegistrantSection) {
                if (trimmedLine.StartsWith("org:")) {
                    RegistrantType = trimmedLine.Substring("org:".Length).Trim();
                } else if (trimmedLine.StartsWith("name:")) {
                    RegisteredTo = trimmedLine.Substring("name:".Length).Trim();
                } else if (trimmedLine.StartsWith("address:")) {
                    RegistrarAddress = trimmedLine.Substring("address:".Length).Trim();
                }
            } else {
                if (trimmedLine.StartsWith("nserver:")) {
                    NameServers.Add(HostOf(trimmedLine.Substring("nserver:".Length)));
                } else if (trimmedLine.StartsWith("dnskey:")) {
                    DnsSec = trimmedLine.Substring("dnskey:".Length).Trim();
                }
            }
        }
    }

    private void ParseWhoisDataDE() {
        foreach (var raw in WhoisData.Split('\n')) {
            var line = raw.Trim();
            ParseRegistrarLicense(line);
            if (line.StartsWith("DOMAIN:", StringComparison.OrdinalIgnoreCase)) {
                var idx = line.IndexOf(':');
                DomainName = line.Substring(idx + 1).Trim();
            } else if (line.StartsWith("CHANGED:", StringComparison.OrdinalIgnoreCase)) {
                var idx = line.IndexOf(':');
                LastUpdated = line.Substring(idx + 1).Trim();
            } else if (line.StartsWith("NSERVER:", StringComparison.OrdinalIgnoreCase) || line.StartsWith("Nserver:", StringComparison.OrdinalIgnoreCase)) {
                var idx = line.IndexOf(':');
                NameServers.Add(line.Substring(idx + 1).Trim());
            }
        }
    }

    private void UpdateExpiryFlags() {
        ExpiresSoon = false;
        IsExpired = false;
        DaysUntilExpiration = null;
        if (!string.IsNullOrWhiteSpace(ExpiryDate) &&
            DateTime.TryParse(ExpiryDate, CultureInfo.InvariantCulture,
                DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal,
                out var expiry)) {
            var delta = expiry - DateTime.UtcNow;
            DaysUntilExpiration = delta >= TimeSpan.Zero
                ? (int)Math.Ceiling(delta.TotalDays)
                : (int)Math.Floor(delta.TotalDays);
            IsExpired = delta <= TimeSpan.Zero;
            ExpiresSoon = !IsExpired &&
                delta <= ExpirationWarningThreshold;
        }
    }

    private void UpdateRegistrarLock() {
        RegistrarLocked = false;
        foreach (var line in WhoisData.Split('\n')) {
            var trimmed = line.Trim();
            if (trimmed.IndexOf("transferprohibited", StringComparison.OrdinalIgnoreCase) >= 0 ||
                trimmed.IndexOf("status: locked", StringComparison.OrdinalIgnoreCase) >= 0) {
                RegistrarLocked = true;
                break;
            }
        }
    }

}
