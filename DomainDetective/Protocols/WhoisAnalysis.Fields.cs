using DomainDetective.Helpers;
using System;
using System.Collections.Generic;
using System.Linq;

namespace DomainDetective;

public partial class WhoisAnalysis {
    private enum WhoisField {
        None, Domain, Registrar, RegistrarWebsite, RegistrarEmail, RegistrarPhone, Created, Updated, Expires,
        NameServer, DnsSec, DelegationSigner, RegistrantName, RegistrantType, RegistrantCountry
    }

    private static readonly Dictionary<string, WhoisField> _whoisFields = new(StringComparer.OrdinalIgnoreCase) {
        ["domain"] = WhoisField.Domain, ["domain name"] = WhoisField.Domain,
        ["registrar"] = WhoisField.Registrar, ["registrar name"] = WhoisField.Registrar, ["sponsoring registrar"] = WhoisField.Registrar,
        ["registrar url"] = WhoisField.RegistrarWebsite,
        ["registrar abuse contact email"] = WhoisField.RegistrarEmail, ["registrar abuse contact phone"] = WhoisField.RegistrarPhone,
        ["creation date"] = WhoisField.Created, ["created"] = WhoisField.Created, ["created on"] = WhoisField.Created,
        ["created date"] = WhoisField.Created, ["registered"] = WhoisField.Created, ["registered on"] = WhoisField.Created,
        ["registered date"] = WhoisField.Created, ["registration date"] = WhoisField.Created, ["registration time"] = WhoisField.Created,
        ["updated date"] = WhoisField.Updated, ["updated"] = WhoisField.Updated, ["last updated"] = WhoisField.Updated,
        ["last updated on"] = WhoisField.Updated, ["last updated date"] = WhoisField.Updated, ["last update"] = WhoisField.Updated,
        ["last-update"] = WhoisField.Updated, ["last modified"] = WhoisField.Updated, ["modified"] = WhoisField.Updated,
        ["modified date"] = WhoisField.Updated, ["changed"] = WhoisField.Updated, ["updated on"] = WhoisField.Updated,
        ["registry expiry date"] = WhoisField.Expires, ["registrar registration expiration date"] = WhoisField.Expires,
        ["expiry date"] = WhoisField.Expires, ["expiration date"] = WhoisField.Expires, ["expiration time"] = WhoisField.Expires,
        ["expire date"] = WhoisField.Expires, ["expire-date"] = WhoisField.Expires, ["expires"] = WhoisField.Expires,
        ["expires on"] = WhoisField.Expires, ["expire"] = WhoisField.Expires, ["paid-till"] = WhoisField.Expires,
        ["renewal date"] = WhoisField.Expires, ["valid until"] = WhoisField.Expires, ["exp date"] = WhoisField.Expires,
        ["name server"] = WhoisField.NameServer, ["name servers"] = WhoisField.NameServer, ["name-server"] = WhoisField.NameServer,
        ["nameserver"] = WhoisField.NameServer, ["nameservers"] = WhoisField.NameServer, ["nserver"] = WhoisField.NameServer,
        ["domain nameservers"] = WhoisField.NameServer, ["domain servers"] = WhoisField.NameServer, ["hostname"] = WhoisField.NameServer,
        ["dnssec"] = WhoisField.DnsSec, ["ds"] = WhoisField.DelegationSigner,
        ["registrant organization"] = WhoisField.RegistrantName, ["registrant type"] = WhoisField.RegistrantType,
        ["registrant country"] = WhoisField.RegistrantCountry
    };

    /// <summary>
    /// Reads a reply of <c>key: value</c> lines, padded with dots or spaces, with values that may follow on the lines below their key.
    /// The first value of a field counts, because the contacts further down repeat keys such as <c>changed</c>.
    /// </summary>
    private void ParseWhoisFields() {
        var values = new Dictionary<WhoisField, string>();
        var nameServers = new List<string>();
        var section = string.Empty;
        var sectionField = WhoisField.None;
        void Set(WhoisField field, string value) {
            if (value.Length == 0) return;
            // A date counts even after a line that hides it, such as "REDACTED".
            if (!values.TryGetValue(field, out var first) || (field == WhoisField.Expires
                && !RegistryDate.TryParse(first, out _) && RegistryDate.TryParse(value, out _))) {
                values[field] = value;
            }
        }

        foreach (var raw in WhoisData.Split('\n')) {
            var line = raw.Trim();
            if (line.Length == 0) {
                section = string.Empty;
                sectionField = WhoisField.None;
                continue;
            }
            if (line[0] == '%' || line[0] == '#') continue;
            ParseRegistrarLicense(line);

            if (sectionField == WhoisField.NameServer && IsHostLine(line)) {
                nameServers.Add(HostOf(line));
                continue;
            }

            var colon = line.IndexOf(':');
            var key = (colon < 0 ? line : line.Substring(0, colon)).TrimStart('*', ' ').TrimEnd('.', ' ', '\t');
            var value = colon < 0 ? string.Empty : line.Substring(colon + 1).Trim();
            _whoisFields.TryGetValue(key, out var field);
            if (value.Length == 0 && (colon >= 0 || field is WhoisField.Registrar or WhoisField.NameServer ||
                key.Equals("registrant", StringComparison.OrdinalIgnoreCase))) {
                section = key;
                sectionField = field;
                continue;
            }

            if (sectionField == WhoisField.Registrar && ReadRegistrarLine(key, value, line, field)) continue;
            if (section.Equals("domain", StringComparison.OrdinalIgnoreCase) && key.Equals("name", StringComparison.OrdinalIgnoreCase)) {
                Set(WhoisField.Domain, value);
            } else if (section.Equals("registrant", StringComparison.OrdinalIgnoreCase) &&
                (key.Equals("organization", StringComparison.OrdinalIgnoreCase) || key.Equals("name", StringComparison.OrdinalIgnoreCase))) {
                Set(WhoisField.RegistrantName, value);
            } else if (field == WhoisField.NameServer) {
                nameServers.Add(HostOf(value));
                section = key;
                sectionField = field;
            } else {
                Set(field, value);
            }
        }

        bool ReadRegistrarLine(string key, string value, string line, WhoisField field) {
            if (line.StartsWith("http://", StringComparison.OrdinalIgnoreCase) || line.StartsWith("https://", StringComparison.OrdinalIgnoreCase)) {
                Set(WhoisField.RegistrarWebsite, line);
                return true;
            }
            switch (key.ToLowerInvariant()) {
                case "name":
                case "organization":
                    Set(WhoisField.Registrar, value);
                    return true;
                case "website":
                case "url":
                case "web":
                    Set(WhoisField.RegistrarWebsite, value);
                    return true;
                case "tel":
                case "phone":
                    Set(WhoisField.RegistrarPhone, value);
                    return true;
                case "email":
                    Set(WhoisField.RegistrarEmail, value);
                    return true;
            }
            if (value.Length > 0) return field == WhoisField.None;
            if (!values.ContainsKey(WhoisField.Registrar)) {
                Set(WhoisField.Registrar, line);
            } else if (line.IndexOf('@') > 0) {
                Set(WhoisField.RegistrarEmail, line);
            }
            return true;
        }

        string? Read(WhoisField field, string? current) => values.TryGetValue(field, out var value) ? value : current;
        DomainName = Read(WhoisField.Domain, DomainName)!;
        Registrar = Read(WhoisField.Registrar, Registrar);
        RegistrarWebsite = Read(WhoisField.RegistrarWebsite, RegistrarWebsite);
        RegistrarEmail = RegistrarAbuseEmail = Read(WhoisField.RegistrarEmail, RegistrarEmail);
        RegistrarTel = RegistrarAbusePhone = Read(WhoisField.RegistrarPhone, RegistrarTel);
        CreationDate = Read(WhoisField.Created, CreationDate);
        LastUpdated = Read(WhoisField.Updated, LastUpdated);
        if (values.TryGetValue(WhoisField.Expires, out var expires)) SetExpiryDate(expires);
        DnsSec = Read(WhoisField.DnsSec, DnsSec);
        DnsRecord = Read(WhoisField.DelegationSigner, DnsRecord);
        RegisteredTo = Read(WhoisField.RegistrantName, RegisteredTo);
        RegistrantType = Read(WhoisField.RegistrantType, RegistrantType);
        Country = Read(WhoisField.RegistrantCountry, Country);
        if (nameServers.Count > 0) {
            NameServers = nameServers.Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        }
    }

    private static string HostOf(string value) => value.Trim().Split(' ', '\t')[0].TrimEnd('.', ',');

    /// <summary>A bare host, perhaps followed by its addresses, rather than a <c>key: value</c> line.</summary>
    private static bool IsHostLine(string line) {
        var first = line.Split(' ', '\t')[0];
        return first.IndexOf(':') < 0 && first.Trim('.').IndexOf('.') > 0 && !first.EndsWith("..", StringComparison.Ordinal);
    }
}
