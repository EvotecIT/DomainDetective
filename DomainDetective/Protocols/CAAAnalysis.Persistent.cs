using DnsClientX;
using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;

namespace DomainDetective;

/// <summary>A TXT record that lets a certificate authority issue again and again without a new challenge (ACME dns-persist-01).</summary>
public sealed class PersistentValidationRecord {
    /// <summary>Certificate authority that the record is for.</summary>
    public string? Issuer { get; internal set; }
    /// <summary>ACME account that may request certificates: its digest, or its address in records written for earlier drafts.</summary>
    public string? Account { get; internal set; }
    /// <summary>Whether the record also covers wildcard and subdomain certificates.</summary>
    public bool Wildcard { get; internal set; }
    /// <summary>When the record stops being accepted, or null when it does not end.</summary>
    public DateTimeOffset? PersistUntil { get; internal set; }
    /// <summary>Why certificate authorities cannot use the record, or null.</summary>
    public string? Problem { get; internal set; }
    /// <summary>Text of the record.</summary>
    public string Value { get; internal set; } = string.Empty;
}

public partial class CAAAnalysis {
    internal const string PersistentValidationLabel = "_validation-persist";

    /// <summary>
    /// Standing permissions at <c>_validation-persist</c>. Whoever holds the named account can get certificates for the domain without another DNS change.
    /// The format follows draft-ietf-acme-dns-persist and can still change.
    /// </summary>
    public IReadOnlyList<PersistentValidationRecord> PersistentValidations { get; private set; } = Array.Empty<PersistentValidationRecord>();

    /// <summary>Whether <see cref="PersistentValidations"/> could be looked up. When false, an empty list does not mean that there are none.</summary>
    public bool PersistentValidationsRead { get; private set; }

    internal void AnalyzePersistentValidations(IEnumerable<DnsAnswer>? answers, string domainName, DateTimeOffset now, InternalLogger logger) {
        PersistentValidationsRead = answers != null;
        if (answers == null) {
            using var failed = AssessmentCollector.ForAnalysis(logger, this, category: "CAA", target: $"{PersistentValidationLabel}.{domainName}");
            logger.WriteInformationCode(CaaCodes.PersistentValidationNotChecked, "The standing certificate permissions of {0} could not be looked up", domainName);
            return;
        }
        PersistentValidations = answers.Where(static answer => answer.Type == DnsRecordType.TXT).Select(static answer => ParsePersistent(answer.TxtConcatenatedData ?? string.Empty))
            .Where(static record => record != null).Select(static record => record!).ToArray();
        if (PersistentValidations.Count == 0) { return; }

        using var collector = AssessmentCollector.ForAnalysis(logger, this, category: "CAA", target: $"{PersistentValidationLabel}.{domainName}");
        foreach (PersistentValidationRecord record in PersistentValidations) {
            if (record.Problem == null && record.PersistUntil <= now) {
                record.Problem = $"it ended on {record.PersistUntil.Value.UtcDateTime.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture)}";
            }
            if (record.Problem != null) {
                logger.WriteWarningCode(CaaCodes.PersistentValidationUnusable, "The standing certificate permission for {0} cannot be used: {1}", record.Issuer!, record.Problem);
            }
        }
        string[] usable = PersistentValidations.Where(static record => record.Problem == null).Select(static record => record.Wildcard ? $"{record.Issuer} (with wildcards)" : record.Issuer!)
            .Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
        if (usable.Length > 0) {
            logger.WriteInformationCode(CaaCodes.PersistentValidationPresent, "{0} can issue certificates for {1} without a new DNS challenge", string.Join(", ", usable), domainName);
        }
    }

    /// <summary>Reads one record; null for other text, such as the SPF record of a wildcard name.</summary>
    private static PersistentValidationRecord? ParsePersistent(string text) {
        string value = text.Trim().Trim('"');
        string[] parts = value.Split(';');
        string issuer = parts[0].Trim().TrimEnd('.').ToLowerInvariant();
        if (parts.Length < 2 || issuer.IndexOf('.') < 0 || !IsValidIssuerDomainName(issuer)) {
            return null;
        }
        var record = new PersistentValidationRecord { Value = value, Issuer = issuer };
        var parameters = parts.Skip(1).Select(static part => part.Split(new[] { '=' }, 2)).Where(static pair => pair[0].Trim().Length > 0)
            .Select(static pair => (Name: pair[0].Trim().ToLowerInvariant(), Value: pair.Length == 2 ? pair[1].Trim() : string.Empty))
            .Where(static pair => pair.Name is "accountdigest" or "accounturi" or "policy" or "persistuntil").ToLookup(static pair => pair.Name, static pair => pair.Value);
        if (parameters.FirstOrDefault(static group => group.Count() > 1) is { } repeated) {
            record.Problem = $"it names {repeated.Key} more than once";
            return record;
        }
        record.Account = parameters["accountdigest"].Concat(parameters["accounturi"]).FirstOrDefault(static account => account.Length > 0);
        record.Wildcard = parameters["policy"].Any(static policy => policy.Equals("wildcard", StringComparison.OrdinalIgnoreCase));
        if (parameters["persistuntil"].FirstOrDefault() is { } until) {
            if (until.Length > 0 && until.All(static digit => digit is >= '0' and <= '9') && long.TryParse(until, NumberStyles.None, CultureInfo.InvariantCulture, out long seconds)) {
                // Later than any date .NET can write means that the record does not end in practice.
                record.PersistUntil = seconds <= DateTimeOffset.MaxValue.ToUnixTimeSeconds() ? DateTimeOffset.FromUnixTimeSeconds(seconds) : DateTimeOffset.MaxValue;
            } else {
                record.Problem = "persistUntil is not a UNIX time";
            }
        }
        if (record.Account == null) {
            record.Problem = "it does not name an account";
        } else if (!parameters["accountdigest"].Any(static digest => digest.Length > 0) && !IsAbsoluteUri(record.Account)) {
            record.Problem = "its account is not an address";
        }
        return record;
    }
}
