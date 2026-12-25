using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;

namespace DomainDetective;

public sealed partial class CertificateTransparencyTimelineAnalysis
{
    private const int MaxCertSpotterPages = 5;

    /// <summary>
    /// Why Cert Spotter could not confirm which certificates are valid now, when crt.sh supplied the timeline. crt.sh can
    /// be months behind, so recent certificates may then be missing. Null when it answered or was not asked.
    /// </summary>
    public string? CurrentCertificatesFailureReason { get; private set; }

    /// <summary>Adds the unexpired certificates Cert Spotter knows. Returns false when it gave no answer; throws when the first page fails.</summary>
    private async Task<bool> ReadCertSpotterAsync(Dictionary<string, CtCertificateAggregate> certs, InternalLogger? logger, CancellationToken cancellationToken)
    {
        string? firstUrl = BuildCertSpotterUrl(Subject!);
        if (string.IsNullOrWhiteSpace(firstUrl))
        {
            return false;
        }

        var known = new KnownCertificates(certs.Values);
        string url = firstUrl!;
        string? lastId = null;
        for (int page = 1; ; page++)
        {
            string? pageId;
            try
            {
                string json = await FetchJsonAsync(url, cancellationToken).ConfigureAwait(false);
                if (string.IsNullOrWhiteSpace(json))
                {
                    if (page == 1)
                    {
                        return false;
                    }

                    throw new InvalidOperationException("the answer was empty.");
                }

                // Only an empty page ends the list; how long a page can be is not documented.
                pageId = LastId(json);
                if (pageId == null)
                {
                    return true;
                }

                if (pageId == lastId)
                {
                    throw new InvalidOperationException("the same page was returned again.");
                }

                bool cappedBefore = ResultsCapped;
                ResultsCapped = false;
                ParseCtJson(json, certs, logger, known);
                if (ResultsCapped)
                {
                    CurrentCertificatesFailureReason = "A CT limit was reached before every Cert Spotter certificate was read.";
                }

                ResultsCapped |= cappedBefore;
            }
            catch (Exception ex) when (page > 1 && (ex is not OperationCanceledException || !cancellationToken.IsCancellationRequested))
            {
                PartialResults = true;
                CurrentCertificatesFailureReason = $"Cert Spotter did not return every page: {ex.Message}";
                return true;
            }

            if (RowLimitReached)
            {
                ResultsCapped = true;
                CurrentCertificatesFailureReason = "A CT limit was reached before every Cert Spotter certificate was read.";
                return true;
            }

            if (page == MaxCertSpotterPages)
            {
                ResultsCapped = true;
                CurrentCertificatesFailureReason = $"Cert Spotter has more certificates than the {MaxCertSpotterPages} pages that were read.";
                return true;
            }

            lastId = pageId;
            url = firstUrl + (firstUrl!.IndexOf('?') < 0 ? "?" : "&") + "after=" + Uri.EscapeDataString(pageId);
        }
    }

    // Null for an empty page.
    private static string? LastId(string json)
    {
        using var document = JsonDocument.Parse(json);
        if (document.RootElement.ValueKind != JsonValueKind.Array)
        {
            throw new JsonException("CT response root element must be an array.");
        }

        int count = document.RootElement.GetArrayLength();
        return count == 0 ? null : GetString(document.RootElement[count - 1], "id") ?? string.Empty;
    }

    /// <summary>
    /// Certificates already read from crt.sh. Cert Spotter gives no serial number, so the same certificate is recognized by
    /// its issuer, its validity, which is exact to the second, and a name both list.
    /// </summary>
    private sealed class KnownCertificates
    {
        private readonly ILookup<(DateTimeOffset?, DateTimeOffset?), CtCertificateAggregate> _byValidity;
        private readonly HashSet<CtCertificateAggregate> _matched = new();

        internal KnownCertificates(IEnumerable<CtCertificateAggregate> certificates)
        {
            _byValidity = certificates
                .Where(static certificate => certificate.NotBeforeUtc.HasValue && certificate.NotAfterUtc.HasValue)
                .ToLookup(static certificate => (certificate.NotBeforeUtc, certificate.NotAfterUtc));
        }

        /// <summary>Adds the names of a certificate that is already known. Each known certificate matches once.</summary>
        internal bool TryMerge(CtRow row)
        {
            string[] names = (row.NameValue ?? string.Empty).Split('\n');
            CtCertificateAggregate? match = _byValidity[(row.NotBeforeUtc, row.NotAfterUtc)].FirstOrDefault(certificate =>
                !_matched.Contains(certificate) && SameIssuer(certificate.IssuerName, row.IssuerName) && names.Any(name => certificate.Names.Contains(name, StringComparer.OrdinalIgnoreCase)));
            if (match == null)
            {
                return false;
            }

            _matched.Add(match);
            // The dates and ids of crt.sh stay; only names it left out are new.
            match.Merge(new CtRow(null, null, row.NameValue, null, null, null, null, null, null));
            return true;
        }

        // The sources can write the same issuer differently, so the parsed names are compared.
        private static bool SameIssuer(string known, string? other)
        {
            if (known.Length == 0 || string.IsNullOrWhiteSpace(other))
            {
                return true;
            }

            CertificateIssuerIdentity first = CertificateIssuerClassifier.Classify(known);
            CertificateIssuerIdentity second = CertificateIssuerClassifier.Classify(other);
            return string.Equals(first.NormalizedName, second.NormalizedName, StringComparison.OrdinalIgnoreCase)
                && string.Equals(first.CommonName, second.CommonName, StringComparison.OrdinalIgnoreCase);
        }
    }
}
