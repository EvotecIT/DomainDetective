using System;
using System.Net;
using System.Net.Http;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;

namespace DomainDetective.Helpers;

/// <summary>RIPE observations shared by matching consumers without discarding per-address provenance.</summary>
internal static class IpNetworkMetadata {
    internal static Task<(string Prefix, int Asn)> PrefixAsync(HttpClient client, string ip, CancellationToken token) {
        if (!IPAddress.TryParse(ip, out var address)) { throw new ArgumentException("Invalid IP address.", nameof(ip)); }
        string normalized = address.ToString();
        return ShareAsync(("prefix", client, normalized), async requestToken => {
            using var response = await client.GetAsync(
                "https://stat.ripe.net/data/prefix-overview/data.json?resource=" + Uri.EscapeDataString(normalized), requestToken).ConfigureAwait(false);
            response.EnsureSuccessStatusCode();
            using var stream = await response.Content.ReadAsStreamAsync().ConfigureAwait(false);
            using var document = await JsonDocument.ParseAsync(stream, cancellationToken: requestToken).ConfigureAwait(false);
            var data = document.RootElement.GetProperty("data");
            var asns = data.GetProperty("asns");
            if (asns.GetArrayLength() == 0) { throw new InvalidOperationException("No ASN data was returned."); }
            return (data.GetProperty("resource").GetString() ?? string.Empty, asns[0].GetProperty("asn").GetInt32());
        }, token);
    }

    /// <summary>The origin AS of the prefix announcing <paramref name="ip"/>, or null when RIPEstat cannot say.</summary>
    internal static async Task<int?> OriginAsnAsync(HttpClient client, string ip, CancellationToken token) {
        try {
            return (await PrefixAsync(client, ip, token).ConfigureAwait(false)).Asn;
        } catch (OperationCanceledException) when (token.IsCancellationRequested) {
            throw;
        } catch (Exception ex) when (ex is HttpRequestException || ex is InvalidOperationException || ex is ArgumentException ||
                                     ex is JsonException || ex is FormatException || ex is System.Collections.Generic.KeyNotFoundException ||
                                     ex is OperationCanceledException) {
            return null;
        }
    }

    internal static Task<string?> RpkiStatusAsync(HttpClient client, string prefix, int asn, CancellationToken token) =>
        ShareAsync(("rpki", client, prefix, asn), async requestToken => {
            using var response = await client.GetAsync(
                $"https://stat.ripe.net/data/rpki-validation/data.json?prefix={Uri.EscapeDataString(prefix)}&resource=AS{asn}", requestToken).ConfigureAwait(false);
            response.EnsureSuccessStatusCode();
            using var stream = await response.Content.ReadAsStreamAsync().ConfigureAwait(false);
            using var document = await JsonDocument.ParseAsync(stream, cancellationToken: requestToken).ConfigureAwait(false);
            return document.RootElement.GetProperty("data").GetProperty("status").GetString();
        }, token);

    internal static RpkiValidationState ParseRpkiStatus(string? status) => status?.ToLowerInvariant() switch {
        "valid" => RpkiValidationState.Valid,
        "invalid_asn" => RpkiValidationState.InvalidOriginAsn,
        "invalid_length" => RpkiValidationState.InvalidPrefixLength,
        "invalid" => RpkiValidationState.Invalid,
        "unknown" => RpkiValidationState.NotFound,
        _ => RpkiValidationState.QueryFailed
    };

    private static Task<T> ShareAsync<T>(object key, Func<CancellationToken, Task<T>> operation, CancellationToken caller) =>
        ScanObservations.Current?.ShareNetworkAsync(key, operation, caller) ?? operation(caller);
}
