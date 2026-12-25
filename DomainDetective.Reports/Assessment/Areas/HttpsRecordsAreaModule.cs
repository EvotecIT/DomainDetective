using System;
using System.Collections.Generic;
using System.Linq;
using DomainDetective.Views;
using static DomainDetective.Reports.AreaText;

namespace DomainDetective.Reports;

/// <summary>HTTPS records: what browsers are told before they connect, and whether the server agrees.</summary>
internal sealed class HttpsRecordsAreaModule : IAssessmentAreaModule {
    internal static readonly string[] RecordColumns = { "Name", "Priority", "Target", "Protocols", "Port", "HTTP/2", "ECH public name", "Certificate for it" };

    public IReadOnlyList<HealthCheckType> Checks { get; } = new[] { HealthCheckType.HTTPSRECORDS };

    public bool Describe(CheckAssessment check, int maxRows) {
        HttpsRecordsInfo? info = check.Sources.OfType<HttpsRecordsInfo>().FirstOrDefault();
        if (info == null) {
            return false;
        }
        if (info.LookupComplete) {
            check.Metrics.Add(Metric("HTTPS records", N(info.Records.Count)));
            check.Metrics.Add(Metric("Encrypted Client Hello", info.EchUsable ? "Published" : info.EchPublished ? "Not usable" : "Not published"));
        }
        Table(check, "HTTPS records", RecordColumns, info.Records.Select(Row), maxRows);
        List(check, "Published values", info.Records.Select(static record => $"{record.Name}: {record.Value}"), maxRows, isVolatile: true);
        return true;
    }

    private static string[] Row(HttpsServiceRecord record) => new[] {
        record.Name,
        !record.Valid ? "Malformed" : record.IsAlias ? "Alias" : N(record.Priority),
        record.Target,
        string.Join(", ", record.Alpn),
        record.Port is { } port ? port.ToString(System.Globalization.CultureInfo.InvariantCulture) : string.Empty,
        Answer(record.Http2Negotiated),
        string.Join(", ", record.EchConfigs.Where(static config => config.Usable).Select(static config => config.PublicName).Distinct(StringComparer.OrdinalIgnoreCase)),
        Answer(record.EchPublicNameTrusted)
    };

    private static string Answer(bool? value) => value is { } known ? YesNo(known) : string.Empty;
}
