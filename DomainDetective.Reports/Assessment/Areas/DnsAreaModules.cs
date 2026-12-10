using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using DomainDetective.Views;
using static DomainDetective.Reports.AreaText;

namespace DomainDetective.Reports;

/// <summary>DNS resolvers: how each resolver answered, with the reply evidence behind every finding.</summary>
internal sealed class DnsResolverAreaModule : IAssessmentAreaModule {
    internal static readonly string[] ReplyColumns = { "Resolver", "Type", "Result", "Problem", "AD", "EDE", "Transport", "Bytes", "ms", "Answers" };

    public IReadOnlyList<HealthCheckType> Checks { get; } = new[] { HealthCheckType.DNSRESOLVERS };

    public bool Describe(CheckAssessment check, int maxRows) {
        DnsResolverAssessmentInfo? info = check.Sources.OfType<DnsResolverAssessmentInfo>().FirstOrDefault();
        if (info == null) {
            return false;
        }

        int replies = info.Replies.Count;
        int expected = info.ExpectedReplies;
        check.Metrics.Add(Metric("Resolvers asked", N(info.ResolverCount)));
        check.Metrics.Add(Metric("Replies as expected", $"{N(expected)} of {N(replies)}",
            replies == 0 ? MetricState.Neutral : expected == replies ? MetricState.Good : MetricState.Warning));
        int blocked = info.Replies.Count(static reply => reply.IsBlocked);
        if (blocked > 0) {
            check.Metrics.Add(Metric("Blocked", N(blocked), MetricState.Error));
        }

        Fact(check, "Answer differences", info.AnswerVariationNote);
        var evidence = new CheckEvidence {
            Title = "Resolver replies", Kind = CheckEvidenceKind.Table, Volatile = true,
            Omitted = Math.Max(0, replies - maxRows)
        };
        evidence.Columns.AddRange(ReplyColumns);
        foreach (DnsResolverReply reply in info.Replies.Take(maxRows)) {
            evidence.Rows.Add(Row(reply));
        }
        if (evidence.Rows.Count > 0) {
            check.Evidence.Add(evidence);
        }
        return true;
    }

    internal static List<string> Row(DnsResolverReply reply) => new() {
        reply.Resolver,
        reply.RecordType.ToString(),
        reply.ResponseCode?.ToString() ?? string.Empty,
        reply.Problem ?? string.Empty,
        reply.Received ? YesNo(reply.AuthenticData) : string.Empty,
        string.Join(", ", reply.ExtendedDnsErrors.Select(static error =>
            string.IsNullOrEmpty(error.Name) ? error.Code.ToString(CultureInfo.InvariantCulture) : $"{error.Code} {error.Name}")),
        reply.Transport,
        reply.WireBytes?.ToString(CultureInfo.InvariantCulture) ?? string.Empty,
        reply.ElapsedMs.ToString("F0", CultureInfo.InvariantCulture),
        string.Join(", ", reply.Answers.Take(12))
    };
}
