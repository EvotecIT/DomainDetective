using System;
using System.Collections.Generic;
using System.Linq;
using DnsClientX;

namespace DomainDetective.Network;

/// <summary>What a DNS benchmark says about which server to use.</summary>
public enum DnsBenchmarkVerdict {
    /// <summary>One server is clearly faster than the others.</summary>
    Clear,
    /// <summary>There is no clear difference between the fastest servers: it is too small to notice or may be chance.</summary>
    TooClose,
    /// <summary>There are too few answers to compare the servers.</summary>
    TooFewAnswers,
    /// <summary>Only one server answered reliably, so there is no other speed to compare it with.</summary>
    OnlyOneReliable,
    /// <summary>No server answered reliably.</summary>
    NoneReliable
}

/// <summary>How one server did in a DNS benchmark.</summary>
public enum DnsBenchmarkStanding {
    /// <summary>Clearly faster than every other server.</summary>
    Fastest,
    /// <summary>Not clearly slower than any other server.</summary>
    AsFast,
    /// <summary>Clearly slower than the fastest.</summary>
    Slower,
    /// <summary>Left more than one question in twenty without a usable answer.</summary>
    Unreliable
}

/// <summary>The result of one server in a DNS benchmark.</summary>
public sealed class DnsBenchmarkServer {
    /// <summary>Name of the server.</summary>
    public string Name { get; internal set; } = string.Empty;
    /// <summary>Address or host name that answered, when known.</summary>
    public string? Address { get; internal set; }
    /// <summary>How the server was asked, such as Udp or Doh, when known.</summary>
    public string? Transport { get; internal set; }
    /// <summary>Whether this computer uses the server now.</summary>
    public bool IsCurrent { get; internal set; }
    /// <summary>Number of questions asked.</summary>
    public int Questions { get; internal set; }
    /// <summary>Number of questions with a usable answer.</summary>
    public int Answered { get; internal set; }
    /// <summary>Time within which half of the answers arrived, in milliseconds.</summary>
    public double? MedianMs { get; internal set; }
    /// <summary>Time within which 95 percent of the answers arrived, in milliseconds.</summary>
    public double? Percentile95Ms { get; internal set; }
    /// <summary>Questions to which the server returned a record, such as "example.com A".</summary>
    public IReadOnlyList<string> Found { get; internal set; } = Array.Empty<string>();
    /// <summary>Questions to which the server answered that there is no such record, such as "example.com AAAA".</summary>
    public IReadOnlyList<string> NotFound { get; internal set; } = Array.Empty<string>();
    /// <summary>How the server did compared with the others.</summary>
    public DnsBenchmarkStanding Standing { get; internal set; }

    internal double[] Times { get; set; } = Array.Empty<double>();
    internal bool Reliable => Answered > 0 && Answered * 20 >= Questions * 19;
}

/// <summary>Ranks the servers of a DNS benchmark, and names a winner only when the measurements support one.</summary>
public sealed class DnsBenchmarkSummary {
    /// <summary>Fewer answers than this from a server are not enough to compare it.</summary>
    internal const int MinimumAnswers = 10;
    /// <summary>Nobody notices a smaller difference.</summary>
    internal const double NoticeableMs = 5;
    /// <summary>Standard deviations for 99 percent confidence. Several servers are compared, so 95 percent would name chance winners.</summary>
    private const double Confidence = 2.58;

    /// <summary>What the benchmark says.</summary>
    public DnsBenchmarkVerdict Verdict { get; private set; }
    /// <summary>The servers, reliable ones first, then by median time.</summary>
    public IReadOnlyList<DnsBenchmarkServer> Servers { get; private set; } = Array.Empty<DnsBenchmarkServer>();

    /// <summary>Ranks the servers of a finished benchmark.</summary>
    /// <param name="attempts">Every question of the benchmark, as returned by <see cref="ResolverBenchmarkRunner"/>.</param>
    /// <param name="current">Name of the target that this computer uses now, when it was part of the benchmark.</param>
    public static DnsBenchmarkSummary Create(IReadOnlyList<ResolverQueryAttemptResult> attempts, string? current = null) {
        if (attempts == null) throw new ArgumentNullException(nameof(attempts));
        List<DnsBenchmarkServer> servers = attempts.GroupBy(static attempt => (attempt.CandidateId, attempt.Target)).Select(group => {
            List<ResolverQueryAttemptResult> answers = group.Where(IsAnswer).ToList();
            double[] times = answers.Select(static attempt => attempt.Elapsed.TotalMilliseconds).OrderBy(static time => time).ToArray();
            string[] found = answers.Where(HasRecord).Select(Question).Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
            return new DnsBenchmarkServer {
                Name = group.Key.Target,
                Address = Known(answers, static attempt => attempt.Resolver), Transport = Known(answers, static attempt => attempt.Transport),
                Found = found, NotFound = answers.Select(Question).Except(found, StringComparer.OrdinalIgnoreCase).ToArray(),
                IsCurrent = current != null && group.Key.Target == current,
                Questions = group.Count(), Answered = times.Length, Times = times,
                MedianMs = times.Length == 0 ? null : (times[(times.Length - 1) / 2] + times[times.Length / 2]) / 2,
                Percentile95Ms = times.Length == 0 ? null : times[(int)Math.Ceiling(times.Length * 0.95) - 1],
                Standing = DnsBenchmarkStanding.Unreliable
            };
        }).OrderByDescending(static server => server.Reliable).ThenBy(static server => server.MedianMs ?? double.MaxValue)
            .ThenBy(static server => server.Name, StringComparer.OrdinalIgnoreCase).ToList();

        var summary = new DnsBenchmarkSummary { Servers = servers };
        List<DnsBenchmarkServer> reliable = servers.Where(static server => server.Reliable).ToList();
        if (reliable.Count == 0) {
            summary.Verdict = DnsBenchmarkVerdict.NoneReliable;
            return summary;
        }
        DnsBenchmarkServer first = reliable[0];
        foreach (DnsBenchmarkServer server in reliable) {
            server.Standing = server != first && ClearlySlower(server, first) ? DnsBenchmarkStanding.Slower : DnsBenchmarkStanding.AsFast;
        }
        if (reliable.Any(static server => server.Answered < MinimumAnswers)) {
            summary.Verdict = DnsBenchmarkVerdict.TooFewAnswers;
        } else if (reliable.Count == 1) {
            summary.Verdict = DnsBenchmarkVerdict.OnlyOneReliable;
        } else if (reliable.Count(static server => server.Standing == DnsBenchmarkStanding.AsFast) > 1) {
            summary.Verdict = DnsBenchmarkVerdict.TooClose;
        } else {
            summary.Verdict = DnsBenchmarkVerdict.Clear;
            first.Standing = DnsBenchmarkStanding.Fastest;
        }
        return summary;
    }

    private static string? Known(IEnumerable<ResolverQueryAttemptResult> answers, Func<ResolverQueryAttemptResult, string?> value) =>
        answers.Select(value).FirstOrDefault(static value => value is not (null or "" or "none"));

    private static string Question(ResolverQueryAttemptResult attempt) => $"{attempt.Name} {attempt.RecordType}";

    /// <summary>A name can exist without a record of the requested type.</summary>
    private static bool HasRecord(ResolverQueryAttemptResult attempt) =>
        attempt.Response?.Answers?.Any(answer => answer.Type == attempt.RecordType || attempt.RecordType == DnsRecordType.ANY) == true;

    /// <summary>That a name does not exist is an answer too; a server failure or a refusal is not.</summary>
    private static bool IsAnswer(ResolverQueryAttemptResult attempt) =>
        attempt.ErrorCode == DnsQueryErrorCode.None && attempt.ResponseReceived && attempt.Response?.Status is (DnsResponseCode.NoError or DnsResponseCode.NXDomain);

    /// <summary>
    /// Compares every answer of one server with every answer of the other (Mann-Whitney U test). A few very slow answers,
    /// which are common over the internet, distort an average but not this.
    /// </summary>
    private static bool ClearlySlower(DnsBenchmarkServer server, DnsBenchmarkServer first) {
        if (server.Answered < MinimumAnswers || first.Answered < MinimumAnswers || server.MedianMs - first.MedianMs < NoticeableMs) {
            return false;
        }
        double n = server.Answered, m = first.Answered;
        double slower = server.Times.Sum(time => first.Times.Sum(other => time > other ? 1 : time.Equals(other) ? 0.5 : 0));
        // Equal times say nothing about the order, which leaves less room for chance.
        double total = n + m;
        double ties = server.Times.Concat(first.Times).GroupBy(static time => time).Sum(static group => Math.Pow(group.Count(), 3) - group.Count());
        return (slower - n * m / 2) / Math.Sqrt(n * m / 12 * (total + 1 - ties / (total * (total - 1)))) >= Confidence;
    }
}
