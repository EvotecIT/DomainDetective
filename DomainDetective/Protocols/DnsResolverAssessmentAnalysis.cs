using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json.Serialization;
using System.Threading;
using System.Threading.Tasks;
using DnsClientX;
using DomainDetective.Helpers;

namespace DomainDetective;

/// <summary>
/// Asks a set of recursive resolvers about a domain and judges each reply: does the name resolve,
/// does any resolver block it or fail DNSSEC validation, and did the reply arrive intact.
/// </summary>
/// <remarks>
/// Querying and expectation matching run through DnsClientX's resolver health workflow.
/// This analysis turns the replies into findings a domain owner can act on.
/// </remarks>
/// <para>Part of the DomainDetective project.</para>
public sealed class DnsResolverAssessmentAnalysis : IHasAssessments
{
    /// <summary>Resolvers used when <see cref="Resolvers"/> is not set: Cloudflare, Google and Quad9 over UDP.</summary>
    public static readonly IReadOnlyList<string> DefaultResolvers = new[] { "udp@1.1.1.1:53", "udp@8.8.8.8:53", "udp@9.9.9.9:53" };

    private static readonly int[] PolicyErrors = { 15, 16, 17, 18 };
    private static readonly int[] DnssecErrors = { 5, 6, 7, 8, 9, 10, 11, 12, 25 };
    private static readonly int[] StaleErrors = { 3, 19 };

    /// <summary>The domain being analyzed.</summary>
    public string? Subject { get; private set; }

    /// <summary>Resolver endpoints to ask, in DnsClientX endpoint syntax such as <c>udp@9.9.9.9:53</c> or a DoH URL. Up to eight.</summary>
    /// <remarks>Not serialized: a DoH URL can carry an account token. <see cref="Replies"/> name each resolver safely.</remarks>
    [JsonIgnore]
    public IReadOnlyList<string> Resolvers { get; set; } = DefaultResolvers;

    /// <summary>Sets <see cref="Resolvers"/> to known providers, with the first address of each.</summary>
    /// <param name="providers">Providers to compare.</param>
    public void UseResolvers(params DnsEndpoint[] providers) => Resolvers = (providers ?? throw new ArgumentNullException(nameof(providers)))
        .Select(static provider => DnsResolverEndpointFactory.From(provider)[0])
        .Select(static endpoint => endpoint.DohUrl != null ? (endpoint.RequestFormat == DnsRequestFormat.DnsOverHttp3 ? "doh3@" : string.Empty) + endpoint : $"{endpoint.Transport.ToString().ToLowerInvariant()}@{endpoint}").ToArray();

    /// <summary>Record types to ask for (default: A and AAAA).</summary>
    public IReadOnlyList<DnsRecordType> RecordTypes { get; set; } = new[] { DnsRecordType.A, DnsRecordType.AAAA };

    /// <summary>
    /// When true (the default), the name is expected to exist and a "does not exist" reply is an error.
    /// Set to false for a retired name that should no longer resolve.
    /// </summary>
    public bool ExpectNameExists { get; set; } = true;

    /// <summary>When true, a reply without the AD (authenticated data) bit is a warning. Use for DNSSEC-signed domains.</summary>
    public bool RequireAuthenticData { get; set; }

    /// <summary>Timeout per query in milliseconds.</summary>
    public int TimeoutMilliseconds { get; set; } = 3000;

    /// <summary>
    /// Optional override that answers a query for a resolver endpoint. Used by tests and offline callers.
    /// </summary>
    public Func<DnsResolverEndpoint, string, DnsRecordType, CancellationToken, Task<ResolverQueryAttemptResult>>? QueryOverride { get; set; }

    /// <summary>Every reply, one per resolver and record type.</summary>
    public IReadOnlyList<DnsResolverReply> Replies { get; private set; } = Array.Empty<DnsResolverReply>();

    /// <summary>Number of resolvers asked.</summary>
    public int ResolverCount { get; private set; }

    /// <summary>Number of replies with no problem.</summary>
    public int ExpectedReplies => Replies.Count(static reply => reply.Problem == null);

    /// <summary>How resolver answers can differ for reasons other than a fault (location, caching, split DNS).</summary>
    public string AnswerVariationNote { get; private set; } = string.Empty;

    /// <summary>Assessment collection for report-friendly output.</summary>
    public List<Assessment> Assessments { get; private set; } = new();

    /// <summary>Asks the configured resolvers about <paramref name="domain"/> and records the findings.</summary>
    public async Task AnalyzeAsync(string domain, InternalLogger? logger = null, CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(domain))
        {
            throw new ArgumentNullException(nameof(domain));
        }

        Reset();
        Subject = DomainHelper.ValidateIdn(domain);

        string[] configured = (Resolvers ?? Array.Empty<string>()).Where(static value => !string.IsNullOrWhiteSpace(value))
            .Select(static value => value.Trim()).Distinct(StringComparer.Ordinal).Take(8).ToArray();
        DnsRecordType[] types = (RecordTypes ?? Array.Empty<DnsRecordType>()).Distinct().ToArray();
        ResolverCount = configured.Length;
        if (configured.Length == 0 || types.Length == 0)
        {
            Add(AssessmentSeverity.Warning, DnsResolverCodes.NoResolvers, "No resolvers or record types were configured, so no resolver was asked.", Subject);
            return;
        }

        var profile = new ResolverHealthProfile
        {
            Name = "domain-detective",
            SchemaVersion = ResolverHealthProfile.CurrentSchemaVersion,
            ResolverEndpoints = configured,
            Names = new[] { Subject! },
            RecordTypes = types,
            TimeoutMs = TimeoutMilliseconds,
            RequestDnsSec = true,
            Expectations = types.Select(type => new ResolverHealthExpectation
            {
                Name = Subject!,
                RecordType = type,
                ResponseCode = ExpectNameExists ? DnsResponseCode.NoError : DnsResponseCode.NXDomain,
                AuthenticData = RequireAuthenticData && ExpectNameExists ? true : (bool?)null
            }).ToArray()
        };

        Dictionary<string, (string Endpoint, DnsResolverEndpoint Parsed)> byCandidate = MapCandidates(configured);
        ResolverHealthReport report = await ResolverHealthWorkflow.RunAsync(profile, explicitOverride: QueryOverride,
            cancellationToken: cancellationToken).ConfigureAwait(false);
        AnswerVariationNote = report.AnswerVariationNote;

        var replies = new List<DnsResolverReply>();
        foreach (ResolverProbeReport query in report.Queries)
        {
            foreach (ResolverProbeReportResult result in query.Results)
            {
                replies.Add(BuildReply(result, query.Summary.RecordType, byCandidate));
            }
        }

        Replies = replies.OrderBy(static reply => reply.Resolver, StringComparer.Ordinal).ThenBy(static reply => reply.RecordType).ToArray();
        AddFindings(types);
        logger?.WriteVerbose($"DNS resolvers: {ExpectedReplies}/{Replies.Count} replies as expected for {Subject}.");
    }

    private static Dictionary<string, (string Endpoint, DnsResolverEndpoint Parsed)> MapCandidates(string[] configured)
    {
        var map = new Dictionary<string, (string, DnsResolverEndpoint)>(StringComparer.Ordinal);
        foreach (string endpoint in configured)
        {
            DnsResolverEndpoint[] parsed = EndpointParser.TryParseMany(new[] { endpoint }, out _);
            if (parsed.Length != 1)
            {
                continue;
            }
            foreach (ResolverExecutionTarget target in ResolverExecutionPlanBuilder.BuildExplicitTargets(parsed))
            {
                map[target.CandidateId] = (DisplayEndpoint(endpoint, parsed[0]), parsed[0]);
            }
        }
        return map;
    }

    // A DoH path or query can carry an account token, so findings and evidence keep only the scheme and host.
    private static string DisplayEndpoint(string configured, DnsResolverEndpoint parsed) =>
        parsed.DohUrl is Uri url ? url.GetLeftPart(UriPartial.Authority) : configured;

    private DnsResolverReply BuildReply(ResolverProbeReportResult result, DnsRecordType type,
        IReadOnlyDictionary<string, (string Endpoint, DnsResolverEndpoint Parsed)> byCandidate)
    {
        DnsQueryExplanation? evidence = result.Explanation;
        var reply = new DnsResolverReply
        {
            Endpoint = result.Target,
            Resolver = result.Target,
            RecordType = type,
            Received = result.ResponseCode.HasValue,
            ResponseCode = result.ResponseCode,
            Answers = result.RequestedAnswers,
            AuthenticData = evidence?.ResolverAuthenticData ?? false,
            ExtendedDnsErrors = evidence?.ExtendedDnsErrors ?? Array.Empty<ExtendedDnsErrorInfo>(),
            Transport = DescribeTransport(result.RequestFormat, evidence),
            WireBytes = evidence?.WireResponseBytes,
            ElapsedMs = result.ElapsedMs
        };

        if (byCandidate.TryGetValue(result.CandidateId, out var configured))
        {
            reply.Endpoint = configured.Endpoint;
            // Name the transport the resolver was configured with; the probe result does not always carry it.
            reply.Transport = DescribeTransport(configured.Parsed.RequestFormat ?? DnsRequestFormatMapper.FromTransport(configured.Parsed.Transport), evidence);
            string host = configured.Parsed.DohUrl?.Host ?? configured.Parsed.Host ?? configured.Endpoint;
            if (configured.Parsed.TryGetKnownProvider(out DnsEndpoint provider))
            {
                reply.Provider = provider;
                reply.Resolver = $"{provider} ({host})";
            }
            else
            {
                reply.Resolver = host;
            }
        }

        Classify(reply, result, evidence);
        return reply;
    }

    private void Classify(DnsResolverReply reply, ResolverProbeReportResult result, DnsQueryExplanation? evidence)
    {
        ExtendedDnsErrorInfo? policy = reply.ExtendedDnsErrors.FirstOrDefault(static error => PolicyErrors.Contains(error.Code));
        ExtendedDnsErrorInfo? dnssec = reply.ExtendedDnsErrors.FirstOrDefault(static error => DnssecErrors.Contains(error.Code));

        if (!reply.Received)
        {
            Problem(reply, AssessmentSeverity.Warning, DnsResolverCodes.ReplyMissing,
                result.ErrorCode == DnsQueryErrorCode.Timeout ? "No reply before the timeout" : "No reply");
        }
        else if (evidence?.IsTruncated == true)
        {
            Problem(reply, AssessmentSeverity.Warning, DnsResolverCodes.ReplyTruncated, "The reply stayed truncated");
        }
        else if (policy != null)
        {
            Problem(reply, AssessmentSeverity.Error, DnsResolverCodes.PolicyBlocked, $"Blocks the name ({Describe(policy)})");
        }
        else if (dnssec != null)
        {
            Problem(reply, AssessmentSeverity.Error, DnsResolverCodes.DnssecFailed, $"DNSSEC validation failed ({Describe(dnssec)})");
        }
        else if (ExpectNameExists && reply.ResponseCode == DnsResponseCode.NXDomain)
        {
            Problem(reply, AssessmentSeverity.Error, DnsResolverCodes.NameMissing, "Says the name does not exist");
        }
        else if (!ExpectNameExists && reply.ResponseCode == DnsResponseCode.NoError)
        {
            Problem(reply, AssessmentSeverity.Warning, DnsResolverCodes.NameStillResolves, "Still resolves the name");
        }
        else if (result.ExpectationMet == false && reply.ResponseCode != (ExpectNameExists ? DnsResponseCode.NoError : DnsResponseCode.NXDomain))
        {
            Problem(reply, AssessmentSeverity.Error, DnsResolverCodes.ReplyFailed, $"Returned {reply.ResponseCode}");
        }
        else if (result.ExpectationMet == false)
        {
            Problem(reply, AssessmentSeverity.Warning, DnsResolverCodes.DnssecNotAuthenticated,
                result.ExpectationReason ?? "The resolver did not set AD");
        }
        else if (reply.ExtendedDnsErrors.FirstOrDefault(static error => StaleErrors.Contains(error.Code)) is { } stale)
        {
            Problem(reply, AssessmentSeverity.Warning, DnsResolverCodes.StaleAnswer, $"Served a stale answer ({Describe(stale)})");
        }
    }

    private static void Problem(DnsResolverReply reply, AssessmentSeverity severity, string code, string message)
    {
        reply.ProblemSeverity = severity;
        reply.ProblemCode = code;
        reply.Problem = message;
    }

    private void AddFindings(DnsRecordType[] types)
    {
        foreach (var group in Replies.Where(static reply => reply.Problem != null)
            .GroupBy(static reply => (reply.Resolver, reply.Endpoint, reply.ProblemCode, reply.Problem, reply.ProblemSeverity)))
        {
            string recordTypes = string.Join(", ", group.Select(static reply => reply.RecordType.ToString()));
            var assessment = Add(group.Key.ProblemSeverity!.Value, group.Key.ProblemCode!,
                $"{group.Key.Resolver}: {group.Key.Problem} ({recordTypes})", group.Key.Endpoint);
            assessment.Metadata["resolver"] = group.Key.Resolver;
            assessment.Metadata["recordTypes"] = recordTypes;
        }

        if (Replies.Count > 0 && Replies.All(static reply => reply.Problem == null))
        {
            string asked = string.Join(" and ", types.Select(static type => type.ToString()));
            Add(AssessmentSeverity.Info, DnsResolverCodes.AnswersExpected,
                $"All {ResolverCount} resolvers answered {asked} as expected.", Subject);
        }
    }

    private Assessment Add(AssessmentSeverity severity, string code, string message, string? target)
    {
        var assessment = new Assessment
        {
            Severity = severity,
            Code = code,
            Message = message,
            Category = "DNS resolvers",
            Source = nameof(DnsResolverAssessmentAnalysis),
            Target = target
        };
        Assessments.Add(assessment);
        return assessment;
    }

    private static string Describe(ExtendedDnsErrorInfo error) =>
        string.IsNullOrEmpty(error.Name) ? $"EDE {error.Code}" : $"EDE {error.Code} {error.Name}";

    private static string DescribeTransport(DnsRequestFormat format, DnsQueryExplanation? evidence)
    {
        if (format == DnsRequestFormat.DnsOverUDP && evidence?.TruncatedUdpResponseBytes != null)
        {
            return "UDP → TCP";
        }
        return format switch
        {
            DnsRequestFormat.DnsOverUDP => "UDP",
            DnsRequestFormat.DnsOverTCP => "TCP",
            DnsRequestFormat.DnsOverTLS => "DoT",
            DnsRequestFormat.DnsOverQuic => "DoQ",
            DnsRequestFormat.DnsOverHttp3 => "DoH3",
            DnsRequestFormat.DnsOverHttps or DnsRequestFormat.DnsOverHttpsWirePost or DnsRequestFormat.DnsOverHttpsJSON => "DoH",
            _ => format.ToString()
        };
    }

    /// <summary>Copies the results so a later run of this instance does not change the copy.</summary>
    internal DnsResolverAssessmentAnalysis CloneForSnapshot()
    {
        var clone = (DnsResolverAssessmentAnalysis)MemberwiseClone();
        clone.Assessments = new List<Assessment>(Assessments);
        return clone;
    }

    /// <summary>Clears the results of the previous run and keeps the configuration.</summary>
    internal void Reset()
    {
        Subject = null;
        Replies = Array.Empty<DnsResolverReply>();
        ResolverCount = 0;
        AnswerVariationNote = string.Empty;
        Assessments.Clear();
    }
}
