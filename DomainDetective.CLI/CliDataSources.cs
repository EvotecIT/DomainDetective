using System.Threading;
using DnsClientX;

namespace DomainDetective.CLI;

/// <summary>
/// Where commands take DNS and registration data from. Empty in normal use, so commands ask the network. The tool that
/// records the terminal examples on the website sets these to answer from its own example data.
/// </summary>
internal static class CliDataSources {
    /// <summary>Prepares every health check a command creates before it runs.</summary>
    internal static Action<DomainHealthCheck>? HealthCheck { get; set; }

    /// <summary>Prepares every registration lookup a command creates before it runs.</summary>
    internal static Action<RdapAnalysis>? Registration { get; set; }

    /// <summary>Measures DNS servers in place of the network: servers, names, record types, attempts, progress.</summary>
    internal static Func<IReadOnlyList<ResolverExecutionTarget>, string[], DnsRecordType[], int, Action<int, int>?, CancellationToken, Task<ResolverQueryAttemptResult[]>>? DnsBenchmark { get; set; }

    internal static DomainHealthCheck Prepare(DomainHealthCheck health) {
        HealthCheck?.Invoke(health);
        return health;
    }

    internal static RdapAnalysis Prepare(RdapAnalysis analysis) {
        Registration?.Invoke(analysis);
        return analysis;
    }
}
