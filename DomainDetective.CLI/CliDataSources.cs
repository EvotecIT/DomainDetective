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

    internal static DomainHealthCheck Prepare(DomainHealthCheck health) {
        HealthCheck?.Invoke(health);
        return health;
    }

    internal static RdapAnalysis Prepare(RdapAnalysis analysis) {
        Registration?.Invoke(analysis);
        return analysis;
    }
}
