using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;

namespace DomainDetective.CLI;

internal static partial class CommandUtilities {
    internal static async Task<IReadOnlyList<DomainHealthCheckRun>> RunDomainBatchAsync(string[] domains,
        HealthCheckType[] checks, int[]? danePorts, PortScanProfileDefinition.PortScanProfile[]? portProfiles,
        Func<string, DomainHealthCheck> factory, bool includePlainHttp, bool includeTakeover, CancellationToken token) {
        // The core owns domain admission, shared DNS limits, cancellation and
        // result order. The CLI owns presentation and factory-created results.
        var owned = new List<DomainHealthCheck>();
        DomainHealthCheck Create(string domain) {
            var health = factory(domain);
            lock (owned) { owned.Add(health); }
            return health;
        }
        try {
            return await DomainHealthCheck.VerifyBatchAsync(domains, checks, danePorts: danePorts,
                portScanProfiles: portProfiles, healthCheckFactory: Create,
                executionOptions: new HealthCheckExecutionOptions { IncludePlainHttp = includePlainHttp, IncludeTakeoverCname = includeTakeover }, cancellationToken: token).ConfigureAwait(false);
        } catch {
            foreach (var health in owned) { health.Dispose(); }
            throw;
        }
    }
}
