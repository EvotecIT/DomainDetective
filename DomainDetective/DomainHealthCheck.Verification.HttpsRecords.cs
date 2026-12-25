using System;
using System.Threading;
using System.Threading.Tasks;

namespace DomainDetective;

public partial class DomainHealthCheck {
    /// <summary>
    /// Reads the HTTPS records of a domain and its www name, and checks their addresses, ports, protocols and Encrypted
    /// Client Hello settings against the servers.
    /// </summary>
    /// <param name="domainName">Domain to check.</param>
    /// <param name="cancellationToken">Token to cancel the operation.</param>
    public Task VerifyHttpsRecordsAsync(string domainName, CancellationToken cancellationToken = default) =>
        CompleteDirectCheckAsync(HealthCheckType.HTTPSRECORDS, () => VerifyHttpsRecordsDirectCore(domainName, cancellationToken), cancellationToken, ownerDomain: domainName);

    private async Task VerifyHttpsRecordsDirectCore(string domainName, CancellationToken cancellationToken) {
        if (string.IsNullOrWhiteSpace(domainName)) {
            throw new ArgumentNullException(nameof(domainName));
        }
        domainName = NormalizeDomain(domainName);
        UpdateIsPublicSuffix(domainName);
        if (IsPublicSuffix) {
            HttpsRecordsAnalysis.Reset();
            return;
        }
        await HttpsRecordsAnalysis.AnalyzeAsync(domainName, DnsConfiguration, cancellationToken).ConfigureAwait(false);
    }
}
