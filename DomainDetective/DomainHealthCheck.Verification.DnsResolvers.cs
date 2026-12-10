using System;
using System.Threading;
using System.Threading.Tasks;

namespace DomainDetective;

public partial class DomainHealthCheck
{
    /// <summary>
    /// Asks the resolvers configured on <see cref="DnsResolverAssessment"/> about the domain and records
    /// missing, blocked, failing and DNSSEC-invalid replies.
    /// </summary>
    public Task VerifyDnsResolversAsync(string domainName, CancellationToken cancellationToken = default) =>
        CompleteDirectCheckAsync(HealthCheckType.DNSRESOLVERS, () => VerifyDnsResolversAsyncDirectCore(domainName, cancellationToken), cancellationToken, ownerDomain: domainName);

    private async Task VerifyDnsResolversAsyncDirectCore(string domainName, CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(domainName))
        {
            throw new ArgumentNullException(nameof(domainName));
        }

        domainName = NormalizeDomain(domainName);
        UpdateIsPublicSuffix(domainName);
        if (IsPublicSuffix)
        {
            DnsResolverAssessment.Reset();
            return;
        }

        await DnsResolverAssessment.AnalyzeAsync(domainName, _logger, cancellationToken).ConfigureAwait(false);
    }
}
