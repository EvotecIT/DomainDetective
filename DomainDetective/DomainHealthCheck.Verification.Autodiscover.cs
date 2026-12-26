using System;
using System.Threading;
using System.Threading.Tasks;

namespace DomainDetective {
    public partial class DomainHealthCheck {
        /// <summary>
        /// Verifies Autodiscover for a domain using DNS hints and an Outlook-like HTTP flow.
        /// </summary>
        /// <remarks>
        /// This performs two coordinated analyses:
        /// - DNS: Queries <c>_autodiscover._tcp</c> SRV, <c>autoconfig.&lt;domain&gt;</c> CNAME and <c>autodiscover.&lt;domain&gt;</c> CNAME.
        /// - HTTP: Attempts Autodiscover endpoints in Outlook order (HTTPS GET→POST on subdomain/root, HTTP redirects, Outlook v2 JSON
        ///   discovery with follow-up POST, then HTTPS GET→POST on CNAME and SRV targets when present).
        /// The DNS results are passed into the HTTP analysis (SRV target/port and CNAME target) to improve coverage.
        /// A missing record or an address that does not answer is normal, because clients try several. There is a warning when DNS sends
        /// clients to a service and none of the addresses returns a recognized response.
        /// </remarks>
        /// <param name="domainName">Domain to verify.</param>
        /// <param name="cancellationToken">Token to cancel the operation.</param>
        public Task VerifyAutodiscover(string domainName, CancellationToken cancellationToken = default) =>
            CompleteDirectCheckAsync(HealthCheckType.AUTODISCOVER, () => VerifyAutodiscoverDirectCore(domainName, cancellationToken), cancellationToken, ownerDomain: domainName);

        private async Task VerifyAutodiscoverDirectCore(string domainName, CancellationToken cancellationToken = default) {
            domainName = NormalizeDomain(domainName);
            AutodiscoverAnalysis = new AutodiscoverAnalysis {
                DnsConfiguration = DnsConfiguration
            };
            await AutodiscoverAnalysis.Analyze(domainName, DnsConfiguration, _logger, cancellationToken);
            AutodiscoverHttpAnalysis = new AutodiscoverHttpAnalysis {
                SrvTarget = AutodiscoverAnalysis.SrvTarget,
                SrvPort = AutodiscoverAnalysis.SrvPort == 0 ? null : AutodiscoverAnalysis.SrvPort,
                CnameTarget = AutodiscoverAnalysis.AutodiscoverTarget,
                EmailForPost = null // default to autodiscover@domain
            };
            await AutodiscoverHttpAnalysis.Analyze(domainName, _logger, cancellationToken);
            AutodiscoverAnalysis.SetHttpEndpoints(AutodiscoverHttpAnalysis.Endpoints);
            await AutodiscoverAnalysis.AssessServiceAsync(AutodiscoverHttpAnalysis, DnsConfiguration, _logger, cancellationToken);
        }
    }
}
