using DnsClientX;
using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;

namespace DomainDetective {
    public partial class DomainHealthCheck {

        /// <summary>
        /// Queries DNSSEC information for a domain.
        /// </summary>
        /// <param name="domainName">Domain to verify.</param>
        /// <param name="cancellationToken">Token to cancel the operation.</param>
        public Task VerifyDNSSEC(string domainName, CancellationToken cancellationToken = default) =>
            CompleteDirectCheckAsync(HealthCheckType.DNSSEC, () => VerifyDNSSECDirectCore(domainName, cancellationToken), cancellationToken, ownerDomain: domainName);

        private async Task VerifyDNSSECDirectCore(string domainName, CancellationToken cancellationToken = default) {
            if (string.IsNullOrWhiteSpace(domainName)) {
                throw new ArgumentNullException(nameof(domainName));
            }
            domainName = NormalizeDomain(domainName);
            // A public suffix such as nl or co.uk is a zone of its own, signed like any other.
            UpdateIsPublicSuffix(domainName);
            DnsSecAnalysis = new DnsSecAnalysis {
                QueryDnsResponseOverride = DnsConfiguration.QueryDnsResponseOverride
            };
            await DnsSecAnalysis.Analyze(domainName, _logger, DnsConfiguration, cancellationToken);
        }



        /// <summary>
        /// Tests MX hosts for open relay configuration.
        /// </summary>
        /// <param name="domainName">Domain to verify.</param>
        /// <param name="port">SMTP port to test.</param>
        /// <param name="cancellationToken">Token to cancel the operation.</param>
        public Task VerifyOpenRelay(string domainName, int port = 25, CancellationToken cancellationToken = default) =>
            CompleteDirectCheckAsync(HealthCheckType.OPENRELAY, () => VerifyOpenRelayDirectCore(domainName, port, cancellationToken), cancellationToken, ownerDomain: domainName);

        private async Task VerifyOpenRelayDirectCore(string domainName, int port = 25, CancellationToken cancellationToken = default) {
            if (string.IsNullOrWhiteSpace(domainName)) {
                throw new ArgumentNullException(nameof(domainName));
            }
            domainName = NormalizeDomain(domainName);
            UpdateIsPublicSuffix(domainName);
            if (!IsPublicSuffix) { ValidatePort(port); }
            AssessmentCollector.StartRun(OpenRelayAnalysis, cancellationToken);
            OpenRelayAnalysis.ServerResults.Clear();
            if (IsPublicSuffix) {
                return;
            }
            var mxRecords = await GetMxRecordsAsync(domainName, cancellationToken);
            IEnumerable<string> hosts = CertificateAnalysis.ExtractMxHosts(mxRecords);
            await OpenRelayAnalysis.AnalyzeServers(hosts, new[] { port }, _logger, cancellationToken);
        }

        /// <summary>
        /// Tests name servers for open recursion.
        /// </summary>
        public Task VerifyOpenResolver(string domainName, CancellationToken cancellationToken = default) =>
            CompleteDirectCheckAsync(HealthCheckType.OPENRESOLVER, () => VerifyOpenResolverDirectCore(domainName, cancellationToken), cancellationToken, ownerDomain: domainName);

        private async Task VerifyOpenResolverDirectCore(string domainName, CancellationToken cancellationToken = default) {
            if (string.IsNullOrWhiteSpace(domainName)) {
                throw new ArgumentNullException(nameof(domainName));
            }
            domainName = NormalizeDomain(domainName);
            UpdateIsPublicSuffix(domainName);
            AssessmentCollector.StartRun(OpenResolverAnalysis, cancellationToken);
            OpenResolverAnalysis.ServerResults.Clear();
            OpenResolverAnalysis.ServerDetails.Clear();
            OpenResolverAnalysis.Subject = domainName;
            if (IsPublicSuffix) {
                return;
            }
            var nsRecords = await DnsConfiguration.QueryPolicyDNS(domainName, DnsRecordType.NS, cancellationToken: cancellationToken);
            var hosts = nsRecords
                .Select(r => (r.Data ?? string.Empty).Trim('.'))
                .Where(h => !string.IsNullOrWhiteSpace(h))
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .ToArray();
            if (hosts.Length == 0) {
                return;
            }
            await OpenResolverAnalysis.AnalyzeServers(hosts, new[] { 53 }, _logger, cancellationToken);
        }
    }
}
