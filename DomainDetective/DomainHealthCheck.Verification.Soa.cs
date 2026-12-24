using DnsClientX;
using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;

namespace DomainDetective {
    public partial class DomainHealthCheck {
        /// <summary>
        /// Queries SOA record for a domain and performs analysis.
        /// </summary>
        /// <param name="domainName">Domain to verify.</param>
        /// <param name="cancellationToken">Token to cancel the operation.</param>
        public Task VerifySOA(string domainName, CancellationToken cancellationToken = default) =>
            CompleteDirectCheckAsync(HealthCheckType.SOA, () => VerifySOADirectCore(domainName, cancellationToken), cancellationToken, ownerDomain: domainName);

        private async Task VerifySOADirectCore(string domainName, CancellationToken cancellationToken = default) {
            if (string.IsNullOrWhiteSpace(domainName)) {
                throw new ArgumentNullException(nameof(domainName));
            }
            domainName = NormalizeDomain(domainName);
            UpdateIsPublicSuffix(domainName);
            AssessmentCollector.StartRun(SOAAnalysis, cancellationToken);
            if (IsPublicSuffix) {
                return;
            }
            var soa = await DnsConfiguration.QueryPolicyDNS(domainName, DnsRecordType.SOA, cancellationToken: cancellationToken);
            var ns = await DnsConfiguration.QueryPolicyDNS(domainName, DnsRecordType.NS, cancellationToken: cancellationToken);
            SOAAnalysis.Subject = domainName;
            await SOAAnalysis.AnalyzeSoaRecords(soa, _logger, ns);
        }

        /// <summary>
        /// Analyzes a raw SOA record.
        /// </summary>
        /// <param name="soaRecord">SOA record text.</param>
        /// <param name="cancellationToken">Token to cancel the operation.</param>
        public Task CheckSOA(string soaRecord, CancellationToken cancellationToken = default) =>
            CompleteDirectCheckAsync(HealthCheckType.SOA, () => CheckSOADirectCore(soaRecord, cancellationToken), cancellationToken);

        private async Task CheckSOADirectCore(string soaRecord, CancellationToken cancellationToken = default) {
            await SOAAnalysis.AnalyzeSoaRecords(new List<DnsAnswer> {
                new DnsAnswer {
                    DataRaw = soaRecord,
                    Type = DnsRecordType.SOA
                }
            }, _logger);
        }
    }
}
