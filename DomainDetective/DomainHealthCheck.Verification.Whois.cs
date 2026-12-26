using System;
using System.Threading;
using System.Threading.Tasks;

namespace DomainDetective {
    public partial class DomainHealthCheck {
        /// <summary>
        /// Queries WHOIS information and IANA RDAP for a domain.
        /// </summary>
        public Task CheckWHOIS(string domain, CancellationToken cancellationToken = default) =>
            CompleteDirectCheckAsync(HealthCheckType.WHOIS, () => CheckWHOISDirectCore(domain, cancellationToken), cancellationToken, ownerDomain: domain);

        private async Task CheckWHOISDirectCore(string domain, CancellationToken cancellationToken = default) {
            var configured = WhoisAnalysis;
            WhoisAnalysis = new WhoisAnalysis {
                Timeout = configured.Timeout,
                FollowReferral = configured.FollowReferral,
                MaxReferralDepth = configured.MaxReferralDepth,
                DnsConfiguration = DnsConfiguration
            };
            domain = NormalizeDomain(domain);
            UpdateIsPublicSuffix(domain);
            try {
                await WhoisAnalysis.QueryWhoisServer(domain, cancellationToken);
            } catch (UnsupportedTldException) when (domain.IndexOf('.') > 0) {
                using var collector = AssessmentCollector.ForAnalysis(_logger, WhoisAnalysis, category: "WHOIS", target: domain);
                _logger.WriteInformationCode(WhoisCodes.NoServer, "The .{0} registry offers no WHOIS service. RDAP may hold the registration data.", domain.Substring(domain.LastIndexOf('.') + 1));
            }
            await WhoisAnalysis.QueryIana(domain, cancellationToken);
        }

        /// <summary>
        /// Queries RDAP information for a domain.
        /// </summary>
        public Task QueryRDAP(string domain, CancellationToken cancellationToken = default) =>
            CompleteDirectCheckAsync(HealthCheckType.RDAP, () => QueryRDAPDirectCore(domain, cancellationToken), cancellationToken, ownerDomain: domain);

        private async Task QueryRDAPDirectCore(string domain, CancellationToken cancellationToken = default) {
            cancellationToken.ThrowIfCancellationRequested();
            if (string.IsNullOrWhiteSpace(domain)) {
                throw new ArgumentNullException(nameof(domain));
            }

            domain = NormalizeDomain(domain);
            UpdateIsPublicSuffix(domain);
            await RdapAnalysis.Analyze(domain, _logger, cancellationToken);
        }
    }
}
