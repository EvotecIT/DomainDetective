using DnsClientX;
using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;

namespace DomainDetective {
    /// <summary>
    /// Analyzes Autodiscover related DNS records.
    /// </summary>
    /// <para>Part of the DomainDetective project.</para>
    /// <remarks>
    /// Results indicate whether common autodiscover records are present and
    /// where they point, assisting in troubleshooting client configuration.
    /// </remarks>
    public class AutodiscoverAnalysis : IHasAssessments {
        /// <summary>Gets or sets the subject value.</summary>
        public string? Subject { get; set; }
        /// <summary>DNS configuration used for lookups.</summary>
        public DnsConfiguration DnsConfiguration { get; set; } = new DnsConfiguration();

        /// <summary>Optional DNS query override.</summary>
        public Func<string, DnsRecordType, Task<DnsAnswer[]>>? QueryDnsOverride { private get; set; }

        private readonly List<AutodiscoverEndpointResult> _endpoints = new();
        /// <summary>Results of endpoint checks in the order attempted.</summary>
        public IReadOnlyList<AutodiscoverEndpointResult> Endpoints => _endpoints;
        /// <summary>Populate endpoint results discovered by HTTP analysis.</summary>
        public void SetHttpEndpoints(IReadOnlyList<AutodiscoverEndpointResult>? endpoints)
        {
            _endpoints.Clear();
            if (endpoints == null) return;
            foreach (var e in endpoints) if (e != null) _endpoints.Add(e);
        }
        /// <summary>Gets a value indicating whether the _autodiscover._tcp SRV record exists.</summary>
        public bool SrvRecordExists { get; private set; }
        /// <summary>Gets the SRV target host if present.</summary>
        public string? SrvTarget { get; private set; }
        /// <summary>Gets the SRV port if present.</summary>
        public int SrvPort { get; private set; }
        /// <summary>Gets a value indicating whether autoconfig CNAME exists.</summary>
        public bool AutoconfigCnameExists { get; private set; }
        /// <summary>Gets the autoconfig CNAME target.</summary>
        public string? AutoconfigTarget { get; private set; }
        /// <summary>Gets a value indicating whether autodiscover CNAME exists.</summary>
        public bool AutodiscoverCnameExists { get; private set; }
        /// <summary>Gets the autodiscover CNAME target.</summary>
        public string? AutodiscoverTarget { get; private set; }

        /// <summary>
        /// Queries DNS for Autodiscover related records.
        /// </summary>
        private async Task<DnsAnswer[]> QueryDns(string name, DnsRecordType type, DnsConfiguration config, CancellationToken cancellationToken) {
            if (QueryDnsOverride != null) {
                return await QueryDnsOverride(name, type).WaitWithCancellation(cancellationToken).ConfigureAwait(false);
            }
            try {
                return await config.QueryPolicyDNS(name, type, cancellationToken: cancellationToken).ConfigureAwait(false);
            } catch (DnsQueryFailureException) {
                // The addresses can still be tried. Without an answer there, the failed lookup is reported.
                lock (_failedLookups) {
                    _failedLookups.Add(name);
                }
                return Array.Empty<DnsAnswer>();
            }
        }

        private readonly HashSet<string> _failedLookups = new(StringComparer.OrdinalIgnoreCase);
        /// <summary>Gets the names whose DNS lookup failed, so nothing shows whether they have a record.</summary>
        public IReadOnlyCollection<string> FailedLookups => _failedLookups;

        /// <summary>Gets the assessments value.</summary>
        public List<Assessment> Assessments { get; } = new();

        /// <summary>Executes the analyze operation.</summary>
        public async Task Analyze(string domainName, DnsConfiguration config, InternalLogger logger, CancellationToken cancellationToken = default) {
            if (string.IsNullOrWhiteSpace(domainName)) {
                throw new ArgumentNullException(nameof(domainName));
            }

            cancellationToken.ThrowIfCancellationRequested();
            Subject = domainName;
            SrvRecordExists = AutoconfigCnameExists = AutodiscoverCnameExists = false;
            SrvTarget = AutoconfigTarget = AutodiscoverTarget = null;
            SrvPort = 0;
            Assessments.Clear();
            _endpoints.Clear();
            _failedLookups.Clear();
            var srvTask = QueryDns($"_autodiscover._tcp.{domainName}", DnsRecordType.SRV, config, cancellationToken);
            var acTask = QueryDns($"autoconfig.{domainName}", DnsRecordType.CNAME, config, cancellationToken);
            var adTask = QueryDns($"autodiscover.{domainName}", DnsRecordType.CNAME, config, cancellationToken);
            try {
                var srv = await srvTask.ConfigureAwait(false);
                if (srv != null && srv.Length > 0) {
                    SrvRecordExists = true;
                    var parts = srv[0].Data.Split(new[] { ' ' }, StringSplitOptions.RemoveEmptyEntries);
                    if (parts.Length >= 4 && int.TryParse(parts[2], out var port)) {
                        SrvPort = port;
                        SrvTarget = parts[3].TrimEnd('.');
                    }
                    if (string.IsNullOrWhiteSpace(SrvTarget)) {
                        using var _collector = AssessmentCollector.ForAnalysis(logger, this, category: "Autodiscover", target: domainName);
                        logger.WriteWarningCode(AutodiscoverCodes.BadSrvTarget, "_autodiscover._tcp SRV target missing or invalid");
                    }
                } else {
                    // One of these records is enough, so a missing one is no problem by itself. AssessService judges the outcome.
                    SrvRecordExists = false;
                    logger.WriteVerbose("No _autodiscover._tcp SRV record for {0}", domainName);
                }

                var ac = await acTask.ConfigureAwait(false);
                if (ac != null && ac.Length > 0) {
                    AutoconfigCnameExists = true;
                    AutoconfigTarget = ac[0].Data.TrimEnd('.');
                    if (string.IsNullOrWhiteSpace(AutoconfigTarget)) {
                        using var _collector = AssessmentCollector.ForAnalysis(logger, this, category: "Autodiscover", target: $"autoconfig.{domainName}");
                        logger.WriteWarningCode(AutodiscoverCodes.BadAutoconfigTarget, "Autoconfig CNAME target invalid");
                    }
                } else {
                    AutoconfigCnameExists = false;
                    logger.WriteVerbose("No CNAME record for autoconfig.{0}", domainName);
                }

                var ad = await adTask.ConfigureAwait(false);
                if (ad != null && ad.Length > 0) {
                    AutodiscoverCnameExists = true;
                    AutodiscoverTarget = ad[0].Data.TrimEnd('.');
                    if (string.IsNullOrWhiteSpace(AutodiscoverTarget)) {
                        using var _collector = AssessmentCollector.ForAnalysis(logger, this, category: "Autodiscover", target: $"autodiscover.{domainName}");
                        logger.WriteWarningCode(AutodiscoverCodes.BadAutodiscoverTarget, "Autodiscover CNAME target invalid");
                    }
                } else {
                    AutodiscoverCnameExists = false;
                    logger.WriteVerbose("No CNAME record for autodiscover.{0}", domainName);
                }
                cancellationToken.ThrowIfCancellationRequested();
            } finally {
                // Preserve the first failure while observing every admitted hint.
                try { await Task.WhenAll(srvTask, acTask, adTask).ConfigureAwait(false); } catch { }
                cancellationToken.ThrowIfCancellationRequested();
            }
        }

        /// <summary>Warns when DNS sends clients to an Autodiscover service that none of the tried addresses reached.</summary>
        internal async Task AssessServiceAsync(AutodiscoverHttpAnalysis http, DnsConfiguration config, InternalLogger logger, CancellationToken cancellationToken) {
            // A search that ran out of time has its own warning.
            if (http.BudgetExhausted || http.Endpoints.Any(endpoint => endpoint.DiscoverySucceeded)) {
                return;
            }
            using var collector = AssessmentCollector.ForAnalysis(logger, this, category: "Autodiscover", target: Subject);
            string target = AutodiscoverTarget ?? string.Empty;
            if (target.IndexOf("outlook.com", StringComparison.OrdinalIgnoreCase) >= 0 || target.IndexOf("office365.com", StringComparison.OrdinalIgnoreCase) >= 0) {
                logger.WriteWarningCode(AutodiscoverCodes.Office365FlowFailed, "Autodiscover CNAME targets Outlook, but HTTP Autodiscover did not return a recognized service response.");
                return;
            }
            string? host = !string.IsNullOrWhiteSpace(target) ? target : !string.IsNullOrWhiteSpace(SrvTarget) ? SrvTarget : null;
            foreach (DnsRecordType type in new[] { DnsRecordType.A, DnsRecordType.AAAA }) {
                if (host == null && (await QueryDns($"autodiscover.{Subject}", type, config, cancellationToken).ConfigureAwait(false))?.Any(answer => answer.Type == type) == true) {
                    host = $"autodiscover.{Subject}";
                }
            }
            // autoconfig is another protocol, which these addresses do not use.
            string[] failed = _failedLookups.Where(name => !name.StartsWith("autoconfig.", StringComparison.OrdinalIgnoreCase)).OrderBy(name => name, StringComparer.Ordinal).ToArray();
            if (host == null && failed.Length > 0) {
                logger.WriteWarningCode(AutodiscoverCodes.DnsLookupFailed, "The DNS lookup of {0} failed, so it is unknown whether the domain uses Autodiscover", string.Join(" and ", failed));
            }
            // A service that asks for a sign-in answers, even when nothing shows which software it is.
            if (host != null && !http.Endpoints.Any(endpoint => endpoint.StatusCode == 401
                && (string.Equals(endpoint.FinalHost, host, StringComparison.OrdinalIgnoreCase) || string.Equals(endpoint.FinalHost, $"autodiscover.{Subject}", StringComparison.OrdinalIgnoreCase)))) {
                logger.WriteWarningCode(AutodiscoverCodes.CheckFailed, "DNS sends mail clients to {0} for Autodiscover, but no address returned an Autodiscover response", host);
            }
        }
    }
}
