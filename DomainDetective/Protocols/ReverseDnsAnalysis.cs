using DnsClientX;
using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Threading;
using System.Threading.Tasks;

namespace DomainDetective {
    /// <summary>
    /// Validates PTR records for MX hosts.
    /// </summary>
    /// <para>Part of the DomainDetective project.</para>
    public class ReverseDnsAnalysis : IHasAssessments {
        /// <summary>Gets or sets the subject value.</summary>
        public string? Subject { get; set; }
        /// <summary>Provides DNS configuration for lookups.</summary>
        public DnsConfiguration DnsConfiguration { get; set; } = new DnsConfiguration();

        /// <summary>Optional DNS query override.</summary>
        public Func<string, DnsRecordType, Task<DnsAnswer[]>>? QueryDnsOverride { private get; set; }

        /// <summary>Optional override returning raw DNS responses.</summary>
        public Func<string, DnsRecordType, Task<IEnumerable<DnsResponse>>>? QueryDnsFullOverride { private get; set; }

        private const int MaxLabelLength = 63;
        private const int MaxHostNameLength = 253;
        private static readonly string[] CloudHints = new[] {
            "amazonaws.com", "compute-1.amazonaws.com", "googleusercontent.com", "cloudflare.com", "azure.com", "windows.net",
            "digitalocean.com", "linode.com", "ovh.net", "hetzner", "akamaiedge.net", "akamaitechnologies.com", "fastly.net"
        };

        private const int ParallelLookupLimit = 4;

        private static string NormalizeHost(string? host) =>
            host?.Trim().TrimEnd('.').ToLowerInvariant() ?? string.Empty;

        private static bool IsValidPtrName(string name) {
            if (string.IsNullOrWhiteSpace(name) || name.Length > MaxHostNameLength) {
                return false;
            }

            var labels = NormalizeHost(name).Split('.');
            foreach (var label in labels) {
                if (label.Length == 0 || label.Length > MaxLabelLength ||
                    !IsAsciiLetterOrDigit(label[0]) || !IsAsciiLetterOrDigit(label[label.Length - 1])) {
                    return false;
                }

                for (int index = 1; index < label.Length - 1; index++) {
                    char character = label[index];
                    if (character != '-' && !IsAsciiLetterOrDigit(character)) {
                        return false;
                    }
                }
            }

            return true;
        }

        private static bool IsAsciiLetterOrDigit(char character) =>
            (character >= 'a' && character <= 'z') ||
            (character >= 'A' && character <= 'Z') ||
            (character >= '0' && character <= '9');

        /// <summary>Represents PTR lookup result for a single address.</summary>
        /// <para>Part of the DomainDetective project.</para>
        public class ReverseDnsResult {
            /// <summary>Gets or sets the ip address value.</summary>
            public string IpAddress { get; set; } = string.Empty;
            /// <summary>Gets or sets the ptr record value.</summary>
            public string? PtrRecord { get; set; }
            /// <summary>All PTR records returned for the IP.</summary>
            public List<string> PtrRecords { get; } = new();
            /// <summary>Gets or sets the expected host value.</summary>
            public string ExpectedHost { get; set; } = string.Empty;
            /// <summary>True when <see cref="PtrRecord"/> equals <see cref="ExpectedHost"/>.</summary>
            public bool IsValid => string.Equals(PtrRecord, ExpectedHost, StringComparison.Ordinal);
            /// <summary>True when any PTR hostname resolves back to <see cref="IpAddress"/>.</summary>
            public bool FcrDnsValid { get; set; }
            /// <summary>
            /// True when the PTR lookup returned no records and no conclusive answer (for example SERVFAIL or a timeout),
            /// so a missing PTR record is unknown rather than confirmed.
            /// </summary>
            public bool PtrLookupFailed { get; set; }
            /// <summary>
            /// True when a PTR name could not be looked up, and no other name resolves back to <see cref="IpAddress"/>. Whether
            /// it does is then unknown.
            /// </summary>
            public bool ForwardLookupFailed { get; set; }
        }

        private static bool IsConclusive(DnsResponse response) =>
            string.IsNullOrEmpty(response.Error) && (response.Status == DnsResponseCode.NoError || response.Status == DnsResponseCode.NXDomain);

        /// <summary>Gets the collection of PTR results.</summary>
        public List<ReverseDnsResult> Results { get; private set; } = new();
        /// <summary>Indicates whether all MX hosts have matching PTR records.</summary>
        public bool AllValid => Results?.All(r => r.IsValid) == true;

        /// <summary>
        /// True when an A or AAAA lookup for a host did not answer conclusively (for example SERVFAIL or a timeout), so
        /// some of its addresses were never checked.
        /// </summary>
        public bool DiscoveryIncomplete { get; private set; }

        // An empty answer alone cannot tell a host without addresses from a failed lookup, so keep the status.
        private async Task<DnsAnswer[]> QueryHostAddresses(string name, DnsRecordType type, CancellationToken ct) {
            if (QueryDnsOverride != null) {
                return await QueryDnsOverride(name, type).WaitWithCancellation(ct);
            }

            DnsResponse response = await DnsConfiguration.QueryDNSResponse(name, type, cancellationToken: ct);
            if (!IsConclusive(response)) {
                DiscoveryIncomplete = true;
            }
            return response.Answers ?? Array.Empty<DnsAnswer>();
        }

        private async Task<DnsAnswer[]> QueryDns(string name, DnsRecordType type, CancellationToken ct) {
            if (QueryDnsOverride != null) {
                return await QueryDnsOverride(name, type).WaitWithCancellation(ct);
            }

            return await DnsConfiguration.QueryDNS(name, type, cancellationToken: ct);
        }

        private async Task<(DnsAnswer[] Answers, bool Conclusive)> QueryForward(string name, DnsRecordType type, CancellationToken ct) {
            if (QueryDnsOverride != null) {
                return (await QueryDnsOverride(name, type).WaitWithCancellation(ct), true);
            }
            DnsResponse response = await DnsConfiguration.QueryDNSResponse(name, type, cancellationToken: ct);
            return (response.Answers ?? Array.Empty<DnsAnswer>(), IsConclusive(response));
        }

        private async Task<IEnumerable<DnsResponse>> QueryDnsFull(string name, DnsRecordType type, CancellationToken ct) {
            if (QueryDnsFullOverride != null) {
                return await QueryDnsFullOverride(name, type).WaitWithCancellation(ct);
            }

            return await DnsConfiguration.QueryFullDNS(new[] { name }, type, cancellationToken: ct);
        }

        /// <summary>
        /// Checks PTR records for the specified MX hosts.
        /// </summary>
        /// <param name="hosts">MX host names.</param>
        /// <param name="logger">Optional diagnostic logger.</param>
        public Task AnalyzeHosts(IEnumerable<string> hosts, InternalLogger? logger = null) => AnalyzeHosts(hosts, logger, default);

        internal async Task AnalyzeHosts(IEnumerable<string> hosts, InternalLogger? logger, CancellationToken cancellationToken) {
            var bag = new ConcurrentBag<ReverseDnsResult>();
            AssessmentCollector.StartRun(this, cancellationToken);
            DiscoveryIncomplete = false;
            var hostList = hosts?.Where(h => !string.IsNullOrWhiteSpace(h)).ToList() ?? new List<string>();
            using var semaphore = new SemaphoreSlim(ParallelLookupLimit);
            var tasks = hostList.Select(async host => {
                await semaphore.WaitAsync(cancellationToken);
                try {
                    var hostResults = await AnalyzeHost(host, logger, cancellationToken);
                    foreach (var r in hostResults) {
                        bag.Add(r);
                    }
                } finally {
                    semaphore.Release();
                }
            });
            await Task.WhenAll(tasks);
            Results = bag.ToList();
        }

        private async Task<List<ReverseDnsResult>> AnalyzeHost(string host, InternalLogger? logger, CancellationToken cancellationToken) {
            var results = new List<ReverseDnsResult>();
            if (string.IsNullOrWhiteSpace(host)) {
                return results;
            }

            using var _collector = logger != null ? AssessmentCollector.ForAnalysis(logger, this, category: "RDNS", target: host) : null;
            var aTask = QueryHostAddresses(host, DnsRecordType.A, cancellationToken);
            var aaaaTask = QueryHostAddresses(host, DnsRecordType.AAAA, cancellationToken);
            await Task.WhenAll(aTask, aaaaTask);
            var aRecords = aTask.Result;
            var aaaaRecords = aaaaTask.Result ?? Array.Empty<DnsAnswer>();
            var addressResults = await Helpers.AuthoritativeDnsProbes.RunAsync(aRecords.Concat(aaaaRecords).ToArray(), async record => {
                var recData = record.Data ?? record.DataRaw;
                if (!IPAddress.TryParse(recData, out var ip)) {
                    return (ReverseDnsResult?)null;
                }

                var ptrName = ip.ToPtrFormat() + (ip.AddressFamily == AddressFamily.InterNetworkV6 ? ".ip6.arpa" : ".in-addr.arpa");
                DnsAnswer[] ptrAnswers;
                bool truncated = false;
                bool lookupFailed = false;
                if (ip.AddressFamily == AddressFamily.InterNetworkV6) {
                    var resp = (await QueryDnsFull(ptrName, DnsRecordType.PTR, cancellationToken)).ToArray();
                    truncated = resp.Any(r => r.IsTruncated);
                    ptrAnswers = resp.SelectMany(r => r.Answers).ToArray();
                    lookupFailed = !resp.Any(IsConclusive);
                    if (truncated) {
                        if (QueryDnsOverride != null) {
                            ptrAnswers = await QueryDnsOverride(ptrName, DnsRecordType.PTR).WaitWithCancellation(cancellationToken);
                        } else {
                            using var tcpConfig = new DnsConfiguration(DnsEndpoint.SystemTcp, DnsConfiguration.DnsSelectionStrategy);
                            ptrAnswers = await tcpConfig.QueryDNS(ptrName, DnsRecordType.PTR, cancellationToken: cancellationToken);
                        }
                        if (ptrAnswers.Length == 0) {
                            lookupFailed = true;
                            logger?.WriteWarningCode(ReverseDnsCodes.TruncatedNoRecords, $"PTR query for {ip} was truncated and returned no records after TCP retry");
                        }
                    }
                } else if (QueryDnsOverride != null) {
                    ptrAnswers = await QueryDns(ptrName, DnsRecordType.PTR, cancellationToken);
                } else {
                    var response = await DnsConfiguration.QueryDNSResponse(ptrName, DnsRecordType.PTR, cancellationToken: cancellationToken);
                    ptrAnswers = response.Answers ?? Array.Empty<DnsAnswer>();
                    lookupFailed = !IsConclusive(response);
                }
                lookupFailed &= ptrAnswers.Length == 0;

                var ptrs = new List<string>();
                foreach (var ans in ptrAnswers) {
                    var rawPtr = ans.Data ?? ans.DataRaw;
                    if (IsValidPtrName(rawPtr)) {
                        var norm = NormalizeHost(rawPtr);
                        if (!string.IsNullOrEmpty(norm)) {
                            ptrs.Add(norm);
                        }
                    } else {
                        logger?.WriteWarningCode(ReverseDnsCodes.MalformedPtr, $"Malformed PTR record: {rawPtr}");
                    }
                }

                string? ptr = ptrs.FirstOrDefault();
                var result = new ReverseDnsResult {
                    IpAddress = ip.ToString(),
                    PtrRecord = ptr,
                    ExpectedHost = NormalizeHost(host),
                    PtrLookupFailed = lookupFailed
                };
                result.PtrRecords.AddRange(ptrs);

                if (ptrs.Count > 0) {
                    logger?.WriteInformationCode(ReverseDnsCodes.PtrRecordPresent, "PTR record present for {0}", ip);
                    foreach (var p in ptrs) {
                        var fwdATask = QueryForward(p, DnsRecordType.A, cancellationToken);
                        var fwdAaaaTask = QueryForward(p, DnsRecordType.AAAA, cancellationToken);
                        await Task.WhenAll(fwdATask, fwdAaaaTask);
                        if (fwdATask.Result.Answers.Concat(fwdAaaaTask.Result.Answers).Any(r => IPAddress.TryParse(r.Data ?? r.DataRaw, out var address) && address.Equals(ip))) {
                            result.FcrDnsValid = true;
                            result.ForwardLookupFailed = false;
                            break;
                        }
                        var sameFamily = ip.AddressFamily == AddressFamily.InterNetworkV6 ? fwdAaaaTask.Result : fwdATask.Result;
                        result.ForwardLookupFailed |= !sameFamily.Conclusive;
                    }
                    if (result.IsValid) {
                        logger?.WriteInformationCode(ReverseDnsCodes.PtrMatchesMx, "PTR {0} matches MX host {1}", ptr, host);
                    }
                    if (result.FcrDnsValid) {
                        logger?.WriteInformationCode(ReverseDnsCodes.ForwardConfirmed, "PTR {0} resolves back to {1}", string.Join(", ", ptrs), ip);
                    } else if (result.ForwardLookupFailed) {
                        logger?.WriteWarningCode(ReverseDnsCodes.ForwardLookupFailed, "PTR {0} could not be looked up, so whether it maps back to {1} is unknown", string.Join(", ", ptrs), ip);
                    } else {
                        logger?.WriteWarningCode(ReverseDnsCodes.ForwardMismatch, "PTR {0} does not map back to {1}", string.Join(", ", ptrs), ip);
                    }

                    if (ptrs.Any(p => CloudHints.Any(h => p.IndexOf(h, StringComparison.Ordinal) >= 0))) {
                        logger?.WriteInformationCode(ReverseDnsCodes.SharedCloudManyToOne, "PTR points to shared cloud host: {0}", string.Join(", ", ptrs));
                    }
                }

                logger?.WriteVerbose($"PTR for {ip} -> {string.Join(", ", ptrs)}");
                return result;
            }, ParallelLookupLimit, cancellationToken).ConfigureAwait(false);
            results.AddRange(addressResults.Where(result => result != null).Cast<ReverseDnsResult>());

            return results;
        }

        /// <example>
        ///   <summary>Validate PTR records for MX hosts</summary>
        ///   <code>
        ///   var hc = new DomainHealthCheck();
        ///   await hc.Verify("example.com", new[] { HealthCheckType.REVERSEDNS });
        ///   </code>
        /// </example>
        public List<Assessment> Assessments { get; } = new();
        /// <summary>Represents the recommendations value.</summary>
        public IReadOnlyList<RecommendationAdvice> Recommendations => RecommendationEngine.From(Assessments);
    }
}
