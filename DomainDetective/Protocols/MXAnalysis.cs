using DnsClientX;
using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Threading;
using System.Threading.Tasks;
using DomainDetective.Providers.Email;

namespace DomainDetective {
    /// <summary>
    ///
    ///
    /// Here are some of the key points for MX record analysis:
    /// 1.	The MX record should exist for the domain.
    /// 2.	The MX record should not point to a CNAME.
    /// 3.	The MX record should not point to an IP address.
    /// 4.	The MX record should not point to a domain that doesn't exist.
    /// 5.	The MX record should not point to a domain that doesn't have an A or AAAA record.
    /// </summary>
    /// <para>Part of the DomainDetective project.</para>
    public partial class MXAnalysis : IHasAssessments {
        /// <summary>Gets or sets the subject value.</summary>
        public string? Subject { get; set; }
        /// <summary>DNS configuration used for lookups.</summary>
        public DnsConfiguration DnsConfiguration { get; set; } = new DnsConfiguration();

        /// <summary>Optional DNS query override.</summary>
        public Func<string, DnsRecordType, Task<DnsAnswer[]>>? QueryDnsOverride { private get; set; }

        /// <summary>Maximum simultaneous direct DNS questions across the subject and all MX owners.
        /// The optional <see cref="DnsConfiguration.ResolverMaxConcurrency"/> also limits this matrix when smaller.</summary>
        public int AuthoritativeMaxParallelism { get; set; } = 32;

        /// <summary>MX records discovered during analysis.</summary>
        public List<string> MxRecords { get; private set; } = new List<string>();

        /// <summary>
        /// TTL values (seconds) for each MX record answer as returned by DNS.
        /// </summary>
        /// <remarks>
        /// MX commonly returns multiple answers; this analysis exposes both the raw TTL set and aggregate
        /// min/avg/max values to support operational TTL policy checks without additional DNS queries.
        /// </remarks>
        public IReadOnlyList<int> MxRecordTtls { get; private set; } = Array.Empty<int>();
        /// <summary>Minimum TTL (seconds) across MX answers (ignores 0).</summary>
        public int? MinMxTtl { get; private set; }
        /// <summary>Maximum TTL (seconds) across MX answers (ignores 0).</summary>
        public int? MaxMxTtl { get; private set; }
        /// <summary>Average TTL (seconds) across MX answers (ignores 0).</summary>
        public double? AvgMxTtl { get; private set; }

        /// <summary>Indicates whether at least one MX record exists.</summary>
        public bool MxRecordExists { get; private set; } // should be true
        /// <summary>Indicates that a record incorrectly points to a CNAME.</summary>
        public bool PointsToCname { get; private set; } // should be false
        /// <summary>True when at least one MX target's CNAME query could not complete.</summary>
        public bool CnameQueryFailed { get; private set; }
        /// <summary>Whether any recursive address or existence lookup for an MX target failed.</summary>
        public bool AddressQueryFailed { get; private set; }
        internal bool AddressExistenceQueryFailed { get; private set; }
        internal bool Ipv6QueryFailed { get; private set; }

        /// <summary>Indicates that a record incorrectly points to an IP address.</summary>
        public bool PointsToIpAddress { get; private set; } // should be false

        /// <summary>Indicates that a record points to a non-existent domain.</summary>
        public bool PointsToNonExistentDomain { get; private set; } // should be false

        /// <summary>Indicates that a record points to a domain without A/AAAA records.</summary>
        public bool PointsToDomainWithoutAOrAaaaRecord { get; private set; } // should be false

        /// <summary>Indicates whether MX priorities appear in ascending order.</summary>
        public bool PrioritiesInOrder { get; private set; } // RFC 5321 section 5.1

        /// <summary>Indicates whether backup MX servers are present.</summary>
        public bool HasBackupServers { get; private set; }

        /// <summary>True when an RFC 7505 "Null MX" is present (0 .).</summary>
        public bool HasNullMx { get; private set; }

        /// <summary>True when an MX host points to localhost.</summary>
        public bool PointsToLocalhost { get; private set; }

        /// <summary>True when at least one MX host has an AAAA record.</summary>
        public bool Ipv6Supported { get; private set; }

        // Integrity checks
        /// <summary>Gets or sets the mx ttl uniform value.</summary>
        public bool MxTtlUniform { get; private set; } = true;
        /// <summary>Gets or sets the mx rrset consistent across ns value.</summary>
        public bool MxRrsetConsistentAcrossNs { get; private set; } = true;
        /// <summary>Gets or sets the target address consistent across ns value.</summary>
        public bool TargetAddressConsistentAcrossNs { get; private set; } = true;
        /// <summary>Whether unavailable authoritative responses prevented complete MX address comparison.</summary>
        public bool TargetAddressComparisonIncomplete { get; private set; }
        /// <summary>Whether authoritative MX RRset replies were missing from the comparison.</summary>
        public bool MxRrsetComparisonIncomplete { get; private set; } = true;
        /// <summary>Whether every authoritative name server that answered holds the MX records the resolver returned. Null when none answered.</summary>
        public bool? MxRrsetMatchesNameServers { get; private set; }

        /// <summary>Relevant standards for MX analysis.</summary>
        public IReadOnlyList<StandardReference> RfcReferences => new[] {
            new StandardReference { Title = "Simple Mail Transfer Protocol", Reference = "RFC 5321", Url = "https://datatracker.ietf.org/doc/html/rfc5321" },
            new StandardReference { Title = "Null MX for No Service", Reference = "RFC 7505", Url = "https://datatracker.ietf.org/doc/html/rfc7505" }
        };

        /// <summary>Gets the assessments value.</summary>
        public List<Assessment> Assessments { get; } = new();
        /// <summary>Represents the recommendations value.</summary>
        public IReadOnlyList<RecommendationAdvice> Recommendations => RecommendationEngine.From(Assessments);

        private async Task<DnsAnswer[]> QueryDns(string name, DnsRecordType type, CancellationToken cancellationToken = default) {
            if (QueryDnsOverride != null) {
                return await QueryDnsOverride(name, type).WaitWithCancellation(cancellationToken);
            }

            return await DnsConfiguration.QueryPolicyDNS(name, type, cancellationToken: cancellationToken);
        }

        /// <summary>Analyzes mx records.</summary>
        public Task AnalyzeMxRecords(IEnumerable<DnsAnswer> dnsResults, InternalLogger logger)
            => AnalyzeMxRecords(dnsResults, logger, CancellationToken.None);

        /// <summary>Analyzes MX records while canceling and draining their recursive and authoritative probes.</summary>
        public async Task AnalyzeMxRecords(IEnumerable<DnsAnswer> dnsResults, InternalLogger logger, CancellationToken cancellationToken) {
            cancellationToken.ThrowIfCancellationRequested();
            try {
                await AnalyzeMxRecordsCoreAsync(dnsResults, logger, cancellationToken).ConfigureAwait(false);
                cancellationToken.ThrowIfCancellationRequested();
            } catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) {
                throw new OperationCanceledException(cancellationToken);
            }
        }

        private async Task AnalyzeMxRecordsCoreAsync(IEnumerable<DnsAnswer> dnsResults, InternalLogger logger, CancellationToken cancellationToken) {
            AssessmentCollector.StartRun(this, cancellationToken);
            using var _collector = AssessmentCollector.ForAnalysis(logger, this, category: "MX");
            // reset properties for repeated calls
            MxRecords = new List<string>();
            MxRecordTtls = Array.Empty<int>();
            MinMxTtl = null;
            MaxMxTtl = null;
            AvgMxTtl = null;
            TtlsFromAuthoritativeServers = false;
            _authoritativeTtlAnswers.Clear();
            MxRecordExists = false;
            PointsToCname = false;
            CnameQueryFailed = false;
            AddressQueryFailed = false;
            AddressExistenceQueryFailed = false;
            Ipv6QueryFailed = false;
            PointsToIpAddress = false;
            PointsToNonExistentDomain = false;
            PointsToDomainWithoutAOrAaaaRecord = false;
            PrioritiesInOrder = true;
            HasBackupServers = false;
            HasNullMx = false;
            PointsToLocalhost = false;
            Ipv6Supported = false;
            MxTtlUniform = true;
            MxRrsetConsistentAcrossNs = true;
            MxRrsetComparisonIncomplete = true;
            MxRrsetMatchesNameServers = null;
            TargetAddressConsistentAcrossNs = true;
            TargetAddressComparisonIncomplete = true;

            if (dnsResults == null) {
                logger.WriteVerbose("DNS query returned no results.");
                return;
            }

            var mxRecordList = dnsResults.ToList();
            MxRecordExists = mxRecordList.Any();

            var ttlArray = mxRecordList.Select(r => r.TTL).ToArray();
            MxRecordTtls = ttlArray;
            int? minTtl = null;
            int? maxTtl = null;
            long sumTtl = 0;
            int positiveCount = 0;
            foreach (var ttl in ttlArray) {
                if (ttl <= 0) {
                    continue;
                }

                positiveCount++;
                sumTtl += ttl;
                if (!minTtl.HasValue || ttl < minTtl.Value) {
                    minTtl = ttl;
                }
                if (!maxTtl.HasValue || ttl > maxTtl.Value) {
                    maxTtl = ttl;
                }
            }

            if (positiveCount > 0) {
                MinMxTtl = minTtl;
                MaxMxTtl = maxTtl;
                AvgMxTtl = (double)sumTtl / positiveCount;
            }

            var parsed = new List<(int Preference, string Host)>();
            foreach (var record in mxRecordList) {
                MxRecords.Add(record.Data);
                var parts = record.Data.Split(new[] { ' ' }, 2, System.StringSplitOptions.RemoveEmptyEntries);
                if (parts.Length == 2 && int.TryParse(parts[0], out var pref)) {
                    var host = parts[1].Trim('.');
                    if (pref == 0 && string.IsNullOrEmpty(host)) {
                        HasNullMx = true;
                        // Do not evaluate host lookups for null MX
                        continue;
                    }
                    if (string.IsNullOrWhiteSpace(host)) {
                        CnameQueryFailed = AddressQueryFailed = AddressExistenceQueryFailed = Ipv6QueryFailed = true;
                        using (_collector.PushTarget(Subject ?? string.Empty)) {
                            logger.WriteWarningCode("MX.Target.Invalid", "MX record with preference {0} has no usable target hostname.", pref);
                        }
                        continue;
                    }
                    parsed.Add((pref, host));
                    var lowerHost = host.ToLowerInvariant();
                    if (lowerHost == "localhost" || lowerHost == "localhost.localdomain" || lowerHost == "127.0.0.1") {
                        PointsToLocalhost = true;
                    }
                }
            }

            logger.WriteVerbose($"Analyzing MX records {string.Join(", ", MxRecords)}");

            var preferences = parsed.Select(p => p.Preference).ToList();
            if (preferences.Count > 1) {
                var stableSorted = parsed
                    .Select((p, index) => (p.Preference, index))
                    .OrderBy(p => p.Preference)
                    .ThenBy(p => p.index)
                    .Select(p => p.Preference)
                    .ToList();

                PrioritiesInOrder = preferences.SequenceEqual(stableSorted);
                HasBackupServers = preferences.Distinct().Count() > 1;
            }

            var evaluationList = parsed
                .GroupBy(p => p.Host, StringComparer.OrdinalIgnoreCase)
                .Select(g => (Preference: g.Min(x => x.Preference), Host: g.Key))
                .OrderBy(p => p.Preference)
                .ToList();

            var hostsMissingAddress = new List<string>();
            var cnameResults = await DomainDetective.Helpers.AuthoritativeDnsProbes.RunAsync(evaluationList, async item => {
                using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
                deadline.CancelAfter(TimeSpan.FromSeconds(2));
                DnsAnswer[] cnames;
                bool cnameSucceeded = true;
                bool cnameNxDomain = false;
                try {
                    if (QueryDnsOverride != null) {
                        cnames = FilterRecursiveAnswers(await QueryDns(item.Host, DnsRecordType.CNAME, deadline.Token), DnsRecordType.CNAME);
                    } else {
                        var response = await DnsConfiguration.QueryDNSResponse(item.Host, DnsRecordType.CNAME, cancellationToken: deadline.Token);
                        cnameSucceeded = string.IsNullOrEmpty(response.Error) &&
                            (response.Status == DnsResponseCode.NoError || response.Status == DnsResponseCode.NXDomain);
                        cnames = cnameSucceeded ? FilterRecursiveAnswers(response.Answers, DnsRecordType.CNAME) : Array.Empty<DnsAnswer>();
                        cnameNxDomain = cnameSucceeded && response.Status == DnsResponseCode.NXDomain;
                    }
                    deadline.Token.ThrowIfCancellationRequested();
                } catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) { throw; }
                catch (Exception ex) when (ex is OperationCanceledException && deadline.IsCancellationRequested || ex is TimeoutException ||
                    ex is System.Net.Sockets.SocketException || ex is System.IO.IOException || ex is System.Net.Http.HttpRequestException ||
                    ex is ArgumentException || ex is FormatException || ex is DnsClientException) {
                    cnames = Array.Empty<DnsAnswer>();
                    cnameSucceeded = false;
                }
                return (item.Host, Cnames: cnames, CnameSucceeded: cnameSucceeded, CnameNxDomain: cnameNxDomain);
            }, concurrency: Math.Max(1, Math.Min(8, DnsConfiguration.ResolverMaxConcurrency ?? 8)), cancellationToken: cancellationToken);
            // Complete bounded alias checks before adding competing address work to the resolver queue.
            var hostResults = await DomainDetective.Helpers.AuthoritativeDnsProbes.RunAsync(cnameResults, async item => {
                var aTask = QueryRecursiveEvidenceAsync(item.Host, DnsRecordType.A, cancellationToken);
                var aaaaTask = QueryRecursiveEvidenceAsync(item.Host, DnsRecordType.AAAA, cancellationToken);
                await Task.WhenAll(aTask, aaaaTask);
                var ns = aTask.Result.Answers?.Length == 0 && aaaaTask.Result.Answers?.Length == 0 &&
                    !aTask.Result.NxDomain && !aaaaTask.Result.NxDomain
                    ? await QueryRecursiveEvidenceAsync(item.Host, DnsRecordType.NS, cancellationToken) : (Answers: (DnsAnswer[]?)Array.Empty<DnsAnswer>(), NxDomain: false);
                var (cnames, cnameSucceeded) = (item.Cnames, item.CnameSucceeded);
                if (!cnameSucceeded) {
                    // Some name servers, such as those of Microsoft 365 mail hosts, only answer address queries.
                    (cnames, cnameSucceeded) = await ReadAliasFromAddressAsync(item.Host, cancellationToken);
                }
                return (item.Host, Cnames: cnames, CnameSucceeded: cnameSucceeded, A: aTask.Result.Answers, Aaaa: aaaaTask.Result.Answers,
                    Ns: ns.Answers, NxDomain: item.CnameNxDomain || aTask.Result.NxDomain || aaaaTask.Result.NxDomain || ns.NxDomain);
            }, cancellationToken: cancellationToken);
            foreach (var item in hostResults) {
                var host = item.Host;
                if (!item.CnameSucceeded) {
                    CnameQueryFailed = true;
                    logger.WriteWarningCode("MX.Cname.QueryFailed", "CNAME query for MX target {0} did not complete; alias status is unknown.", host);
                }
                PointsToCname = PointsToCname || item.Cnames.Any();
                PointsToIpAddress = PointsToIpAddress || IPAddress.TryParse(host, out _);
                if (item.A == null || item.Aaaa == null || item.Ns == null) {
                    AddressQueryFailed = true;
                    logger.WriteWarningCode("MX.Address.QueryFailed", "Address or existence lookup for MX target {0} did not complete; its address evidence is incomplete.", host);
                }
                var noA = item.A == null || item.A.Length == 0;
                var noAAAA = item.Aaaa == null || item.Aaaa.Length == 0;
                Ipv6QueryFailed |= item.Aaaa == null;
                AddressExistenceQueryFailed |= noA && noAAAA && !item.NxDomain && (item.A == null || item.Aaaa == null || item.Ns == null);
                Ipv6Supported = Ipv6Supported || !noAAAA;
                if (noA && noAAAA && (item.NxDomain || item.A != null && item.Aaaa != null && item.Ns != null)) {
                    var nonExistent = item.NxDomain;
                    PointsToNonExistentDomain = PointsToNonExistentDomain || nonExistent;
                    PointsToDomainWithoutAOrAaaaRecord = PointsToDomainWithoutAOrAaaaRecord || !nonExistent;
                    if (!nonExistent) { hostsMissingAddress.Add(host); }
                }
            }
            // Emit assessments
            if (!MxRecordExists) {
                using (_collector.PushTarget(Subject ?? string.Empty))
                    logger.WriteWarningCode(MxCodes.Missing, "No MX records found for domain");
            }
            if (PointsToCname) {
                using (_collector.PushTarget(Subject ?? string.Empty))
                    logger.WriteWarningCode(MxCodes.CnameTarget, "One or more MX hostnames point to CNAMEs");
            }
            if (PointsToIpAddress) {
                using (_collector.PushTarget(Subject ?? string.Empty))
                    logger.WriteWarningCode(MxCodes.IpTarget, "MX record points directly to an IP address");
            }
            if (PointsToNonExistentDomain) {
                using (_collector.PushTarget(Subject ?? string.Empty))
                    logger.WriteWarningCode(MxCodes.TargetNonExistent, "One or more MX hostnames do not exist");
            }
            if (PointsToDomainWithoutAOrAaaaRecord) {
                foreach (var h in hostsMissingAddress) {
                    using (_collector.PushTarget(h))
                        logger.WriteWarningCode(MxCodes.TargetNoAddressRecords, "MX hostname has no A/AAAA records");
                }
            }
            // DNS returns the records in any order, so the order of the answer says nothing about the domain.
            if (evaluationList.Count > 1) {
                using (_collector.PushTarget(Subject ?? string.Empty))
                    logger.WriteInformationCode(MxCodes.RedundantHosts, HasBackupServers ? "Multiple MX preferences detected" : "Several MX hosts share the same preference");
            } else if (evaluationList.Count == 1 && !HasNullMx) {
                // Use provider detection to decide whether a single MX is acceptable for this provider.
                var hosts = evaluationList.Select(e => e.Host).ToList();
                var match = EmailProviderDetector.Detect(hosts);
                bool singleOk = match.Primary != null && match.Primary.SingleMxOk;
                if (!singleOk) {
                    using (_collector.PushTarget(Subject ?? string.Empty))
                        logger.WriteWarningCode(MxCodes.NoBackupServers, "Only a single MX host detected; consider a backup MX");
                } else {
                    using (_collector.PushTarget(Subject ?? string.Empty))
                        logger.WriteInformationCode(MxCodes.SingleMxAllowedForProvider, $"Single MX acceptable for provider {match.Primary?.DisplayName}");
                }
            }
            if (HasNullMx) {
                using (_collector.PushTarget(Subject ?? string.Empty))
                    if (evaluationList.Count > 0) {
                        logger.WriteWarningCode(MxCodes.NullMxPresent, "Null MX (0 .) is published next to other MX records, so senders may not deliver mail (RFC 7505)");
                    } else {
                        logger.WriteInformationCode(MxCodes.NullMxPresent, "Null MX present (0 .): the domain states that it accepts no mail");
                    }
            }
            if (PointsToLocalhost) {
                using (_collector.PushTarget(Subject ?? string.Empty))
                    logger.WriteWarningCode(MxCodes.LocalhostTarget, "MX hostname points to localhost");
            }

            // Cross-NS RRset and address consistency (best-effort)
            try {
                if (!string.IsNullOrWhiteSpace(Subject)) {
                    await CheckCrossNsConsistencyAsync(Subject!, evaluationList.Select(e => e.Host), logger, _collector, cancellationToken);
                }
            } catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) { throw; }
            catch (Exception ex) when (ex is not OutOfMemoryException) {
                RecordRrsetCompleteness(0, 0, Subject ?? string.Empty, logger, _collector, discoveryIncomplete: true);
                TargetAddressComparisonIncomplete = true;
                logger.WriteDebug("MX cross-NS consistency check skipped: {0}", ex.Message);
            }
            await EvaluateAuthoritativeTtlsAsync(mxRecordList, hostResults.Select(item => (item.Host, item.A, item.Aaaa)), logger, _collector, cancellationToken).ConfigureAwait(false);
        }

        /// <summary>
        /// Validates MX record configuration based on collected analysis.
        /// </summary>
        /// <returns>
        /// <c>true</c> if configuration meets basic requirements; otherwise, <c>false</c>.
        /// </returns>
        public bool ValidMxConfiguration =>
            MxRecordExists
            && !CnameQueryFailed
            && !AddressQueryFailed
            && !PointsToCname
            && !PointsToIpAddress
            && !PointsToNonExistentDomain
            && !PointsToDomainWithoutAOrAaaaRecord;

        /// <summary>Validates mx configuration.</summary>
        public bool ValidateMxConfiguration() => ValidMxConfiguration;

        private static string NormalizeHost(string host) => (host ?? string.Empty).Trim().TrimEnd('.').ToLowerInvariant();

        private static string FormatMx(string data) {
            var parts = data.Split(new[] { ' ' }, 2, StringSplitOptions.RemoveEmptyEntries);
            if (parts.Length == 2 && int.TryParse(parts[0], out var pref)) {
                return pref + " " + NormalizeHost(parts[1]);
            }
            return data?.Trim() ?? string.Empty;
        }

    }

}
