using DnsClientX;
using System;
using System.Collections.Generic;
using System.Linq;
using System.Runtime.ExceptionServices;
using System.Threading;
using System.Threading.Tasks;

namespace DomainDetective {
    public partial class DomainHealthCheck {
        /// <summary>
        /// Selectors of common mail providers that <see cref="Verify"/> tries when no DKIM selectors are given. Callers
        /// that know a domain's own selectors can add them to this list.
        /// </summary>
        public static IReadOnlyList<string> DefaultDkimSelectors { get; } =
            Definitions.DKIMSelectors.GuessSelectors().Distinct(StringComparer.OrdinalIgnoreCase).ToArray();

        /// <summary>
        /// Verifies DKIM records for the specified domain.
        /// </summary>
        /// <param name="domainName">Domain to inspect.</param>
        /// <param name="selectors">Selectors to query or <c>null</c> to auto detect.</param>
        /// <param name="cancellationToken">Token to cancel the operation.</param>
        public Task VerifyDKIM(string domainName, string[] selectors, CancellationToken cancellationToken = default) =>
            CompleteDirectCheckAsync(HealthCheckType.DKIM, () => VerifyDKIMDirectCore(domainName, selectors, cancellationToken), cancellationToken, ownerDomain: domainName);

        private Task VerifyDKIMDirectCore(string domainName, string[] selectors, CancellationToken cancellationToken = default) {
            return VerifyDKIM(domainName, selectors, includeMissingSelectors: false, cancellationToken);
        }

        /// <summary>
        /// Verifies DKIM records for the specified domain.
        /// </summary>
        /// <param name="domainName">Domain to inspect.</param>
        /// <param name="selectors">Selectors to query or <c>null</c> to auto detect.</param>
        /// <param name="includeMissingSelectors">When <c>true</c>, <c>AnalysisResults</c> will include entries for selectors that have no published DKIM record and warnings will be logged for those missing records. When <c>false</c>, selectors with no published DKIM record are omitted from <c>AnalysisResults</c> and no warnings are logged for them.</param>
        /// <param name="cancellationToken">Token to cancel the operation.</param>
        public Task VerifyDKIM(string domainName, string[] selectors, bool includeMissingSelectors, CancellationToken cancellationToken = default) =>
            CompleteDirectCheckAsync(HealthCheckType.DKIM, () => VerifyDKIMDirectCore(domainName, selectors, includeMissingSelectors, cancellationToken), cancellationToken, ownerDomain: domainName);

        private Task VerifyDKIMDirectCore(string domainName, string[] selectors, bool includeMissingSelectors, CancellationToken cancellationToken = default) =>
            VerifyDkimCoreAsync(domainName, selectors, includeMissingSelectors, cancellationToken, false);

        private async Task VerifyDkimCoreAsync(string domainName, string[] selectors, bool includeMissingSelectors,
            CancellationToken cancellationToken, bool discoverWellKnown, bool guessed = false) {
            DKIMAnalysis.Reset();
            if (string.IsNullOrWhiteSpace(domainName)) {
                throw new ArgumentNullException(nameof(domainName));
            }
            domainName = NormalizeDomain(domainName);
            DKIMAnalysis.Subject = domainName;
            if (selectors == null || selectors.Length == 0) {
                await DKIMAnalysis.QueryWellKnownSelectors(domainName, DnsConfiguration, _logger, cancellationToken);
                return;
            }

            var adsp = await DnsConfiguration.QueryDNS(
                $"_adsp._domainkey.{domainName}",
                DnsRecordType.TXT,
                filter: string.Empty,
                includeAliasesInFilter: true,
                cancellationToken: cancellationToken);
            if (adsp.Any()) {
                await DKIMAnalysis.AnalyzeAdspRecord(adsp, _logger);
            }

            var normalizedSelectors = selectors
                .Select(static selector => selector?.Trim())
                .Where(static selector => !string.IsNullOrWhiteSpace(selector))
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .Cast<string>()
                .ToArray();
            var explicitSelectors = new HashSet<string>(normalizedSelectors, StringComparer.OrdinalIgnoreCase);
            if (discoverWellKnown) {
                normalizedSelectors = normalizedSelectors.Concat(Definitions.DKIMSelectors.GuessSelectors())
                    .Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
            }
            DKIMAnalysis.SetSelectorScope(normalizedSelectors);
            var results = new DnsAnswer[normalizedSelectors.Length][];
            var errors = new Exception?[normalizedSelectors.Length];
            using var concurrency = new SemaphoreSlim(Math.Max(1, DKIMAnalysis.SelectorQueryConcurrency));
            var queries = normalizedSelectors.Select(async (selector, index) => {
                await concurrency.WaitAsync(cancellationToken).ConfigureAwait(false);
                try {
                    var answers = await DnsConfiguration.QueryPolicyDNS(
                        name: DkimDnsName.Lookup(domainName, selector),
                        recordType: DnsRecordType.TXT,
                        filter: string.Empty,
                        includeAliasesInFilter: true,
                        cancellationToken: cancellationToken).ConfigureAwait(false);
                    results[index] = !guessed && explicitSelectors.Contains(selector) ? answers : DkimAnalysis.SelectKeyRecords(answers);
                } catch (Exception ex) when (!cancellationToken.IsCancellationRequested && (ex is DnsQueryFailureException || ex is TaskCanceledException || ex is TimeoutException || ex is System.Net.Http.HttpRequestException)) {
                    errors[index] = ex;
                } finally {
                    concurrency.Release();
                }
            }).ToArray();
            await Task.WhenAll(queries).ConfigureAwait(false);

            DKIMAnalysis.SelectorsNotAnswered = normalizedSelectors.Where((_, index) => errors[index] != null).ToArray();
            for (var index = 0; index < normalizedSelectors.Length; index++) {
                var trimmedSelector = normalizedSelectors[index];
                if (errors[index] == null) {
                    var dkim = results[index] ?? Array.Empty<DnsAnswer>();
                    if (dkim.Any() || includeMissingSelectors && explicitSelectors.Contains(trimmedSelector)) {
                        await DKIMAnalysis.AnalyzeDkimRecords(trimmedSelector, dkim, logger: _logger);
                    }
                } else {
                    // Treat network timeouts as transient in tests/CI: record no results and continue.
                    _logger.WriteWarningCode(DkimCodes.QueryFailed, "DKIM DNS query failed for selector {0} on {1}: {2}", trimmedSelector, domainName, errors[index]!.Message);
                }
            }
            // With no selector answered, "no DKIM record" would be a guess rather than a finding.
            if (errors.Length > 0 && errors.All(static error => error is DnsQueryFailureException)) {
                ExceptionDispatchInfo.Capture(errors[0]!).Throw();
            }
        }

        /// <summary>
        /// Analyzes a raw DKIM record.
        /// </summary>
        /// <param name="dkimRecord">DKIM record text.</param>
        /// <param name="selector">Selector associated with the record.</param>
        /// <param name="cancellationToken">Token to cancel the operation.</param>
        public Task CheckDKIM(string dkimRecord, string selector = "default", CancellationToken cancellationToken = default) =>
            CompleteDirectCheckAsync(HealthCheckType.DKIM, () => CheckDKIMDirectCore(dkimRecord, selector, cancellationToken), cancellationToken);

        private async Task CheckDKIMDirectCore(string dkimRecord, string selector = "default", CancellationToken cancellationToken = default) {
            DKIMAnalysis.Reset();
            await DKIMAnalysis.AnalyzeDkimRecords(selector, new List<DnsAnswer> {
                new DnsAnswer {
                    DataRaw = dkimRecord,
                    Type = DnsRecordType.TXT
                }
            }, _logger);
        }
    }
}
