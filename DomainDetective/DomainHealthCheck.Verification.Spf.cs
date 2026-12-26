using DnsClientX;
using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;

namespace DomainDetective {
    public partial class DomainHealthCheck {
        /// <summary>
        /// Queries DNS and analyzes SPF records for a domain.
        /// </summary>
        /// <param name="domainName">Domain to verify.</param>
        /// <param name="cancellationToken">Token to cancel the operation.</param>
        public Task VerifySPF(string domainName, CancellationToken cancellationToken = default) =>
            CompleteDirectCheckAsync(HealthCheckType.SPF, () => VerifySPFDirectCore(domainName, cancellationToken), cancellationToken, ownerDomain: domainName);

        private async Task VerifySPFDirectCore(string domainName, CancellationToken cancellationToken = default) {
            if (string.IsNullOrWhiteSpace(domainName)) {
                throw new ArgumentNullException(nameof(domainName));
            }
            domainName = NormalizeDomain(domainName);
            UpdateIsPublicSuffix(domainName);
            if (IsPublicSuffix) {
                return;
            }
            SpfAnalysis.Subject = domainName;
            DnsAnswer[] spf = Array.Empty<DnsAnswer>();
            try {
                spf = await DnsConfiguration.QueryPolicyDNS(
                    domainName,
                    DnsRecordType.TXT,
                    includeAliasesInFilter: true,
                    cancellationToken: cancellationToken);
                spf = spf.Where(answer => answer.Type == DnsRecordType.CNAME || answer.Type == DnsRecordType.TXT
                    && SpfAnalysis.IsSpfPolicyRecord(answer.TxtConcatenatedData)).ToArray();
            } catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) {
                throw;
            } catch (Exception ex) when (ex is DnsQueryFailureException || ex is TaskCanceledException || ex is TimeoutException || ex is System.Net.Http.HttpRequestException) {
                SpfAnalysis.RecordDnsQueryFailure(ex, _logger);
                return;
            }
            await SpfAnalysis.AnalyzeSpfRecords(spf, _logger, cancellationToken);
            await SpfAnalysis.GetFlattenedIpAnalysis(domainName, _logger, cancellationToken);
            await SpfAnalysis.ComputeEffectiveSpfSendsAsync(_logger, cancellationToken);

            // Wildcard SPF protection for subdomains (best-effort; only meaningful when apex is deny-all).
            if (SpfAnalysis.DenyAll) {
                try {
                    bool dmarcStrongForSubdomains = false;
                    if (string.Equals(DmarcAnalysis.Subject, domainName, StringComparison.OrdinalIgnoreCase) && DmarcAnalysis.DmarcRecordExists) {
                        dmarcStrongForSubdomains = string.Equals(DmarcAnalysis.EffectiveSubdomainPolicyShort, "reject", StringComparison.OrdinalIgnoreCase);
                    } else {
                        // The advice must not depend on whether the DMARC check was selected too.
                        var dmarc = await DnsConfiguration.QueryPolicyDNS("_dmarc." + domainName, DnsRecordType.TXT,
                            includeAliasesInFilter: true, cancellationToken: cancellationToken).ConfigureAwait(false);
                        var policies = dmarc.Where(static answer => answer.Type == DnsRecordType.TXT && DmarcAnalysis.IsDmarcPolicyRecord(answer.TxtConcatenatedData)).ToArray();
                        dmarcStrongForSubdomains = policies.Length == 1 && DmarcPolicyTags.TryRead(policies[0].TxtConcatenatedData, out var tags)
                            && DmarcPolicyTags.HasValidPolicy(tags) && (tags.TryGetValue("sp", out var policy) || tags.TryGetValue("p", out policy)) && policy == "reject"
                            // Test mode asks receivers to apply one level less.
                            && !(tags.TryGetValue("t", out var testMode) && testMode == "y");
                    }

                    var wildcard = "*." + domainName;
                    var wildcardSpf = await DnsConfiguration.QueryPolicyDNS(
                        wildcard,
                        DnsRecordType.TXT,
                        "SPF1",
                        includeAliasesInFilter: true,
                        cancellationToken: cancellationToken).ConfigureAwait(false);

                    bool hasWildcardSpf = wildcardSpf != null && wildcardSpf.Length > 0;
                    if (!hasWildcardSpf && !dmarcStrongForSubdomains) {
                        SpfAnalysis.Assessments.Add(new Assessment {
                            Severity = AssessmentSeverity.Warning,
                            Category = "SPF",
                            Code = SpfCodes.WildcardMissing,
                            Target = wildcard,
                            Message = $"Missing wildcard SPF for subdomains ({wildcard}). Subdomains without SPF can be spoofed; consider adding '*.domain TXT \"v=spf1 -all\"' or enforcing DMARC for subdomains."
                        });
                    } else if (hasWildcardSpf) {
                        SpfAnalysis.Assessments.Add(new Assessment {
                            Severity = AssessmentSeverity.Info,
                            Category = "SPF",
                            Code = SpfCodes.WildcardPresent,
                            Target = wildcard,
                            Message = $"Wildcard SPF record present for subdomains ({wildcard})."
                        });
                    }
                } catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) {
                    throw;
                } catch (Exception ex) when (ex is DnsQueryFailureException || ex is TaskCanceledException || ex is TimeoutException || ex is System.Net.Http.HttpRequestException) {
                    // keep analysis deterministic on transient network failures
                }
            }
        }

        /// <summary>
        /// Analyzes a raw SPF record.
        /// </summary>
        /// <param name="spfRecord">SPF record text.</param>
        /// <param name="cancellationToken">Token to cancel the operation.</param>
        public Task CheckSPF(string spfRecord, CancellationToken cancellationToken = default) =>
            CompleteDirectCheckAsync(HealthCheckType.SPF, () => CheckSPFDirectCore(spfRecord, cancellationToken), cancellationToken);

        private async Task CheckSPFDirectCore(string spfRecord, CancellationToken cancellationToken = default) {
            SpfAnalysis.Subject ??= string.Empty;
            await SpfAnalysis.AnalyzeSpfRecords(new List<DnsAnswer> {
                new DnsAnswer {
                    DataRaw = spfRecord,
                    Type = DnsRecordType.TXT
                }
            }, _logger, cancellationToken);
        }
    }
}
