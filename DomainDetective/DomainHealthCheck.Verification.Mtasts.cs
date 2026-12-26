using System;
using System.Linq;
using DnsClientX;
using System.Threading;
using System.Threading.Tasks;

namespace DomainDetective {
    public partial class DomainHealthCheck {
        /// <summary>
        /// Verifies MTA-STS policy for a domain.
        /// </summary>
        /// <param name="domainName">Domain to verify.</param>
        /// <param name="cancellationToken">Token to cancel the operation.</param>
        public Task VerifyMTASTS(string domainName, CancellationToken cancellationToken = default) =>
            CompleteDirectCheckAsync(HealthCheckType.MTASTS, () => VerifyMTASTSDirectCore(domainName, cancellationToken), cancellationToken, ownerDomain: domainName);

        private async Task VerifyMTASTSDirectCore(string domainName, CancellationToken cancellationToken = default) {
            if (string.IsNullOrWhiteSpace(domainName)) {
                throw new ArgumentNullException(nameof(domainName));
            }
            domainName = NormalizeDomain(domainName);
            UpdateIsPublicSuffix(domainName);
            MTASTSAnalysis = new MTASTSAnalysis {
                PolicyUrlOverride = MtaStsPolicyUrlOverride,
                DnsConfiguration = DnsConfiguration
            };
            // Analyze policy (TXT + HTTPS fetch + syntax)
            await MTASTSAnalysis.AnalyzePolicy(domainName, _logger, cancellationToken);

            // Correlate with MX TLS posture: ensure MX advertise STARTTLS and negotiate modern TLS
            try {
                var hosts = await GetMxHostsAsync(domainName, cancellationToken);
                // If we don't already have SMTP TLS results for these hosts: run SMTPTLS probe
                bool haveCoverage = hosts.Length > 0 && hosts.All(h => SmtpTlsAnalysis.ServerResults.ContainsKey($"{h}:25"));
                if (!haveCoverage && hosts.Length > 0) {
                    await EnsureSmtpTlsAsync(domainName, 25, cancellationToken);
                }
                if (hosts.Length > 0 && SmtpTlsAnalysis?.ServerResults != null && SmtpTlsAnalysis.ServerResults.Count > 0) {
                    bool allModern = true;
                    foreach (var h in hosts) {
                        var key = $"{h}:25";
                        if (!SmtpTlsAnalysis.ServerResults.TryGetValue(key, out var r) || r == null) {
                            allModern = false; // missing data -> treat as not modern
                            MTASTSAnalysis.Assessments.Add(new Assessment {
                                Severity = AssessmentSeverity.Info,
                                Category = "MTASTS",
                                Code = MtaStsCodes.MxTlsNotVerified,
                                Target = h,
                                Message = "No TLS data collected for MX host, so STARTTLS was not checked."
                            });
                            continue;
                        }

                        if (IsMailTlsUnverified(r)) {
                            allModern = false;
                            MTASTSAnalysis.Assessments.Add(new Assessment {
                                Severity = AssessmentSeverity.Info,
                                Category = "MTASTS",
                                Code = MtaStsCodes.MxTlsNotVerified,
                                Target = h,
                                Message = $"STARTTLS was not checked because MX host did not answer on port 25 from this network: {r.FailureReason ?? r.FailureKind.ToString()}"
                            });
                            continue;
                        }

                        if (!r.StartTlsAdvertised) {
                            allModern = false;
                            MTASTSAnalysis.Assessments.Add(new Assessment {
                                Severity = AssessmentSeverity.Warning,
                                Category = "MTASTS",
                                Code = MtaStsCodes.MxStartTlsMissing,
                                Target = h,
                                Message = "MX host does not advertise STARTTLS."
                            });
                            continue;
                        }

                        // Acceptable when TLS 1.2 or 1.3 was negotiated
                        bool modernProto = r.Tls13Used || r.Protocol == System.Security.Authentication.SslProtocols.Tls12;
                        // The certificate is a separate question: it does not make the encryption weak.
                        if (r.Protocol == System.Security.Authentication.SslProtocols.None && !r.Tls13Used) {
                            allModern = false;
                            MTASTSAnalysis.Assessments.Add(new Assessment {
                                Severity = AssessmentSeverity.Warning,
                                Category = "MTASTS",
                                Code = MtaStsCodes.MxTlsFailed,
                                Target = h,
                                Message = "MX host offers STARTTLS, but no TLS connection could be made."
                            });
                            continue;
                        }

                        if (!r.CertificateValid || !r.HostnameMatch || r.IsExpired) {
                            allModern = false;
                            MTASTSAnalysis.Assessments.Add(new Assessment {
                                Severity = AssessmentSeverity.Warning,
                                Category = "MTASTS",
                                Code = MtaStsCodes.MxCertificateInvalid,
                                Target = h,
                                Message = r.IsExpired ? "The certificate of the MX host has expired, so senders that follow MTA-STS do not deliver to it."
                                    : !r.HostnameMatch ? "The certificate of the MX host does not name the host, so senders that follow MTA-STS do not deliver to it."
                                    : "The certificate of the MX host is not trusted, so senders that follow MTA-STS do not deliver to it."
                            });
                        }

                        if (!modernProto || r.LegacyEnabled) {
                            allModern = false;
                            MTASTSAnalysis.Assessments.Add(new Assessment {
                                Severity = AssessmentSeverity.Warning,
                                Category = "MTASTS",
                                Code = MtaStsCodes.MxTlsWeak,
                                Target = h,
                                Message = "MX host negotiates legacy/weak TLS (require TLS 1.2+ and modern ciphers)."
                            });
                        }
                    }

                    if (allModern) {
                        MTASTSAnalysis.Assessments.Add(new Assessment {
                            Severity = AssessmentSeverity.Info,
                            Category = "MTASTS",
                            Code = MtaStsCodes.MxTlsModernAll,
                            Target = domainName,
                            Message = "All MX hosts advertise STARTTLS and negotiate modern TLS (TLS 1.2/1.3)."
                        });
                    }
                }
            } catch (OperationCanceledException) {
                throw;
            } catch (Exception ex) {
                _logger.WriteVerbose("MTA-STS TLS correlation skipped for {0}: {1}", domainName, ex.Message);
            }
        }

        /// <summary>
        /// Whether the probe failed before the server listed its capabilities. Many networks block port 25, so this says nothing about the server.
        /// </summary>
        private static bool IsMailTlsUnverified(MailTlsAnalysis.TlsResult result) =>
            !result.StartTlsAdvertised && result.FailureKind != CertificateFailureKind.None;

        /// <summary>
        /// Verifies only the MTA-STS DNS bootstrap record for a domain.
        /// </summary>
        /// <param name="domainName">Domain to verify.</param>
        /// <param name="cancellationToken">Token to cancel the operation.</param>
        public Task VerifyMTASTSBootstrap(string domainName, CancellationToken cancellationToken = default) {
            var operation = VerifyMTASTSBootstrapCore(domainName, cancellationToken);
            // The DNS record alone cannot replace the MTA-STS result of a full run.
            return VerificationDomain == null ? RetainQueryFailureAsync(HealthCheckType.MTASTS, operation, domainName) : operation;
        }

        private async Task VerifyMTASTSBootstrapCore(string domainName, CancellationToken cancellationToken) {
            if (string.IsNullOrWhiteSpace(domainName)) {
                throw new ArgumentNullException(nameof(domainName));
            }
            cancellationToken.ThrowIfCancellationRequested();
            domainName = NormalizeDomain(domainName);
            UpdateIsPublicSuffix(domainName);
            MTASTSAnalysis = new MTASTSAnalysis {
                PolicyUrlOverride = MtaStsPolicyUrlOverride,
                DnsConfiguration = DnsConfiguration
            };
            await MTASTSAnalysis.AnalyzeDnsBootstrap(domainName, _logger, cancellationToken);
        }
    }
}
