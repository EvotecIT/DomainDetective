using DnsClientX;
using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;

namespace DomainDetective {
    public partial class DomainHealthCheck {
        /// <summary>
        /// Checks all MX hosts for STARTTLS support.
        /// </summary>
        public Task VerifySTARTTLS(string domainName, int port = 25, CancellationToken cancellationToken = default) =>
            CompleteDirectCheckAsync(HealthCheckType.STARTTLS, () => VerifySTARTTLSDirectCore(domainName, port, cancellationToken), cancellationToken, ownerDomain: domainName);

        private async Task VerifySTARTTLSDirectCore(string domainName, int port = 25, CancellationToken cancellationToken = default) {
            if (string.IsNullOrWhiteSpace(domainName)) {
                throw new ArgumentNullException(nameof(domainName));
            }
            domainName = NormalizeDomain(domainName);
            UpdateIsPublicSuffix(domainName);
            ValidatePort(port);
            StartTlsAnalysis.ResetEvidence();
            StartTlsAnalysis.Subject = domainName;
            var tlsHosts = await GetMxHostsAsync(domainName, cancellationToken);
            _logger.WriteVerbose("MX targets for {0} on port {1}: {2}", domainName, port, string.Join(", ", tlsHosts));
            ApplyOutboundAddressResolver(StartTlsAnalysis);
            await StartTlsAnalysis.AnalyzeServers(tlsHosts, new[] { port }, _logger, cancellationToken);
            if (StartTlsAnalysis.ServerResults.Count > 0 && StartTlsAnalysis.ServerResults.Values.All(v => v)) {
                _logger.WriteInformationCode(MxCodes.TlsSupported, "All MX hosts support STARTTLS");
            }
        }

        /// <summary>
        /// Checks all MX hosts for SMTP TLS configuration.
        /// </summary>
        public Task VerifySMTPTLS(string domainName, int port, CancellationToken cancellationToken = default) =>
            CompleteDirectCheckAsync(HealthCheckType.SMTPTLS, () => VerifySMTPTLSDirectCore(domainName, port, cancellationToken), cancellationToken, ownerDomain: domainName);

        private Task VerifySMTPTLSDirectCore(string domainName, int port, CancellationToken cancellationToken = default)
            => EnsureSmtpTlsAsync(domainName, port, cancellationToken);

        private async Task VerifySmtpTlsInternal(string domainName, int port, CancellationToken cancellationToken) {
            if (string.IsNullOrWhiteSpace(domainName)) {
                throw new ArgumentNullException(nameof(domainName));
            }
            domainName = NormalizeDomain(domainName);
            UpdateIsPublicSuffix(domainName);
            ValidatePort(port);
            SmtpTlsAnalysis.ResetEvidence();
            SmtpTlsAnalysis.Subject = domainName;
            var tlsHosts = await GetMxHostsAsync(domainName, cancellationToken);
            _logger.WriteVerbose("MX targets for {0} on port {1}: {2}", domainName, port, string.Join(", ", tlsHosts));
            ApplyOutboundAddressResolver(SmtpTlsAnalysis);
            await SmtpTlsAnalysis.AnalyzeServers(tlsHosts, port, _logger, cancellationToken);

            // DANE alignment advisory: if we have DANE results or MX but missing TLSA, or weak TLS under TLSA
            try {
                if (_daneTask != null) {
                    try {
                        await _daneTask;
                    } catch (Exception ex) {
                        _logger.WriteVerbose("DANE task failed for {0}: {1}", domainName, ex.Message);
                    }
                }
                EvaluateDaneAlignment(domainName, tlsHosts);
            } catch (Exception ex) {
                _logger.WriteVerbose("DANE alignment evaluation failed for {0}: {1}", domainName, ex.Message);
            }
        }

        /// <summary>
        /// Checks all MX hosts for SMTP TLS configuration using the default port.
        /// </summary>
        public Task VerifySMTPTLS(string domainName, CancellationToken cancellationToken = default) =>
            CompleteDirectCheckAsync(HealthCheckType.SMTPTLS, () => VerifySMTPTLSDirectCore(domainName, cancellationToken), cancellationToken, ownerDomain: domainName);

        private Task VerifySMTPTLSDirectCore(string domainName, CancellationToken cancellationToken = default)
            => VerifySMTPTLS(domainName, 25, cancellationToken);

        internal void EvaluateDaneAlignment(string domainName, IEnumerable<string> mxHosts) {
            var hosts = mxHosts?.ToArray() ?? Array.Empty<string>();
            if (hosts.Length == 0) {
                return;
            }
            var hasSmtpTlsa = DaneAnalysis?.AnalysisResults?.Any(r => r.ServiceType == ServiceType.SMTP) == true;
            if (!hasSmtpTlsa) {
                _logger.WriteWarningCode(DaneCodes.AlignmentMissingForMx, "No TLSA coverage for MX hosts on {0}", domainName);
                return;
            }
            if (SmtpTlsAnalysis.ServerResults.Values.Any(IsWeakUnderDane)) {
                _logger.WriteWarningCode(DaneCodes.AlignmentTlsWeak, "TLSA present but negotiated TLS is weak on some MX hosts");
            }
        }

        /// <summary>
        /// Whether the TLS of a mail host undermines its TLSA records. The certificate rules depend on the TLSA usage (RFC 7671 section 5
        /// and RFC 7672 section 3.1): DANE-EE pins the certificate itself, so its issuer, names and dates do not matter; DANE-TA replaces the
        /// public trust store, so names and dates still do. Whether the certificate matches the record is reported by the DANE check.
        /// </summary>
        private bool IsWeakUnderDane(MailTlsAnalysis.TlsResult result) {
            if (result == null || IsMailTlsUnverified(result)) {
                return false; // Nothing was negotiated, so there is nothing to judge.
            }
            if (result.LegacyEnabled || !(result.Tls13Used || result.Protocol == System.Security.Authentication.SslProtocols.Tls12)) {
                return true;
            }
            string owner = $"_{result.Connection.Port}._tcp.{result.Connection.HostName}";
            var records = DaneAnalysis.AnalysisResults
                .Where(record => record.ValidDANERecord && string.Equals(record.DomainName.TrimEnd('.'), owner, StringComparison.OrdinalIgnoreCase)).ToArray();
            // A record for another certificate, such as the next one during a rollover, says nothing about the certificate in use.
            var matching = records.Where(static record => record.CertificateMatches).ToArray();
            var usages = (matching.Length > 0 ? matching : records).Select(static record => record.CertificateUsage).ToArray();
            if (usages.Length == 0 || usages.Contains(TlsaUsage.DaneEe)) {
                return false;
            }
            if (usages.Contains(TlsaUsage.DaneTa)) {
                return !result.HostnameMatch || result.IsExpired || result.CertificateNotBefore > DateTime.Now;
            }
            return !result.CertificateValid || !result.ChainValid || !result.HostnameMatch;
        }

        /// <summary>
        /// Checks all MX hosts for IMAP TLS configuration.
        /// </summary>
        public Task VerifyIMAPTLS(string domainName, CancellationToken cancellationToken = default) =>
            CompleteDirectCheckAsync(HealthCheckType.IMAPTLS, () => VerifyIMAPTLSDirectCore(domainName, cancellationToken), cancellationToken, ownerDomain: domainName);

        private async Task VerifyIMAPTLSDirectCore(string domainName, CancellationToken cancellationToken = default) {
            if (string.IsNullOrWhiteSpace(domainName)) {
                throw new ArgumentNullException(nameof(domainName));
            }
            domainName = NormalizeDomain(domainName);
            UpdateIsPublicSuffix(domainName);
            ImapTlsAnalysis.ResetEvidence();
            ImapTlsAnalysis.Subject = domainName;
            var tlsHosts = await GetMxHostsAsync(domainName, cancellationToken);
            _logger.WriteVerbose("MX targets for {0} on port {1}: {2}", domainName, 143, string.Join(", ", tlsHosts));
            ApplyOutboundAddressResolver(ImapTlsAnalysis);
            await ImapTlsAnalysis.AnalyzeServers(tlsHosts, 143, _logger, cancellationToken);
        }

        /// <summary>
        /// Checks all MX hosts for POP3 TLS configuration.
        /// </summary>
        public Task VerifyPOP3TLS(string domainName, CancellationToken cancellationToken = default) =>
            CompleteDirectCheckAsync(HealthCheckType.POP3TLS, () => VerifyPOP3TLSDirectCore(domainName, cancellationToken), cancellationToken, ownerDomain: domainName);

        private async Task VerifyPOP3TLSDirectCore(string domainName, CancellationToken cancellationToken = default) {
            if (string.IsNullOrWhiteSpace(domainName)) {
                throw new ArgumentNullException(nameof(domainName));
            }
            domainName = NormalizeDomain(domainName);
            UpdateIsPublicSuffix(domainName);
            Pop3TlsAnalysis.ResetEvidence();
            Pop3TlsAnalysis.Subject = domainName;
            var tlsHosts = await GetMxHostsAsync(domainName, cancellationToken);
            _logger.WriteVerbose("MX targets for {0} on port {1}: {2}", domainName, 110, string.Join(", ", tlsHosts));
            ApplyOutboundAddressResolver(Pop3TlsAnalysis);
            await Pop3TlsAnalysis.AnalyzeServers(tlsHosts, 110, _logger, cancellationToken);
        }

        /// <summary>
        /// Collects SMTP banners from all MX hosts.
        /// </summary>
        public Task VerifySMTPBanner(string domainName, int port = 25, CancellationToken cancellationToken = default) =>
            CompleteDirectCheckAsync(HealthCheckType.SMTPBANNER, () => VerifySMTPBannerDirectCore(domainName, port, cancellationToken), cancellationToken, ownerDomain: domainName);

        private async Task VerifySMTPBannerDirectCore(string domainName, int port = 25, CancellationToken cancellationToken = default) {
            if (string.IsNullOrWhiteSpace(domainName)) {
                throw new ArgumentNullException(nameof(domainName));
            }
            domainName = NormalizeDomain(domainName);
            UpdateIsPublicSuffix(domainName);
            ValidatePort(port);
            AssessmentCollector.StartRun(SmtpBannerAnalysis, cancellationToken);
            SmtpBannerAnalysis.ServerResults.Clear();
            var hosts = await GetMxHostsAsync(domainName, cancellationToken);
            _logger.WriteVerbose("MX targets for banner check on {0}:{1}: {2}", domainName, port, string.Join(", ", hosts));
            SmtpBannerAnalysis.Subject = domainName;
            await SmtpBannerAnalysis.AnalyzeServers(hosts, port, _logger, cancellationToken);
        }

        /// <summary>
        /// Retrieves SMTP AUTH capabilities from all MX hosts.
        /// </summary>
        public Task VerifySmtpAuth(string domainName, int port = 25, CancellationToken cancellationToken = default) =>
            CompleteDirectCheckAsync(HealthCheckType.SMTPAUTH, () => VerifySmtpAuthDirectCore(domainName, port, cancellationToken), cancellationToken, ownerDomain: domainName);

        private async Task VerifySmtpAuthDirectCore(string domainName, int port = 25, CancellationToken cancellationToken = default) {
            if (string.IsNullOrWhiteSpace(domainName)) {
                throw new ArgumentNullException(nameof(domainName));
            }
            domainName = NormalizeDomain(domainName);
            UpdateIsPublicSuffix(domainName);
            ValidatePort(port);
            AssessmentCollector.StartRun(SmtpAuthAnalysis, cancellationToken);
            SmtpAuthAnalysis.ServerMechanisms.Clear();
            SmtpAuthAnalysis.ServerCapabilities.Clear();
            var hosts = await GetMxHostsAsync(domainName, cancellationToken);
            _logger.WriteVerbose("MX targets for SMTP AUTH on {0}:{1}: {2}", domainName, port, string.Join(", ", hosts));
            SmtpAuthAnalysis.Subject = domainName;
            SmtpAuthAnalysis.InspectCapabilities = true;
            await SmtpAuthAnalysis.AnalyzeServers(hosts, port, _logger, cancellationToken);
        }

        /// <summary>
        /// Measures mail server connection and banner latency across all MX hosts.
        /// </summary>
        public Task VerifyMailLatency(string domainName, int port = 25, CancellationToken cancellationToken = default) =>
            CompleteDirectCheckAsync(HealthCheckType.MAILLATENCY, () => VerifyMailLatencyDirectCore(domainName, port, cancellationToken), cancellationToken, ownerDomain: domainName);

        private async Task VerifyMailLatencyDirectCore(string domainName, int port = 25, CancellationToken cancellationToken = default) {
            if (string.IsNullOrWhiteSpace(domainName)) {
                throw new ArgumentNullException(nameof(domainName));
            }
            domainName = NormalizeDomain(domainName);
            UpdateIsPublicSuffix(domainName);
            ValidatePort(port);
            AssessmentCollector.StartRun(MailLatencyAnalysis, cancellationToken);
            MailLatencyAnalysis.ServerResults.Clear();
            var hosts = await GetMxHostsAsync(domainName, cancellationToken);
            _logger.WriteVerbose("MX targets for mail latency on {0}:{1}: {2}", domainName, port, string.Join(", ", hosts));
            await MailLatencyAnalysis.AnalyzeServers(hosts, port, _logger, cancellationToken);
        }
    }
}
