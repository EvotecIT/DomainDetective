using DnsClientX;
using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;

namespace DomainDetective {
    public partial class DomainHealthCheck {
        /// <summary>
        /// Analyzes a single DANE record.
        /// </summary>
        /// <param name="daneRecord">TLSA record text.</param>
        /// <param name="cancellationToken">Token to cancel the operation.</param>
        public Task CheckDANE(string daneRecord, CancellationToken cancellationToken = default) =>
            CompleteDirectCheckAsync(HealthCheckType.DANE, () => CheckDANEDirectCore(daneRecord, cancellationToken), cancellationToken);

        private async Task CheckDANEDirectCore(string daneRecord, CancellationToken cancellationToken = default) {
            cancellationToken.ThrowIfCancellationRequested();
            await DaneAnalysis.AnalyzeDANERecords(new List<DnsAnswer> {
                new DnsAnswer {
                    DataRaw = daneRecord
                }
            }, _logger, cancellationToken);
        }

        /// <summary>
        /// Analyzes multiple DANE records.
        /// </summary>
        /// <param name="daneRecords">Collection of TLSA record texts.</param>
        /// <param name="cancellationToken">Token to cancel the operation.</param>
        public Task CheckDANE(IEnumerable<string> daneRecords, CancellationToken cancellationToken = default) =>
            CompleteDirectCheckAsync(HealthCheckType.DANE, () => CheckDANEDirectCore(daneRecords, cancellationToken), cancellationToken);

        private async Task CheckDANEDirectCore(IEnumerable<string> daneRecords, CancellationToken cancellationToken = default) {
            cancellationToken.ThrowIfCancellationRequested();
            var answers = daneRecords.Select(record => new DnsAnswer {
                DataRaw = record
            }).ToList();
            await DaneAnalysis.AnalyzeDANERecords(answers, _logger, cancellationToken);
        }

        /// <summary>
        /// Queries TLSA records for specific ports on a domain. Generated names use
        /// the `_tcp` or `_udp` label depending on the protocol.
        /// </summary>
        /// <param name="domainName">Domain to query.</param>
        /// <param name="ports">Ports to check for DANE.</param>
        /// <param name="cancellationToken">Token to cancel the operation.</param>
        public Task VerifyDANE(string domainName, int[] ports, CancellationToken cancellationToken = default) =>
            CompleteDirectCheckAsync(HealthCheckType.DANE, () => VerifyDANEDirectCore(domainName, ports, cancellationToken), cancellationToken, ownerDomain: domainName);

        private Task VerifyDANEDirectCore(string domainName, int[] ports, CancellationToken cancellationToken = default) =>
            VerifyDanePortsAsync(domainName, ports, cancellationToken, false);

        private async Task VerifyDanePortsAsync(string domainName, int[] ports, CancellationToken cancellationToken, bool includeMxSmtp) {
            if (string.IsNullOrWhiteSpace(domainName)) {
                throw new ArgumentNullException(nameof(domainName));
            }
            domainName = NormalizeDomain(domainName);
            UpdateIsPublicSuffix(domainName);
            if (ports == null || ports.Length == 0) {
                throw new ArgumentException("No ports provided.", nameof(ports));
            }

            if (ports.Any(p => p <= 0)) {
                throw new ArgumentException("Ports must be greater than zero.", nameof(ports));
            }

            DaneAnalysis = new DANEAnalysis();
            // Lookup findings below are recorded before the analyzer runs and belong to the same run.
            AssessmentCollector.StartRun(DaneAnalysis, cancellationToken);
            DaneAnalysis.Subject = domainName;
            DaneAnalysis.QueryDnsOverride = DaneDnsOverride;
            var allDaneRecords = new List<DnsAnswer>();
            var secureAliases = new Dictionary<string, (string? Target, bool Failed)>(StringComparer.OrdinalIgnoreCase);
            using (AssessmentCollector.ForAnalysis(_logger, DaneAnalysis, category: "DANE", target: domainName)) {
                _logger.WriteVerbose("Probing TLSA for {0} on ports: {1}", domainName, string.Join(", ", ports));
                foreach (var port in ports) {
                    cancellationToken.ThrowIfCancellationRequested();
                    var query = CreateServiceQuery(port, domainName);
                    ValidateServiceQueryProtocol(query);
                    if (!DaneAnalysis.QueriedPorts.Contains(port))
                        DaneAnalysis.QueriedPorts.Add(port);
                    var dane = await QueryDaneServiceAsync(domainName, port, secureAliases, cancellationToken);
                    allDaneRecords.AddRange(dane);
                }
                if (includeMxSmtp) {
                    var mx = await QueryDaneMxDns(domainName, cancellationToken).ConfigureAwait(false);
                    foreach (var host in CertificateAnalysis.ExtractMxHosts(mx).Distinct(StringComparer.OrdinalIgnoreCase)) {
                        if (string.IsNullOrWhiteSpace(host) || host.TrimEnd('.').Length == 0) { continue; }
                        if (!DaneAnalysis.QueriedPorts.Contains(25)) { DaneAnalysis.QueriedPorts.Add(25); }
                        if (!DaneAnalysis.QueriedServiceTypes.Contains(ServiceType.SMTP)) { DaneAnalysis.QueriedServiceTypes.Add(ServiceType.SMTP); }
                        allDaneRecords.AddRange(await QueryDaneServiceAsync(host, 25, secureAliases, cancellationToken).ConfigureAwait(false));
                    }
                }
                if (allDaneRecords.Count == 0 && !DaneAnalysis.DnsQueryFailed) {
                    _logger.WriteWarningCode(DaneCodes.NoRecords, "No DANE records found.");
                }
            }

            if (allDaneRecords.Count > 0) {
                cancellationToken.ThrowIfCancellationRequested();
                _logger.WriteVerbose("TLSA queries: {0}; records found: {1}", DaneAnalysis.QueriedNames.Count, allDaneRecords.Count);
                await DaneAnalysis.AnalyzeDANERecords(allDaneRecords, _logger, cancellationToken);
                await ValidateDaneCertificateAssociationsAsync(cancellationToken);
            }
        }

        /// <summary>
        /// Queries TLSA records for the provided service definitions. Generated names
        /// include the `_tcp` or `_udp` label as appropriate.
        /// </summary>
        /// <param name="services">Services to query.</param>
        /// <param name="cancellationToken">Token to cancel the operation.</param>
        public Task VerifyDANE(ServiceDefinition[] services, CancellationToken cancellationToken = default) =>
            CompleteDirectCheckAsync(HealthCheckType.DANE, () => VerifyDANEDirectCore(services, cancellationToken), cancellationToken, ownerDomains: services?.Select(service => service.Host));

        private async Task VerifyDANEDirectCore(ServiceDefinition[] services, CancellationToken cancellationToken = default) {
            if (services == null || services.Length == 0) {
                throw new ArgumentException("No services provided.", nameof(services));
            }

            DaneAnalysis = new DANEAnalysis();
            // Lookup findings below are recorded before the analyzer runs and belong to the same run.
            AssessmentCollector.StartRun(DaneAnalysis, cancellationToken);
            DaneAnalysis.QueryDnsOverride = DaneDnsOverride;
            // If a single host is provided, treat it as the subject/target for clearer assessments
            string? target = null;
            try { target = services.Length == 1 ? NormalizeDomain(services[0].Host) : null; } catch { target = services[0].Host; }
            if (!string.IsNullOrWhiteSpace(target)) { DaneAnalysis.Subject = target; }
            var allDaneRecords = new List<DnsAnswer>();
            var secureAliases = new Dictionary<string, (string? Target, bool Failed)>(StringComparer.OrdinalIgnoreCase);
            using (AssessmentCollector.ForAnalysis(_logger, DaneAnalysis, category: "DANE", target: target)) {
                _logger.WriteVerbose("Probing TLSA for explicit services on {0} (count: {1})", string.Join(", ", services.Select(s => s.Host).Distinct()), services.Length);

                foreach (var service in services.Distinct()) {
                    cancellationToken.ThrowIfCancellationRequested();
                    var host = NormalizeDomain(service.Host).TrimEnd('.');
                    var daneName = CreateServiceQuery(service.Port, host);
                    ValidateServiceQueryProtocol(daneName);
                    if (!DaneAnalysis.QueriedPorts.Contains(service.Port))
                        DaneAnalysis.QueriedPorts.Add(service.Port);
                    if (service.Port == (int)ServiceType.SMTP) {
                        if (!DaneAnalysis.QueriedServiceTypes.Contains(ServiceType.SMTP))
                            DaneAnalysis.QueriedServiceTypes.Add(ServiceType.SMTP);
                    } else if (service.Port == (int)ServiceType.HTTPS) {
                        if (!DaneAnalysis.QueriedServiceTypes.Contains(ServiceType.HTTPS))
                            DaneAnalysis.QueriedServiceTypes.Add(ServiceType.HTTPS);
                    }
                    var dane = await QueryDaneServiceAsync(host, service.Port, secureAliases, cancellationToken);
                    if (dane.Any()) {
                        allDaneRecords.AddRange(dane);
                    }
                }
                if (allDaneRecords.Count == 0 && !DaneAnalysis.DnsQueryFailed) {
                    _logger.WriteWarningCode(DaneCodes.NoRecords, "No DANE records found.");
                }
            }

            if (allDaneRecords.Count > 0) {
                cancellationToken.ThrowIfCancellationRequested();
                _logger.WriteVerbose("TLSA queries: {0}; records found: {1}", DaneAnalysis.QueriedNames.Count, allDaneRecords.Count);
                await DaneAnalysis.AnalyzeDANERecords(allDaneRecords, _logger, cancellationToken);
                await ValidateDaneCertificateAssociationsAsync(cancellationToken);
            }
        }

        /// <summary>
        /// Queries TLSA records based on common service types. Generated names use
        /// the `_tcp` or `_udp` label.
        /// </summary>
        /// <param name="domainName">Domain to query.</param>
        /// <param name="serviceTypes">Services to investigate.</param>
        /// <param name="cancellationToken">Token to cancel the operation.</param>
        public Task VerifyDANE(string domainName, ServiceType[] serviceTypes, CancellationToken cancellationToken = default) =>
            CompleteDirectCheckAsync(HealthCheckType.DANE, () => VerifyDANEDirectCore(domainName, serviceTypes, cancellationToken), cancellationToken, ownerDomain: domainName);

        private async Task VerifyDANEDirectCore(string domainName, ServiceType[] serviceTypes, CancellationToken cancellationToken = default) {
            if (string.IsNullOrWhiteSpace(domainName)) {
                throw new ArgumentNullException(nameof(domainName));
            }
            domainName = NormalizeDomain(domainName);
            UpdateIsPublicSuffix(domainName);
            DaneAnalysis = new DANEAnalysis();
            // Lookup findings below are recorded before the analyzer runs and belong to the same run.
            AssessmentCollector.StartRun(DaneAnalysis, cancellationToken);
            DaneAnalysis.Subject = domainName;
            DaneAnalysis.QueryDnsOverride = DaneDnsOverride;
            if (serviceTypes == null || serviceTypes.Length == 0) {
                serviceTypes = new[] { ServiceType.SMTP, ServiceType.HTTPS };
            }

            serviceTypes = serviceTypes.Distinct().ToArray();
            if (serviceTypes.Length == 0) {
                serviceTypes = new[] { ServiceType.SMTP, ServiceType.HTTPS };
            }

            var allDaneRecords = new List<DnsAnswer>();
            var secureAliases = new Dictionary<string, (string? Target, bool Failed)>(StringComparer.OrdinalIgnoreCase);
            using (AssessmentCollector.ForAnalysis(_logger, DaneAnalysis, category: "DANE", target: domainName)) {
                _logger.WriteVerbose("Probing TLSA for {0} using services: {1}", domainName, string.Join(", ", serviceTypes));
                foreach (var serviceType in serviceTypes) {
                    cancellationToken.ThrowIfCancellationRequested();
                    int port;
                    IEnumerable<DnsAnswer> records;
                    bool fromMx;
                    switch (serviceType) {
                        case ServiceType.SMTP:
                            port = (int)ServiceType.SMTP;
                            fromMx = true;
                            // Recorded even when there is no mail server to query, so the result still says what was checked.
                            DaneAnalysis.QueriedServiceTypes.Add(serviceType);
                            records = await QueryDaneMxDns(domainName, cancellationToken);
                            break;
                        case ServiceType.HTTPS:
                            port = (int)ServiceType.HTTPS;
                            fromMx = false;
                            records = new[] { new DnsAnswer { DataRaw = domainName } };
                            break;
                        default:
                            throw new NotSupportedException("Service type not implemented.");
                    }

                    var recordData = records.Select(x => x.Data ?? x.DataRaw).Distinct();
                    foreach (var record in recordData) {
                        cancellationToken.ThrowIfCancellationRequested();
                        string domain;
                        if (fromMx) {
                            string[] parts = record.Split(new[] { ' ' }, StringSplitOptions.RemoveEmptyEntries);
                            if (parts.Length < 2 || string.IsNullOrWhiteSpace(parts[1])) {
                                continue;
                            }
                            domain = parts[1].Trim('.');
                            // A Null MX ("0 .") explicitly names no mail server.
                            if (domain.Length == 0) {
                                continue;
                            }
                        } else {
                            domain = record;
                        }
                        var daneRecord = CreateServiceQuery(port, domain);
                        ValidateServiceQueryProtocol(daneRecord);
                        if (!DaneAnalysis.QueriedPorts.Contains(port))
                            DaneAnalysis.QueriedPorts.Add(port);
                        if (!DaneAnalysis.QueriedServiceTypes.Contains(serviceType))
                            DaneAnalysis.QueriedServiceTypes.Add(serviceType);
                        var dane = await QueryDaneServiceAsync(domain, port, secureAliases, cancellationToken);
                        if (dane.Any()) {
                            allDaneRecords.AddRange(dane);
                        }
                    }

                }
                if (allDaneRecords.Count == 0 && !DaneAnalysis.DnsQueryFailed) {
                    _logger.WriteWarningCode(DaneCodes.NoRecords, "No DANE records found.");
                }
            }
            if (allDaneRecords.Count > 0) {
                cancellationToken.ThrowIfCancellationRequested();
                _logger.WriteVerbose("TLSA queries: {0}; records found: {1}", DaneAnalysis.QueriedNames.Count, allDaneRecords.Count);
                await DaneAnalysis.AnalyzeDANERecords(allDaneRecords, _logger, cancellationToken);
                await ValidateDaneCertificateAssociationsAsync(cancellationToken);
            }
        }
    }
}
