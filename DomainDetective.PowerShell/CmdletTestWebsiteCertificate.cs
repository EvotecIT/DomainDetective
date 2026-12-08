using System.Management.Automation;
using System.Threading.Tasks;

namespace DomainDetective.PowerShell {
    /// <summary>Validates TLS certificate for a website.</summary>
    /// <para>Part of the DomainDetective project.</para>
    /// <example>
    ///   <summary>Check HTTPS certificate.</summary>
    ///   <code>Test-DDDomainCertificate -Url https://example.com</code>
    /// </example>
    /// <example>
    ///   <summary>Check which websites negotiate post-quantum key exchange (X25519MLKEM768) and which still accept TLS 1.2 or older.</summary>
    ///   <code>'https://example.com', 'https://example.org' | ForEach-Object { Test-DDDomainCertificate -Url $_ } | Select-Object Url, PostQuantumKeyExchange, @{ Name = 'Tls12OrOlder'; Expression = { $_.PostQuantumKeyExchange.Tls12OrOlderOffered } }</code>
    /// </example>
    /// <example>
    ///   <summary>Find websites served through a P-256 CA key.</summary>
    ///   <code>'https://example.com', 'https://example.org' | ForEach-Object { Test-DDDomainCertificate -Url $_ } | Where-Object ChromeP256Verdict -eq 'Affected' | Select-Object Url, ChromeP256Ca</code>
    /// </example>
[Cmdlet(VerbsDiagnostic.Test, "DDDomainCertificate", DefaultParameterSetName = "Url")]
[Alias("Test-DomainCertificate")]
    public sealed class CmdletTestWebsiteCertificate : ExportableAsyncPSCmdlet {
        /// <summary>DNS server used for queries.</summary>
        [Parameter(Mandatory = false)]
        public DnsClientX.DnsEndpoint DnsEndpoint = DnsClientX.DnsEndpoint.System;
        /// <summary>Website URL.</summary>
        [Parameter(Mandatory = true, Position = 0, ParameterSetName = "Url")]
        [ValidateNotNullOrEmpty]
        public string Url = string.Empty;

        /// <summary>TCP port used for connection.</summary>
        [Parameter(Mandatory = false, Position = 1, ParameterSetName = "Url")]
        public int Port = 443;

        /// <summary>Output certificate chain information.</summary>
        [Parameter(Mandatory = false)]
        public SwitchParameter ShowChain;

        /// <summary>Do not check certificate revocation status.</summary>
        [Parameter(Mandatory = false)]
        public SwitchParameter SkipRevocation;

        private InternalLogger _logger = null!;
        private DomainHealthCheck _healthCheck = null!;

        /// <summary>Initializes logging and helper classes.</summary>
        /// <returns>A <see cref="System.Threading.Tasks.Task"/> representing the asynchronous operation.</returns>
        protected override Task BeginProcessingAsync() {
            _logger = new InternalLogger(false);
            var internalLoggerPowerShell = new InternalLoggerPowerShell(_logger, this.WriteVerbose, this.WriteWarning, this.WriteDebug, this.WriteError, this.WriteProgress, this.WriteInformation);
            internalLoggerPowerShell.ResetActivityIdCounter();
            _healthCheck = new DomainHealthCheck(DnsEndpoint, _logger);
            ApplyExecutionOptions(_healthCheck);
            return Task.CompletedTask;
        }

        /// <summary>Executes the cmdlet operation.</summary>
        /// <returns>A <see cref="System.Threading.Tasks.Task"/> representing the asynchronous operation.</returns>
        protected override async Task ProcessRecordAsync() {
            _logger.WriteVerbose("Verifying website certificate for {0}", Url);
            _healthCheck.CertificateAnalysis.SkipRevocation = SkipRevocation;
            await _healthCheck.VerifyWebsiteCertificate(Url, Port);
            var view = DomainDetective.Views.Converters.Convert(_healthCheck.CertificateAnalysis);
            WriteObject(view);
            if (ShowChain && _healthCheck.CertificateAnalysis.Chain.Count > 0) {
                WriteObject(_healthCheck.CertificateAnalysis.Chain, true);
            }
            if (IsExportRequested()) {
                try {
                    var hadUnsupportedFormats = false;
                    CompositionExportHelper.WriteReports(
                        new System.Collections.Generic.List<object> { view },
                        GetRequestedFormatsOrDefault(ExportDefaults.Format),
                        ExportPath,
                        Url,
                        DomainDetective.Reports.ReportScope.Normal,
                        $"Website Certificate Report - {Url}",
                        OpenInBrowser.IsPresent || ExportDefaults.OpenInBrowser,
                        TryOpenReport,
                        out hadUnsupportedFormats,
                        CancelToken);

                    if (hadUnsupportedFormats) {
                        await ExportNotImplementedAsync("Test-DDDomainCertificate");
                    }
                } catch (System.OperationCanceledException) {
                    throw;
                } catch (System.Exception ex) {
                    WriteWarning($"Website certificate export failed: {ex.Message}");
                }
            }
        }
    }
}
