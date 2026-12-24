using System;
using DnsClientX;
using System.Linq;
using System.Management.Automation;
using System.Threading.Tasks;

namespace DomainDetective.PowerShell {
    /// <summary>Validates DKIM records for the specified selectors.</summary>
    /// <para>Part of the DomainDetective project.</para>
    /// <example>
    ///   <summary>Verify DKIM selectors.</summary>
    ///   <code>Test-DDEmailDkimRecord -DomainName example.com -Selectors selector1</code>
    /// </example>
[Cmdlet(VerbsDiagnostic.Test, "DDEmailDkimRecord", DefaultParameterSetName = "ServerName")]
[Alias("Test-EmailDkim")]
    public sealed class CmdletTestDkimRecord : ExportableAsyncPSCmdlet {
        /// <para>Domain(s) to query.</para>
        [Parameter(Mandatory = true, Position = 0, ParameterSetName = "ServerName", ValueFromPipeline = true, ValueFromPipelineByPropertyName = true)]
        [ValidateNotNullOrEmpty]
        [ValidateDomainName]
        public string[] DomainName = System.Array.Empty<string>();

        /// <para>Selectors to validate. When omitted, common selectors are auto-detected.</para>
        [Parameter(Mandatory = false, Position = 1, ParameterSetName = "ServerName")]
        public string[] Selectors = System.Array.Empty<string>();

        /// <para>DNS server used for queries.</para>
        [Parameter(Mandatory = false, Position = 2, ParameterSetName = "ServerName")]
        public DnsEndpoint DnsEndpoint = DnsEndpoint.System;

        /// <para>Return full analysis result.</para>
        [Parameter(Mandatory = false, ParameterSetName = "ServerName")]
        public SwitchParameter FullResponse;

        // View-by-default: Raw analysis is attached to view.Raw


        // BeginProcessing handled per-domain to allow safe parallelism.
        /// <summary>
        /// Validates DKIM records for the provided selectors.
        /// </summary>
        /// <returns>A task that represents the asynchronous operation.</returns>
        /// <summary>Processes each domain, emits DKIM view(s), and accumulates for optional composition export.</summary>
        protected override async Task ProcessRecordAsync() {
            async Task ProcessDomainAsync(string domain) {
                var logger = new InternalLogger(false);
                var internalLoggerPowerShell = new InternalLoggerPowerShell(
                    logger,
                    this.WriteVerbose,
                    this.WriteWarning,
                    this.WriteDebug,
                    this.WriteError,
                    this.WriteProgress,
                    this.WriteInformation);
                internalLoggerPowerShell.ResetActivityIdCounter();
                var healthCheck = new DomainHealthCheck(DnsEndpoint, logger);
                ApplyExecutionOptions(healthCheck);

                logger.WriteVerbose("Querying DKIM records for domain: {0}", domain);
                var selectors = Selectors ?? Array.Empty<string>();
                var includeMissingSelectors = selectors.Length > 0;
                await healthCheck.VerifyDKIM(domain, selectors, includeMissingSelectors, cancellationToken: CancelToken);
                var output = DomainDetective.Views.Converters.Convert(healthCheck.DKIMAnalysis).ToList();
                if (!includeMissingSelectors && output.Count == 0) {
                    WriteWarning($"No DKIM selectors found for {domain}. Provide -Selectors to test specific selectors.");
                } else if (includeMissingSelectors && output.Count > 0 && output.All(x => !x.DkimRecordExists)) {
                    var checkedSelectors = string.Join(", ", selectors.Where(s => !string.IsNullOrWhiteSpace(s)).Select(s => s.Trim()));
                    if (!string.IsNullOrWhiteSpace(checkedSelectors)) {
                        WriteWarning($"No matching DKIM selectors found for {domain} (checked: {checkedSelectors}).");
                    } else {
                        WriteWarning($"No matching DKIM selectors found for {domain}.");
                    }
                }
                if (FullResponse.IsPresent) {
                    WriteObject(healthCheck.DKIMAnalysis);
                } else {
                    WriteObject(output, true);
                }

                if (output.Count > 0) {
                    AddExport(domain, "DKIM Report", output);
                } else {
                    AddExport(domain, "DKIM Report", NoSelectorsFound(domain, healthCheck.DKIMAnalysis), output);
                }
            }

            await ForEachAsync(DomainName, ProcessDomainAsync);
        }

        /// <summary>
        /// Keeps a domain in the report when no selector was found. It isn't scored, because other selectors may exist. When
        /// lookups failed the report says so instead, because one of those selectors may exist too.
        /// </summary>
        internal static DomainDetective.Reports.AssessmentEvidenceInfo NoSelectorsFound(string domain, DkimAnalysis analysis) {
            Assessment[] failures = analysis.Assessments.Where(static item => item.Code == "DKIM.Query.Failed").ToArray();
            return new(domain, failures.Length > 0 ? failures : new[] {
                new Assessment {
                    Severity = AssessmentSeverity.Warning, Category = "DKIM", Target = domain,
                    Message = "None of the common DKIM selectors exist. Check the selectors your mail services use."
                }
            });
        }

        /// <summary>Several subjects share one report.</summary>
        protected override bool CombineReports => true;
    }
}
