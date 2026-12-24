using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Management.Automation;
using System.Text.Json;
using System.Threading.Tasks;
using DnsClientX;
using DomainDetective;

namespace DomainDetective.PowerShell;

/// <summary>Verifies MTA-STS policy for one or more domains.</summary>
/// <para>Returns a view object with full raw analysis attached at Raw.</para>
/// <example>
///   <summary>Check MTA-STS for a domain.</summary>
///   <code>Test-DDEmailMtaSts -DomainName example.com</code>
/// </example>
[Cmdlet(VerbsDiagnostic.Test, "DDEmailMtaSts", DefaultParameterSetName = "ServerName")]
[Alias("Test-EmailMtaSts")]
[OutputType(typeof(DomainDetective.Views.MtastsInfo))]
public sealed class CmdletTestMtaSts : ExportableAsyncPSCmdlet {
    /// <summary>Domain(s) to query.</summary>
    [Parameter(Mandatory = true, Position = 0, ParameterSetName = "ServerName", ValueFromPipeline = true, ValueFromPipelineByPropertyName = true)]
    [ValidateNotNullOrEmpty]
    [ValidateDomainName]
    public string[] DomainName = Array.Empty<string>();

    /// <summary>DNS server used for queries.</summary>
    [Parameter(Mandatory = false, Position = 1, ParameterSetName = "ServerName")]
    public DnsEndpoint DnsEndpoint = DnsEndpoint.System;


    // BeginProcessing handled per-domain to allow safe parallelism.

    /// <summary>Executes the cmdlet operation.</summary>
    /// <returns>A <see cref="Task"/> representing the asynchronous operation.</returns>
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

            logger.WriteVerbose("Checking MTA-STS for domain: {0}", domain);
            await healthCheck.Verify(domain, new[] { HealthCheckType.MTASTS }, cancellationToken: CancelToken);

            var view = DomainDetective.Views.Converters.Convert(healthCheck.MTASTSAnalysis);
            WriteObject(view);
            AddExport(domain, "MTA-STS Report", view);
        }

        await ForEachAsync(DomainName, ProcessDomainAsync);
    }

    /// <summary>Several subjects share one report.</summary>
    protected override bool CombineReports => true;
}
