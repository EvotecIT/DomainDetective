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

/// <summary>Checks SMTP/IMAP/POP3 TLS configuration for a domain.</summary>
/// <para>Returns view objects with full raw analysis attached at Raw.</para>
/// <example>
///   <summary>Check mail TLS for a domain.</summary>
///   <code>Test-DDEmailProtocolTls -DomainName example.com</code>
/// </example>
/// <example>
///   <summary>Only run SMTP TLS checks.</summary>
///   <code>Test-DDEmailProtocolTls -DomainName example.com -Protocol Smtp</code>
/// </example>
[Cmdlet(VerbsDiagnostic.Test, "DDEmailProtocolTls", DefaultParameterSetName = "ServerName")]
[Alias("Test-EmailProtocolTls", "Test-MailTls")]
[OutputType(typeof(DomainDetective.Views.MailTlsInfo))]
public sealed class CmdletTestEmailProtocolTls : ExportableAsyncPSCmdlet {
    /// <summary>Domain(s) to query.</summary>
    [Parameter(Mandatory = true, Position = 0, ParameterSetName = "ServerName", ValueFromPipeline = true, ValueFromPipelineByPropertyName = true)]
    [ValidateNotNullOrEmpty]
    [ValidateDomainName]
    public string[] DomainName = Array.Empty<string>();

    /// <summary>DNS server used for queries.</summary>
    [Parameter(Mandatory = false, Position = 1, ParameterSetName = "ServerName")]
    public DnsEndpoint DnsEndpoint = DnsEndpoint.System;

    /// <summary>Select mail protocols to evaluate.</summary>
    [Parameter(Mandatory = false)]
    [ValidateSet("Smtp", "Imap", "Pop3")]
    public string[] Protocol = new[] { "Smtp", "Imap", "Pop3" };

    /// <summary>Network address family used when connecting to discovered mail hosts.</summary>
    [Parameter(Mandatory = false)]
    public MailTransportAddressFamily AddressFamily = MailTransportAddressFamily.Any;


    // BeginProcessing handled per-domain to allow safe parallelism.

    /// <summary>Executes the cmdlet operation.</summary>
    /// <returns>A <see cref="Task"/> representing the asynchronous operation.</returns>
    protected override async Task ProcessRecordAsync() {
        var protocolSet = new HashSet<string>(Protocol ?? Array.Empty<string>(), StringComparer.OrdinalIgnoreCase);
        if (protocolSet.Count == 0) {
            protocolSet.UnionWith(new[] { "Smtp", "Imap", "Pop3" });
        }
        var checkTypes = new List<HealthCheckType>();
        if (protocolSet.Contains("Smtp")) {
            checkTypes.Add(HealthCheckType.SMTPTLS);
        }
        if (protocolSet.Contains("Imap")) {
            checkTypes.Add(HealthCheckType.IMAPTLS);
        }
        if (protocolSet.Contains("Pop3")) {
            checkTypes.Add(HealthCheckType.POP3TLS);
        }
        if (checkTypes.Count == 0) {
            checkTypes.AddRange(new[] { HealthCheckType.SMTPTLS, HealthCheckType.IMAPTLS, HealthCheckType.POP3TLS });
        }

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
            healthCheck.SmtpTlsAnalysis.AddressFamily = AddressFamily;
            healthCheck.ImapTlsAnalysis.AddressFamily = AddressFamily;
            healthCheck.Pop3TlsAnalysis.AddressFamily = AddressFamily;

            logger.WriteVerbose("Checking mail protocol TLS for domain: {0}", domain);
            await healthCheck.Verify(domain, checkTypes.ToArray(), cancellationToken: CancelToken);
            var views = new List<object>();
            if (checkTypes.Contains(HealthCheckType.SMTPTLS)) {
                views.Add(DomainDetective.Views.Converters.Convert(healthCheck.SmtpTlsAnalysis));
            }
            if (checkTypes.Contains(HealthCheckType.IMAPTLS)) {
                views.Add(DomainDetective.Views.Converters.Convert(healthCheck.ImapTlsAnalysis));
            }
            if (checkTypes.Contains(HealthCheckType.POP3TLS)) {
                views.Add(DomainDetective.Views.Converters.Convert(healthCheck.Pop3TlsAnalysis));
            }
            foreach (var view in views) {
                WriteObject(view);
            }
            AddExport(domain, "Mail TLS Report", views, new {
                Domain = domain,
                SmtpTls = checkTypes.Contains(HealthCheckType.SMTPTLS) ? healthCheck.SmtpTlsAnalysis : null,
                ImapTls = checkTypes.Contains(HealthCheckType.IMAPTLS) ? healthCheck.ImapTlsAnalysis : null,
                Pop3Tls = checkTypes.Contains(HealthCheckType.POP3TLS) ? healthCheck.Pop3TlsAnalysis : null
            });
        }

        await ForEachAsync(DomainName, ProcessDomainAsync);
    }

    /// <summary>Several subjects share one report.</summary>
    protected override bool CombineReports => true;
}
