using System.Linq;
using System.Management.Automation;
using System.Threading.Tasks;
using DnsClientX;

namespace DomainDetective.PowerShell;

/// <summary>Classifies a domain's mail role based on DNS signals.</summary>
/// <para>Performs SPF, DKIM, MX, MTA-STS, TLS-RPT, DANE(SMTP) and BIMI checks to infer if the domain sends, receives, both, or is parked.</para>
/// <example>
///   <summary>Classify a single domain</summary>
///   <prefix>PS&gt; </prefix>
///   <code>Test-DDMailDomainClassification -DomainName example.com</code>
///   <para>Returns category, confidence, signals, score, and RFC references.</para>
/// </example>
[Cmdlet(VerbsDiagnostic.Test, "DDMailDomainClassification", DefaultParameterSetName = "ByName")]
[OutputType(typeof(MailDomainClassificationResult))]
public sealed class CmdletTestMailDomainClassification : ExportableAsyncPSCmdlet {
    /// <para>Domain(s) to analyze.</para>
    [Parameter(Mandatory = true, Position = 0, ParameterSetName = "ByName", ValueFromPipeline = true, ValueFromPipelineByPropertyName = true)]
    [ValidateNotNullOrEmpty]
    [ValidateDomainName]
    public string[] DomainName = System.Array.Empty<string>();

    /// <para>DNS server used for queries.</para>
    [Parameter(Mandatory = false, Position = 1, ParameterSetName = "ByName")]
    public DnsEndpoint DnsEndpoint = DnsEndpoint.System;


    // BeginProcessing handled per-domain to allow safe parallelism.

    /// <summary>Executes classification for each domain.</summary>
    /// <returns>A task that represents the asynchronous operation.</returns>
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

            var classifier = new MailDomainClassifier(healthCheck, logger);
            var result = await classifier.ClassifyAsync(domain);
            var view = DomainDetective.Views.Converters.Convert(result);
            WriteObject(view);

            // Short provider chain formatter for console output
            try
            {
                var primary = string.IsNullOrWhiteSpace(view.ProviderPrimary) ? "(unknown)" : view.ProviderPrimary;
                var gateways = (view.ProviderGateways != null && view.ProviderGateways.Count > 0) ? string.Join(", ", view.ProviderGateways) : "none";
                var outbound = (view.ProviderOutbound != null && view.ProviderOutbound.Count > 0) ? string.Join(", ", view.ProviderOutbound) : "none";
                var msg = $"Provider: {primary}; Gateways: {gateways}; Outbound: {outbound}";
                WriteInformation(msg, new string[] { "DomainDetective", "Mail", "Provider" });
            }
            catch { }

            // When exporting, enrich the composition with detailed MX/SPF/DKIM/DMARC/MTASTS/TLS-RPT sections
            if (IsExportRequested()) {
                // Ensure DMARC is available (not required by classifier but expected in composed reports)
                try { await healthCheck.VerifyDMARC(domain, cancellationToken: CancelToken); } catch (System.Exception ex) when (ex is not System.OperationCanceledException) { WriteVerbose($"DMARC check failed: {ex.Message}"); }

                var views = new System.Collections.Generic.List<object> { view };
                if (healthCheck.MXAnalysis != null) { views.Add(DomainDetective.Views.Converters.Convert(healthCheck.MXAnalysis)); }
                if (healthCheck.SpfAnalysis != null) { views.Add(DomainDetective.Views.Converters.Convert(healthCheck.SpfAnalysis)); }
                if (healthCheck.DKIMAnalysis != null) { views.AddRange(DomainDetective.Views.Converters.Convert(healthCheck.DKIMAnalysis)); }
                if (healthCheck.DmarcAnalysis != null) { views.Add(DomainDetective.Views.Converters.Convert(healthCheck.DmarcAnalysis)); }
                if (healthCheck.MTASTSAnalysis != null) { views.Add(DomainDetective.Views.Converters.Convert(healthCheck.MTASTSAnalysis)); }
                if (healthCheck.TLSRPTAnalysis != null) { views.Add(DomainDetective.Views.Converters.Convert(healthCheck.TLSRPTAnalysis)); }
                AddExport(domain, "Mail Classification", views, new {
                    Classification = result,
                    MailExchangers = healthCheck.MXAnalysis,
                    Spf = healthCheck.SpfAnalysis,
                    Dkim = healthCheck.DKIMAnalysis,
                    Dmarc = healthCheck.DmarcAnalysis,
                    MtaSts = healthCheck.MTASTSAnalysis,
                    TlsRpt = healthCheck.TLSRPTAnalysis
                });
            }
        }

        await ForEachAsync(DomainName, ProcessDomainAsync);
    }

    /// <summary>Several subjects share one report.</summary>
    protected override bool CombineReports => true;
}
