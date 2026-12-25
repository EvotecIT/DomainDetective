using System;
using System.Collections.Generic;
using System.Linq;
using System.Management.Automation;
using System.Threading.Tasks;
using DomainDetective.Views;

namespace DomainDetective.PowerShell {
    /// <summary>Shows which public certificates under a domain are renewed by hand.</summary>
    /// <para>
    /// Reads the domain's certificate history from certificate transparency, groups the certificates by the name they are
    /// issued for, and classifies each series from its renewal dates alone: Automated, Manual, Irregular or
    /// InsufficientHistory. The issuer never decides the verdict. Each series also carries the next step of the
    /// CA/Browser Forum lifetime schedule and how many renewals a year it needs then.
    /// </para>
    /// <para>
    /// When DOMAINDETECTIVE_DDCT_URL is set, the history is read from that DDCT instance before crt.sh.
    /// </para>
    /// <example>
    ///   <summary>Show every certificate series under a domain.</summary>
    ///   <code>Test-DDCertificateRenewal -DomainName example.com</code>
    /// </example>
    /// <example>
    ///   <summary>List the series renewed by hand across several domains, soonest expiry first.</summary>
    ///   <code>'example.com', 'example.org' | Test-DDCertificateRenewal | Where-Object Verdict -eq 'Manual' | Sort-Object NextExpiry | Select-Object Domain, Name, Issuer, Cadence, NextExpiry, RenewalsPerYearAtNextStep</code>
    /// </example>
    /// <example>
    ///   <summary>Classify an issuance history read from another source.</summary>
    ///   <code>$history = Import-Csv .\issuances.csv | ForEach-Object { [DomainDetective.CertificateIssuance] @{ Name = $_.Name; Issuer = $_.Issuer; NotBeforeUtc = [datetime] $_.NotBefore; NotAfterUtc = [datetime] $_.NotAfter } }
    /// Test-DDCertificateRenewal -Issuance $history</code>
    /// </example>
    [Cmdlet(VerbsDiagnostic.Test, "DDCertificateRenewal", DefaultParameterSetName = "DomainName")]
    [OutputType(typeof(CertificateRenewalInfo))]
    public sealed class CmdletTestCertificateRenewal : ParallelAsyncPSCmdlet {
        private static readonly string[] DefaultProperties = { "Name", "Verdict", "Cadence", "Issuer" };

        /// <summary>Domain name(s) whose certificate history is read from certificate transparency.</summary>
        [Parameter(Mandatory = true, Position = 0, ParameterSetName = "DomainName", ValueFromPipeline = true, ValueFromPipelineByPropertyName = true)]
        [ValidateNotNullOrEmpty]
        [ValidateDomainName]
        public string[] DomainName = Array.Empty<string>();

        /// <summary>Issued certificates to classify instead of querying certificate transparency.</summary>
        [Parameter(Mandatory = true, ParameterSetName = "Issuance")]
        [ValidateNotNull]
        public CertificateIssuance[] Issuance = Array.Empty<CertificateIssuance>();

        /// <summary>Thresholds for the verdict; the defaults when omitted.</summary>
        [Parameter(Mandatory = false)]
        public CertificateRenewalCadenceOptions? Options { get; set; }

        /// <summary>Executes the cmdlet operation.</summary>
        protected override async Task ProcessRecordAsync() {
            if (ParameterSetName == "Issuance") {
                Write(CertificateRenewalCadenceAnalyzer.Analyze(Issuance, DateTimeOffset.UtcNow, Options));
                return;
            }

            async Task ProcessDomainAsync(string domain) {
                var healthCheck = new DomainHealthCheck(DnsClientX.DnsEndpoint.System, new InternalLogger(false));
                ApplyExecutionOptions(healthCheck);
                healthCheck.CtTimelineAnalysis.RenewalCadenceOptions = Options;
                await healthCheck.VerifyCtTimelineAsync(domain, CancelToken);
                CertificateTransparencyTimelineAnalysis analysis = healthCheck.CtTimelineAnalysis;
                if (!analysis.QuerySucceeded) {
                    WriteWarning($"Certificate transparency history for {domain} is unavailable: {analysis.FailureReason}");
                    return;
                }
                if (analysis.ResultsCapped || analysis.PartialResults || analysis.CurrentCertificatesFailureReason != null) {
                    WriteWarning($"Certificate transparency history for {domain} is capped or partial; some series may show fewer renewals than they had.");
                }
                Write(analysis.RenewalSeries);
            }

            await ForEachAsync(DomainName, ProcessDomainAsync);
        }

        private void Write(IEnumerable<CertificateRenewalSeries> series) {
            foreach (CertificateRenewalSeries item in series) {
                var output = new PSObject(CertificateRenewalInfo.From(item));
                output.Members.Add(new PSMemberSet("PSStandardMembers", new PSMemberInfo[] {
                    new PSPropertySet("DefaultDisplayPropertySet", DefaultProperties)
                }));
                WriteObject(output);
            }
        }
    }
}
