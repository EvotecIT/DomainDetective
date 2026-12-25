using System;
using System.Management.Automation;
using System.Threading.Tasks;

namespace DomainDetective.PowerShell {
    /// <summary>Finds certificates for a domain that come from an issuer it does not use.</summary>
    /// <para>
    /// Reads the valid certificates of the domain and its subdomains from certificate transparency and returns those whose
    /// issuer is not allowed by the CAA policy, or is not one of the expected issuers. Nothing is returned when all fit.
    /// </para>
    /// <para>
    /// Authorities apply CAA when they issue a certificate, so one that is older than the policy can be legitimate.
    /// </para>
    /// <example>
    ///   <summary>Compare the certificates of a domain with its CAA policy.</summary>
    ///   <code>Find-DDUnexpectedCertificate -DomainName example.com</code>
    /// </example>
    /// <example>
    ///   <summary>List every valid certificate that is not from the two authorities in use.</summary>
    ///   <code>Find-DDUnexpectedCertificate -DomainName example.com -ExpectedIssuer 'DigiCert', "Let's Encrypt"</code>
    /// </example>
    [Cmdlet(VerbsCommon.Find, "DDUnexpectedCertificate")]
    [OutputType(typeof(UnexpectedCertificate))]
    public sealed class CmdletFindUnexpectedCertificate : ParallelAsyncPSCmdlet {
        /// <summary>Domain name(s) to look at, with their subdomains.</summary>
        [Parameter(Mandatory = true, Position = 0, ValueFromPipeline = true, ValueFromPipelineByPropertyName = true)]
        [ValidateNotNullOrEmpty]
        [ValidateDomainName]
        public string[] DomainName = Array.Empty<string>();

        /// <summary>Issuers the domain uses, by authority ("DigiCert"), organization or CAA name ("digicert.com").</summary>
        [Parameter(Mandatory = false)]
        [ValidateNotNullOrEmpty]
        public string[] ExpectedIssuer { get; set; } = Array.Empty<string>();

        /// <summary>Executes the cmdlet operation.</summary>
        protected override async Task ProcessRecordAsync() {
            async Task ProcessDomainAsync(string domain) {
                using var healthCheck = new DomainHealthCheck(DnsClientX.DnsEndpoint.System, new InternalLogger(false));
                ApplyExecutionOptions(healthCheck);
                CertificateTransparencyTimelineAnalysis analysis = healthCheck.CtTimelineAnalysis;
                analysis.ExpectedIssuers.AddRange(ExpectedIssuer);
                await healthCheck.VerifyCtTimelineAsync(domain, CancelToken);
                if (!analysis.QuerySucceeded) {
                    WriteWarning($"Certificate transparency history for {domain} is unavailable: {analysis.FailureReason}");
                    return;
                }
                if (analysis.ResultsCapped || analysis.PartialResults) {
                    WriteWarning($"Certificate transparency history for {domain} is capped or partial; some certificates may be missing.");
                }
                if (analysis.CurrentCertificatesFailureReason != null) {
                    WriteWarning($"Recent certificates for {domain} may be missing. {analysis.CurrentCertificatesFailureReason}");
                }
                if (analysis.CaaComparisonFailureReason != null) {
                    WriteWarning($"Not every certificate for {domain} could be compared with the CAA policy: {analysis.CaaComparisonFailureReason}");
                }
                foreach (UnexpectedCertificate certificate in analysis.UnexpectedCertificates) {
                    WriteObject(certificate);
                }
            }

            await ForEachAsync(DomainName, ProcessDomainAsync);
        }
    }
}
