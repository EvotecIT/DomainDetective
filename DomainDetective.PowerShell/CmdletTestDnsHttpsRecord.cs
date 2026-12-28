using System.Management.Automation;

namespace DomainDetective.PowerShell {
    /// <summary>Checks the HTTPS records of a domain (RFC 9460).</summary>
    /// <para>Part of the DomainDetective project.</para>
    /// <remarks>HTTPS records tell browsers about HTTP/3, address hints and Encrypted Client Hello before they connect.</remarks>
    /// <example>
    ///   <summary>Check the HTTPS records of a domain.</summary>
    ///   <code>Test-DDDnsHttpsRecord -DomainName example.com</code>
    /// </example>
    [Cmdlet(VerbsDiagnostic.Test, "DDDnsHttpsRecord")]
    [OutputType(typeof(DomainDetective.Views.HttpsRecordsInfo))]
    public sealed class CmdletTestDnsHttpsRecord : DomainCheckPSCmdlet {
        private protected override HealthCheckType Check => HealthCheckType.HTTPSRECORDS;
        private protected override string ReportName => "HTTPS Records Report";
        private protected override object View(DomainHealthCheck healthCheck) => DomainDetective.Views.Converters.Convert(healthCheck.HttpsRecordsAnalysis);
    }
}
