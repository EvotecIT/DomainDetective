using System.Management.Automation;

namespace DomainDetective.PowerShell {
    /// <summary>Follows a domain from the root servers down to its own name servers.</summary>
    /// <para>Part of the DomainDetective project.</para>
    /// <remarks>Shows the server that answered at each step, so a broken delegation can be located.</remarks>
    /// <example>
    ///   <summary>Trace the delegation of a domain.</summary>
    ///   <code>Test-DDDnsTrace -DomainName example.com</code>
    /// </example>
    [Cmdlet(VerbsDiagnostic.Test, "DDDnsTrace")]
    [OutputType(typeof(DomainDetective.Views.DnsTraceInfo))]
    public sealed class CmdletTestDnsTrace : DomainCheckPSCmdlet {
        private protected override HealthCheckType Check => HealthCheckType.DNSTRACE;
        private protected override string ReportName => "DNS Trace Report";
        private protected override object View(DomainHealthCheck healthCheck) => DomainDetective.Views.Converters.Convert(healthCheck.DnsTraceAnalysis);
    }
}
