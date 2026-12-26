using System.Management.Automation;

namespace DomainDetective.PowerShell {
    /// <summary>Compares what several DNS resolvers answer for a domain.</summary>
    /// <para>Part of the DomainDetective project.</para>
    /// <remarks>Finds resolvers that block, change or miss the records of a domain.</remarks>
    /// <example>
    ///   <summary>Compare resolvers for a domain.</summary>
    ///   <code>Test-DDDnsResolver -DomainName example.com</code>
    /// </example>
    [Cmdlet(VerbsDiagnostic.Test, "DDDnsResolver")]
    public sealed class CmdletTestDnsResolver : DomainCheckPSCmdlet {
        private protected override HealthCheckType Check => HealthCheckType.DNSRESOLVERS;
        private protected override string ReportName => "DNS Resolvers Report";
        private protected override object View(DomainHealthCheck healthCheck) => DomainDetective.Views.Converters.Convert(healthCheck.DnsResolverAssessment);
    }
}
