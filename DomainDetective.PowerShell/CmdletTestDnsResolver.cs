using System.Linq;
using System.Management.Automation;

namespace DomainDetective.PowerShell {
    /// <summary>Compares what several DNS resolvers answer for a domain.</summary>
    /// <para>Part of the DomainDetective project.</para>
    /// <remarks>Finds resolvers that block, change or miss the records of a domain. Asks Cloudflare, Google and Quad9 unless DnsEndpoints names others.</remarks>
    /// <example>
    ///   <summary>Compare resolvers for a domain.</summary>
    ///   <code>Test-DDDnsResolver -DomainName example.com</code>
    /// </example>
    /// <example>
    ///   <summary>Compare resolvers of your choice.</summary>
    ///   <code>Test-DDDnsResolver -DomainName example.com -DnsEndpoints Cloudflare,Quad9,OpenDNS</code>
    /// </example>
    [Cmdlet(VerbsDiagnostic.Test, "DDDnsResolver")]
    [OutputType(typeof(DomainDetective.Views.DnsResolverAssessmentInfo))]
    public sealed class CmdletTestDnsResolver : DomainCheckPSCmdlet {
        private protected override HealthCheckType Check => HealthCheckType.DNSRESOLVERS;
        private protected override string ReportName => "DNS Resolvers Report";
        private protected override void Configure(DomainHealthCheck healthCheck) {
            if (DnsEndpoints is { Length: > 0 } several) {
                healthCheck.DnsResolverAssessment.UseResolvers(several);
            } else if (MyInvocation.BoundParameters.ContainsKey(nameof(DnsEndpoint))) {
                healthCheck.DnsResolverAssessment.UseResolvers(DnsEndpoint);
            }
        }
        private protected override object View(DomainHealthCheck healthCheck) => DomainDetective.Views.Converters.Convert(healthCheck.DnsResolverAssessment);
    }
}
