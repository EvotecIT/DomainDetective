using System.Management.Automation;

namespace DomainDetective.PowerShell {
    /// <summary>Shows the network, provider and location of the addresses of a domain.</summary>
    /// <para>Part of the DomainDetective project.</para>
    /// <remarks>Covers the addresses of the website, mail and name servers.</remarks>
    /// <example>
    ///   <summary>Show where a domain is hosted.</summary>
    ///   <code>Get-DDNetworkIpInfo -DomainName example.com</code>
    /// </example>
    [Cmdlet(VerbsCommon.Get, "DDNetworkIpInfo")]
    [OutputType(typeof(DomainDetective.Views.IpEnrichmentInfo))]
    public sealed class CmdletGetNetworkIpInfo : DomainCheckPSCmdlet {
        private protected override HealthCheckType Check => HealthCheckType.IPENRICHMENT;
        private protected override string ReportName => "IP Addresses Report";
        private protected override object View(DomainHealthCheck healthCheck) => DomainDetective.Views.Converters.Convert(healthCheck.IpEnrichmentAnalysis);
    }
}
