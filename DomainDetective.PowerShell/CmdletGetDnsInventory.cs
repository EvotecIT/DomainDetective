using System.Management.Automation;

namespace DomainDetective.PowerShell {
    /// <summary>Lists the common DNS records of a domain and the services they point to.</summary>
    /// <para>Part of the DomainDetective project.</para>
    /// <remarks>Asks for well-known names and record types. It cannot list names that nobody knows about.</remarks>
    /// <example>
    ///   <summary>List the records of a domain.</summary>
    ///   <code>Get-DDDnsInventory -DomainName example.com</code>
    /// </example>
    [Cmdlet(VerbsCommon.Get, "DDDnsInventory")]
    [OutputType(typeof(DomainDetective.Views.DnsInventoryInfo))]
    public sealed class CmdletGetDnsInventory : DomainCheckPSCmdlet {
        private protected override HealthCheckType Check => HealthCheckType.DNSINVENTORY;
        private protected override string ReportName => "DNS Inventory Report";
        private protected override object View(DomainHealthCheck healthCheck) => DomainDetective.Views.Converters.Convert(healthCheck.DnsInventoryAnalysis);
    }
}
