using System.Management.Automation;

namespace DomainDetective.PowerShell {
    /// <summary>Shows what can be seen from outside about the Microsoft 365 tenant of a domain.</summary>
    /// <para>Part of the DomainDetective project.</para>
    /// <remarks>Uses public DNS records and sign-in metadata only. No account is needed.</remarks>
    /// <example>
    ///   <summary>Show the tenant of a domain.</summary>
    ///   <code>Get-DDMicrosoft365Info -DomainName example.com</code>
    /// </example>
    [Cmdlet(VerbsCommon.Get, "DDMicrosoft365Info")]
    [OutputType(typeof(DomainDetective.Views.Microsoft365TenantInfo))]
    public sealed class CmdletGetMicrosoft365Info : DomainCheckPSCmdlet {
        private protected override HealthCheckType Check => HealthCheckType.MICROSOFT365;
        private protected override string ReportName => "Microsoft 365 Report";
        private protected override object View(DomainHealthCheck healthCheck) => DomainDetective.Views.Converters.Convert(healthCheck.Microsoft365TenantAnalysis);
    }
}
