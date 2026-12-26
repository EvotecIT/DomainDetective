using DnsClientX;
using System;
using System.Management.Automation;
using System.Threading.Tasks;

namespace DomainDetective.PowerShell {
    /// <summary>Checks whether others can take over a subdomain through its CNAME record.</summary>
    /// <para>Part of the DomainDetective project.</para>
    /// <remarks>
    /// Looks for a CNAME to a provider where anyone can use a free name, such as Azure, GitHub Pages or Amazon S3, and then checks
    /// whether the name is free. It only reads; nothing is claimed at the provider.
    /// </remarks>
    /// <example>
    ///   <summary>Check a list of subdomains.</summary>
    ///   <code>'www.example.com', 'shop.example.com' | Test-DDDnsTakeoverCname | Where-Object Status -eq Unclaimed</code>
    /// </example>
    [Cmdlet(VerbsDiagnostic.Test, "DDDnsTakeoverCname")]
    [OutputType(typeof(TakeoverCnameAnalysis))]
    public sealed class CmdletTestTakeoverCname : ParallelAsyncPSCmdlet {
        /// <summary>Name(s) to check, usually subdomains.</summary>
        [Parameter(Mandatory = true, Position = 0, ValueFromPipeline = true)]
        [ValidateNotNullOrEmpty]
        [ValidateDomainName]
        public string[] DomainName { get; set; } = Array.Empty<string>();

        /// <summary>DNS server used for queries.</summary>
        [Parameter(Position = 1)]
        public DnsEndpoint DnsEndpoint { get; set; } = DnsEndpoint.System;

        /// <inheritdoc/>
        protected override Task ProcessRecordAsync() => ForEachAsync(DomainName, async domain => {
            var logger = new InternalLogger(false);
            new InternalLoggerPowerShell(logger, WriteVerbose, WriteWarning, WriteDebug, WriteError, WriteProgress, WriteInformation).ResetActivityIdCounter();
            using var healthCheck = new DomainHealthCheck(DnsEndpoint, logger);
            ApplyExecutionOptions(healthCheck);
            await healthCheck.VerifyTakeoverCname(domain, CancelToken);
            WriteObject(healthCheck.TakeoverCnameAnalysis);
        });
    }
}
