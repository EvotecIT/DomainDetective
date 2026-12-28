using System;
using System.Management.Automation;
using System.Threading.Tasks;

namespace DomainDetective.PowerShell {
    /// <summary>Checks whether a host answers SNMP requests from this computer.</summary>
    /// <para>Part of the DomainDetective project.</para>
    /// <remarks>Sends one SNMP request with the community name public. The request comes from the network of this computer. Run it from outside your network to see whether a host answers to the internet, which it should not.</remarks>
    /// <example>
    ///   <summary>Check a host.</summary>
    ///   <code>Test-DDNetworkSnmp -ComputerName router.example.com</code>
    /// </example>
    [Cmdlet(VerbsDiagnostic.Test, "DDNetworkSnmp")]
    [OutputType(typeof(DomainDetective.Views.SnmpInfo))]
    public sealed class CmdletTestNetworkSnmp : ExportableAsyncPSCmdlet {
        /// <summary>Host name(s) or address(es) to check.</summary>
        [Parameter(Mandatory = true, Position = 0, ValueFromPipeline = true)]
        [ValidateNotNullOrEmpty]
        [Alias("HostName", "Server")]
        public string[] ComputerName { get; set; } = Array.Empty<string>();

        /// <summary>SNMP port.</summary>
        [Parameter(Position = 1)]
        [ValidateRange(1, 65535)]
        public int Port { get; set; } = 161;

        /// <inheritdoc/>
        protected override Task ProcessRecordAsync() => ForEachAsync(ComputerName, async host => {
            var logger = new InternalLogger(false);
            new InternalLoggerPowerShell(logger, WriteVerbose, WriteWarning, WriteDebug, WriteError, WriteProgress, WriteInformation).ResetActivityIdCounter();
            var healthCheck = new DomainHealthCheck(internalLogger: logger);
            ApplyExecutionOptions(healthCheck);
            await healthCheck.CheckSnmpHost(host, Port, CancelToken);
            var view = DomainDetective.Views.Converters.Convert(healthCheck.SnmpAnalysis);
            WriteObject(view);
            AddExport(host, "SNMP Report", view);
        });
    }
}
