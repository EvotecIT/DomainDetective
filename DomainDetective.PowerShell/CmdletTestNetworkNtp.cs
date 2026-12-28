using System;
using System.Management.Automation;
using System.Threading.Tasks;

namespace DomainDetective.PowerShell {
    /// <summary>Asks a time server for its time and shows the difference to the clock of this computer.</summary>
    /// <para>Part of the DomainDetective project.</para>
    /// <remarks>Sends one NTP request to each server.</remarks>
    /// <example>
    ///   <summary>Check a time server.</summary>
    ///   <code>Test-DDNetworkNtp -ComputerName pool.ntp.org</code>
    /// </example>
    [Cmdlet(VerbsDiagnostic.Test, "DDNetworkNtp")]
    [OutputType(typeof(DomainDetective.Views.NtpInfo))]
    public sealed class CmdletTestNetworkNtp : ExportableAsyncPSCmdlet {
        /// <summary>Host name(s) or address(es) to check.</summary>
        [Parameter(Mandatory = true, Position = 0, ValueFromPipeline = true)]
        [ValidateNotNullOrEmpty]
        [Alias("HostName", "Server")]
        public string[] ComputerName { get; set; } = Array.Empty<string>();

        /// <summary>NTP port.</summary>
        [Parameter(Position = 1)]
        [ValidateRange(1, 65535)]
        public int Port { get; set; } = 123;

        /// <inheritdoc/>
        protected override Task ProcessRecordAsync() => ForEachAsync(ComputerName, async host => {
            var logger = new InternalLogger(false);
            new InternalLoggerPowerShell(logger, WriteVerbose, WriteWarning, WriteDebug, WriteError, WriteProgress, WriteInformation).ResetActivityIdCounter();
            var healthCheck = new DomainHealthCheck(internalLogger: logger);
            ApplyExecutionOptions(healthCheck);
            await healthCheck.TestNtpServer(host, Port, CancelToken);
            var view = DomainDetective.Views.Converters.Convert(healthCheck.NtpAnalysis);
            WriteObject(view);
            AddExport(host, "NTP Report", view);
        });
    }
}
