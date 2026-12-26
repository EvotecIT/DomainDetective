using System;
using System.Management.Automation;
using System.Threading.Tasks;

namespace DomainDetective.PowerShell {
    /// <summary>Lists every TLS version and cipher suite that a server accepts and rates them.</summary>
    /// <para>Part of the DomainDetective project.</para>
    /// <remarks>
    /// Works for services that use TLS from the first byte, such as HTTPS, SMTPS on port 465 or IMAPS on port 993. It opens one short
    /// connection for each accepted suite and also finds suites that this computer refuses to use, such as RC4.
    /// </remarks>
    /// <example>
    ///   <summary>List the suites of a website.</summary>
    ///   <code>(Test-DDTlsCipherSuite -ComputerName example.com).CipherSuites</code>
    /// </example>
    /// <example>
    ///   <summary>Show only what should be turned off.</summary>
    ///   <code>(Test-DDTlsCipherSuite -ComputerName mail.example.com -Port 993).CipherSuites | Where-Object Strength -in Weak, Insecure</code>
    /// </example>
    [Cmdlet(VerbsDiagnostic.Test, "DDTlsCipherSuite")]
    [OutputType(typeof(TlsCipherSuiteAnalysis))]
    public sealed class CmdletTestTlsCipherSuite : ParallelAsyncPSCmdlet {
        /// <summary>Host name(s) to check.</summary>
        [Parameter(Mandatory = true, Position = 0, ValueFromPipeline = true)]
        [ValidateNotNullOrEmpty]
        [Alias("HostName", "DomainName")]
        public string[] ComputerName { get; set; } = Array.Empty<string>();

        /// <summary>TLS port.</summary>
        [Parameter(Position = 1)]
        [ValidateRange(1, 65535)]
        public int Port { get; set; } = 443;

        /// <inheritdoc/>
        protected override Task ProcessRecordAsync() => ForEachAsync(ComputerName, async host => {
            var logger = new InternalLogger(false);
            new InternalLoggerPowerShell(logger, WriteVerbose, WriteWarning, WriteDebug, WriteError, WriteProgress, WriteInformation).ResetActivityIdCounter();
            var analysis = new TlsCipherSuiteAnalysis();
            await analysis.Analyze(host, Port, logger, CancelToken);
            WriteObject(analysis);
        });
    }
}
