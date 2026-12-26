using DnsClientX;
using System;
using System.Management.Automation;
using System.Threading.Tasks;

namespace DomainDetective.PowerShell {
    /// <summary>Base of the cmdlets that run one health check for each domain and write its view.</summary>
    public abstract class DomainCheckPSCmdlet : ExportableAsyncPSCmdlet {
        /// <summary>Domain(s) to check.</summary>
        [Parameter(Mandatory = true, Position = 0, ValueFromPipeline = true)]
        [ValidateNotNullOrEmpty]
        [ValidateDomainName]
        public string[] DomainName { get; set; } = Array.Empty<string>();

        /// <summary>DNS server used for queries.</summary>
        [Parameter(Position = 1)]
        public DnsEndpoint DnsEndpoint { get; set; } = DnsEndpoint.System;

        /// <summary>The check to run.</summary>
        private protected abstract HealthCheckType Check { get; }

        /// <summary>Name of the exported report.</summary>
        private protected abstract string ReportName { get; }

        /// <summary>Reads the view of the finished check.</summary>
        private protected abstract object View(DomainHealthCheck healthCheck);

        /// <summary>Settings that only this check has.</summary>
        private protected virtual void Configure(DomainHealthCheck healthCheck) { }

        /// <inheritdoc/>
        protected override Task ProcessRecordAsync() => ForEachAsync(DomainName, async domain => {
            var logger = new InternalLogger(false);
            new InternalLoggerPowerShell(logger, WriteVerbose, WriteWarning, WriteDebug, WriteError, WriteProgress, WriteInformation).ResetActivityIdCounter();
            using var healthCheck = new DomainHealthCheck(DnsEndpoint, logger);
            ApplyExecutionOptions(healthCheck);
            Configure(healthCheck);
            await healthCheck.Verify(domain, new[] { Check }, cancellationToken: CancelToken);
            object view = View(healthCheck);
            WriteObject(view);
            AddExport(domain, ReportName, view);
        });
    }
}
