using System;
using System.Collections;
using System.Collections.Generic;
using System.Management.Automation;
using System.Threading.Tasks;
using DomainDetective.Reports;
using DomainDetective.Reports.Console;
using DomainDetective.Views;

namespace DomainDetective.PowerShell {
    /// <summary>Shows an assessment in the terminal from pipeline view objects.</summary>
    /// <para>Draws the score, what to fix first, every check by area, the SPF includes that use up DNS lookups and the days
    /// left on certificates. The layout follows the terminal width.</para>
    /// <para>Nothing is written to the pipeline. Use Export-DDSecurityReport for a file.</para>
    /// <example>
    ///   <summary>Check a domain and show the result.</summary>
    ///   <prefix>PS&gt; </prefix>
    ///   <code>Test-DDDomainOverallHealth -DomainName 'example.com' | Show-DDSecurityReport</code>
    ///   <para>Runs the default checks and draws one report for the domain.</para>
    /// </example>
    /// <example>
    ///   <summary>Show mail checks for two domains.</summary>
    ///   <prefix>PS&gt; </prefix>
    ///   <code>
    ///   $views = Test-DDEmailSpfRecord -DomainName 'contoso.com', 'fabrikam.com'
    ///   $views += Test-DDEmailDmarcRecord -DomainName 'contoso.com', 'fabrikam.com'
    ///   $views | Show-DDSecurityReport -FixFirstCount 3
    ///   </code>
    ///   <para>Starts with a table of both domains, followed by a report for each.</para>
    /// </example>
    [Cmdlet(VerbsCommon.Show, "DDSecurityReport")]
    public sealed class CmdletShowSecurityReport : AsyncPSCmdlet {
        /// <summary>Results to show.</summary>
        /// <para>Accepts the output of Test-DDDomainOverallHealth and of the individual Test-DD cmdlets.</para>
        [Parameter(Mandatory = true, ValueFromPipeline = true, Position = 0)]
        public object? InputObject { get; set; }

        /// <summary>Report title, shown when the results cover several domains.</summary>
        [Parameter(Mandatory = false)]
        public string? Title { get; set; }

        /// <summary>Maximum priority actions listed for each domain.</summary>
        /// <para>Every check is still listed by area.</para>
        [Parameter(Mandatory = false)]
        [ValidateRange(1, 100)]
        public int FixFirstCount { get; set; } = 5;

        /// <summary>Opens the report to look through the checks and their evidence.</summary>
        /// <para>Needs a terminal. The report is written as usual when input or output is redirected.</para>
        [Parameter(Mandatory = false)]
        public SwitchParameter Browse { get; set; }

        private readonly List<object> _items = new();

        /// <summary>Collects pipeline input.</summary>
        protected override Task ProcessRecordAsync() {
            Append(InputObject);
            return Task.CompletedTask;
        }

        /// <summary>Draws the report once every result has arrived.</summary>
        protected override Task EndProcessingAsync() {
            if (_items.Count == 0) {
                return Task.CompletedTask;
            }
            DomainAssessmentReport report = DomainAssessmentBuilder.Build(_items, new DomainAssessmentOptions {
                Title = string.IsNullOrWhiteSpace(Title) ? null : Title
            });
            if (report.UnassignedInputs.Count > 0) {
                WriteWarning($"Not shown, because they are not check results for a domain: {string.Join(", ", report.UnassignedInputs)}.");
            }
            if (report.Domains.Count == 0) {
                return Task.CompletedTask;
            }
            if (Browse && AssessmentConsoleBrowser.IsAvailable) {
                AssessmentConsoleBrowser.Run(report, cancellationToken: CancelToken);
                return Task.CompletedTask;
            }
            this.WriteReport(report, new AssessmentConsoleOptions { FixFirstCount = FixFirstCount });
            return Task.CompletedTask;
        }

        private void Append(object? value) {
            switch (value is PSObject wrapped ? wrapped.BaseObject : value) {
                case null:
                    return;
                case DomainOverallInfo { Raw: { } health }:
                    AppendChecks(health);
                    return;
                case DomainHealthCheck health:
                    AppendChecks(health);
                    return;
                case IEnumerable items and not string:
                    foreach (object? item in items) {
                        Append(item);
                    }
                    return;
                case { } view:
                    _items.Add(view);
                    return;
            }
        }

        private void AppendChecks(DomainHealthCheck health) {
            var errors = new List<string>();
            _items.AddRange(Converters.ConvertChecks(health, errors: errors));
            foreach (string error in errors) {
                WriteWarning($"Report evidence is incomplete: {error}");
            }
        }
    }
}
