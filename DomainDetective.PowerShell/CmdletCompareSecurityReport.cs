using System;
using System.IO;
using System.Management.Automation;
using System.Text.Json;
using System.Threading.Tasks;
using DomainDetective.Reports;
using DomainDetective.Reports.Console;

namespace DomainDetective.PowerShell {
    /// <summary>Shows what changed between two JSON security reports.</summary>
    /// <para>Compares every check of the domains both reports cover and returns one object per changed check, with the most
    /// important first. A check that could not run is reported as not known, never as fixed or broken.</para>
    /// <para>Create the reports with Export-DDSecurityReport -ExportFormat Json.</para>
    /// <example>
    ///   <summary>List what got worse since last week.</summary>
    ///   <prefix>PS&gt; </prefix>
    ///   <code>Compare-DDSecurityReport -PreviousPath .\last-week.json -CurrentPath .\today.json | Where-Object Direction -eq 'Worse'</code>
    ///   <para>Returns the checks that are in a worse state, such as a DMARC policy that went from reject to none.</para>
    /// </example>
    /// <example>
    ///   <summary>Show the changes in the terminal.</summary>
    ///   <prefix>PS&gt; </prefix>
    ///   <code>Compare-DDSecurityReport -PreviousPath .\last-week.json -CurrentPath .\today.json -Show</code>
    ///   <para>Draws the scores and the changes instead of returning objects.</para>
    /// </example>
    [Cmdlet(VerbsData.Compare, "DDSecurityReport")]
    [OutputType(typeof(CheckChange))]
    public sealed class CmdletCompareSecurityReport : AsyncPSCmdlet {
        /// <summary>Earlier JSON report.</summary>
        [Parameter(Mandatory = true, Position = 0)]
        [ValidateNotNullOrEmpty]
        public string PreviousPath { get; set; } = string.Empty;

        /// <summary>Later JSON report.</summary>
        [Parameter(Mandatory = true, Position = 1)]
        [ValidateNotNullOrEmpty]
        public string CurrentPath { get; set; } = string.Empty;

        /// <summary>Draws the changes in the terminal instead of returning objects.</summary>
        [Parameter(Mandatory = false)]
        public SwitchParameter Show { get; set; }

        /// <summary>Compares the reports.</summary>
        protected override Task ProcessRecordAsync() {
            AssessmentChanges changes = AssessmentComparer.Compare(Read(PreviousPath), Read(CurrentPath));
            if (Show) {
                this.WriteView(AssessmentChangesConsoleView.Build(changes));
                return Task.CompletedTask;
            }
            foreach (string note in AssessmentReportWording.ChangesNotCompared(changes)) {
                WriteVerbose($"Not compared: {note}.");
            }
            foreach (CheckChange change in changes.Changes) {
                WriteObject(change);
            }
            return Task.CompletedTask;
        }

        private DomainAssessmentReport Read(string path) {
            string fullPath = GetUnresolvedProviderPathFromPSPath(path);
            try {
                DomainAssessmentReport? report = DomainAssessmentJson.Deserialize(File.ReadAllText(fullPath));
                return report?.Domains.Count > 0 ? report
                    : throw new InvalidDataException($"{fullPath} holds no assessment. Create it with Export-DDSecurityReport -ExportFormat Json.");
            } catch (JsonException ex) {
                throw new InvalidDataException($"{fullPath} is not a JSON security report: {ex.Message}", ex);
            }
        }
    }
}
