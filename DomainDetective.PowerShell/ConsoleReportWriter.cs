using System.Management.Automation;
using ConsoleMonster;
using ConsoleMonster.Layout;
using DomainDetective.Reports;
using DomainDetective.Reports.Console;

namespace DomainDetective.PowerShell;

/// <summary>Draws the assessment report for the cmdlets that show it.</summary>
internal static class ConsoleReportWriter {
    /// <summary>Writes the report to the information stream, which reaches transcripts, remote sessions and editor hosts, as Write-Host does.</summary>
    internal static void WriteReport(this AsyncPSCmdlet cmdlet, DomainAssessmentReport report, AssessmentConsoleOptions? options = null) =>
        WriteView(cmdlet, AssessmentConsoleReport.Build(report, options));

    /// <summary>Writes one view the same way.</summary>
    internal static void WriteView(this PSCmdlet cmdlet, IWidget view) {
        string text = Terminal.RenderEncoded(view, Terminal.GetCurrentProfile());
        cmdlet.WriteInformation(new HostInformationMessage { Message = text.TrimEnd('\r', '\n') }, new[] { "PSHOST" });
    }
}
