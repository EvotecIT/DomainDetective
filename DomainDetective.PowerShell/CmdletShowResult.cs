using System.Collections;
using System.Collections.Generic;
using System.Linq;
using System.Management.Automation;
using ConsoleMonster.Layout;
using DomainDetective.Reports.Console;

namespace DomainDetective.PowerShell;

/// <summary>Shows one result as a view in the terminal.</summary>
/// <para>Draws certificate inventory, DNS propagation, baseline, registration, SPF server and email address results. The
/// layout follows the terminal width.</para>
/// <para>Nothing is written to the pipeline. Use Show-DDSecurityReport for the checks of a domain.</para>
/// <example>
///   <summary>See which certificates need attention.</summary>
///   <prefix>PS&gt; </prefix>
///   <code>Get-DDCertificateInventoryRisk | Show-DDResult</code>
///   <para>Draws severity, the reasons behind it and the endpoints to look at first.</para>
/// </example>
/// <example>
///   <summary>See whether a DNS change has spread.</summary>
///   <prefix>PS&gt; </prefix>
///   <code>Test-DDDnsPropagation -DomainName 'example.com' -RecordType A | Show-DDResult</code>
///   <para>Draws how many servers agree, what the others answer and which countries differ.</para>
/// </example>
[Cmdlet(VerbsCommon.Show, "DDResult")]
public sealed class CmdletShowResult : PSCmdlet {
    /// <summary>Result to show.</summary>
    [Parameter(Mandatory = true, ValueFromPipeline = true, Position = 0)]
    public object? InputObject { get; set; }

    private readonly List<DnsPropagationResult> _propagation = new();
    private readonly List<CertificateInventorySnapshot> _snapshots = new();

    /// <summary>Draws a result, or collects the ones that belong in one view.</summary>
    protected override void ProcessRecord() => Show(InputObject);

    /// <summary>Draws the results that arrive one by one but make one view.</summary>
    protected override void EndProcessing() {
        foreach (var lookup in _propagation.GroupBy(static result => (result.DomainName, result.RecordType))) {
            // A server that shows up again belongs to another run of the same lookup, which gets its own view.
            var runs = lookup.GroupBy(static result => result.Server.IPAddress.ToString())
                .SelectMany(static server => server.Select(static (result, run) => (result, run)))
                .GroupBy(static item => item.run, static item => item.result).OrderBy(static run => run.Key);
            foreach (IGrouping<int, DnsPropagationResult> run in runs) {
                this.WriteView(DnsPropagationConsoleView.Build(lookup.Key.DomainName, lookup.Key.RecordType, run.ToList()));
            }
        }
        if (_snapshots.Count > 0) {
            this.WriteView(CertificateInventoryConsoleView.Build(_snapshots));
        }
    }

    private void Show(object? value) {
        object? item = value is PSObject wrapped ? wrapped.BaseObject : value;
        switch (item) {
            case null:
                return;
            case DnsPropagationResult result:
                _propagation.Add(result);
                return;
            case CertificateInventorySnapshot snapshot:
                _snapshots.Add(snapshot);
                return;
            case IEnumerable items and not string:
                foreach (object? child in items) {
                    Show(child);
                }
                return;
        }
        IWidget? view = ResultConsoleView.Build(item);
        if (view == null) {
            WriteWarning($"No view for {item.GetType().Name}. Use Show-DDSecurityReport for check results.");
            return;
        }
        this.WriteView(view);
    }
}
