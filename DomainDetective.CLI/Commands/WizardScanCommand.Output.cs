using DomainDetective.CLI.Wizard;

namespace DomainDetective.CLI;

internal sealed partial class WizardScanCommand {
    internal static async Task<int> WriteScanOutputsAsync(DomainHealthCheck health, WizardOptions options, string domain, CancellationToken cancellationToken = default) {
        switch (options.Output) {
            case "json":
                if (!string.IsNullOrWhiteSpace(options.Out)) {
                    var path = WizardExportUtilities.WriteJson(health, options.Out!);
                    CliOutput.Note($"JSON written to {path}");
                } else {
                    System.Console.WriteLine(health.ToJson());
                }
                break;
            case "html":
                var htmlPath = await WizardExportUtilities.WriteHtmlAsync(health, domain, options.Out, cancellationToken).ConfigureAwait(false);
                CliOutput.Note($"HTML written to {htmlPath}");
                break;
        }
        return health.VerificationCompleted == true ? 0 : 1;
    }
}
