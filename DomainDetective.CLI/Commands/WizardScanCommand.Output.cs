using DomainDetective.CLI.Wizard;

namespace DomainDetective.CLI;

internal sealed partial class WizardScanCommand {
    internal static int WriteScanOutputs(DomainHealthCheck health, WizardOptions options, string domain) {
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
                var htmlPath = WizardExportUtilities.WriteHtml(health, domain, options.Out);
                CliOutput.Note($"HTML written to {htmlPath}");
                break;
        }
        return health.VerificationCompleted == true ? 0 : 1;
    }
}
