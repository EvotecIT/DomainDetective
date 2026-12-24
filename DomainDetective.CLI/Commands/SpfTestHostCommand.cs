using DomainDetective.Reports.Console;
using System.Diagnostics.CodeAnalysis;
using System.Net;

namespace DomainDetective.CLI;

internal sealed class SpfTestHostSettings
{
    public string Domain { get; set; } = string.Empty;

    public string Ip { get; set; } = string.Empty;

    public string? Sender { get; set; }

    public string? Helo { get; set; }

    public bool Json { get; set; }
}

internal sealed class SpfTestHostCommand
{
    [RequiresDynamicCode("Calls DomainDetective.SpfAnalysis.EvaluateHostAsync")]
    [RequiresUnreferencedCode("Calls System.Text.Json.JsonSerializer.Serialize")] 
    public async Task<int> ExecuteAsync(SpfTestHostSettings settings, CancellationToken cancellationToken)
    {
        if (string.IsNullOrWhiteSpace(settings.Domain))
        {
            CliOutput.Error("Domain is required");
            return ExitCode.Usage;
        }
        if (!IPAddress.TryParse(settings.Ip, out var ip))
        {
            CliOutput.Error("--ip must be a valid IPv4/IPv6 address");
            return ExitCode.Usage;
        }

        var logger = new InternalLogger(false);
        var hc = new DomainDetective.DomainHealthCheck(DnsClientX.DnsEndpoint.System, logger);
        await hc.VerifySPF(settings.Domain, cancellationToken);
        var sender = string.IsNullOrWhiteSpace(settings.Sender) ? $"postmaster@{settings.Domain}" : settings.Sender!;
        var helo = string.IsNullOrWhiteSpace(settings.Helo) ? $"mail.{settings.Domain}" : settings.Helo!;
        var eval = await hc.SpfAnalysis.EvaluateHostAsync(settings.Domain, ip, sender, helo, logger);

        if (settings.Json)
        {
            var json = System.Text.Json.JsonSerializer.Serialize(eval, DomainDetective.Helpers.JsonOptions.Default);
            Console.WriteLine(json);
            return 0;
        }

        Terminal.Write(LookupConsoleView.Build(eval));
        return 0;
    }
}
