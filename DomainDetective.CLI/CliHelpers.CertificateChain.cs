using Spectre.Console;
using System.Globalization;

namespace DomainDetective.CLI;

internal static partial class CliHelpers
{
    /// <summary>
    ///     Renders the key and signature of every certificate in the analysed chain, server certificate first.
    /// </summary>
    /// <param name="title">Panel header text.</param>
    /// <param name="analysis">Certificate analysis with a populated chain.</param>
    public static void ShowCertificateChainTable(string title, CertificateAnalysis analysis)
    {
        if (analysis.ChainKeys.Count == 0) {
            return;
        }
        var table = new Table().Border(TableBorder.Rounded);
        table.AddColumn("#");
        table.AddColumn("Role");
        table.AddColumn("Name");
        table.AddColumn("Key");
        table.AddColumn("Signature");
        table.AddColumn("Expires");
        table.AddColumn("Concern");
        foreach (var key in analysis.ChainKeys) {
            bool p256 = CertificateChainKeyInspector.IsPublicP256CaKey(key, analysis.ChainsToPublicRoot);
            string? concern = CertificateChainKeyInspector.DescribeConcern(key, analysis.ChainsToPublicRoot);
            table.AddRow(
                key.Index.ToString(CultureInfo.InvariantCulture),
                key.Role.ToString(),
                Markup.Escape(key.Name),
                p256 ? $"[yellow]{Markup.Escape(key.Key.DisplayName)}[/]" : Markup.Escape(key.Key.DisplayName),
                key.WeakSignatureHash ? $"[red]{Markup.Escape(key.SignatureHashName)}[/]" : Markup.Escape(key.SignatureHashName),
                key.NotAfterUtc.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture),
                concern == null ? string.Empty : $"[yellow]{Markup.Escape(concern)}[/]");
        }
        string trust = analysis.ChainsToPublicRoot switch {
            true => "Chain ends in a publicly trusted root.",
            false => "Chain does not end in a publicly trusted root.",
            _ => "Chain does not reach a root."
        };
        AnsiConsole.Write(new Panel(new Rows(table, new Markup($"[grey]{Markup.Escape(trust)}[/]"))) {
            Header = new PanelHeader(title),
            Expand = true
        });
    }
}
