using System.Globalization;

namespace DomainDetective.CLI;

internal static partial class CliHelpers {
    /// <summary>Renders the key and signature of every certificate in the analysed chain, server certificate first.</summary>
    /// <param name="title">Panel title.</param>
    /// <param name="analysis">Certificate analysis with a populated chain.</param>
    public static void ShowCertificateChainTable(string title, CertificateAnalysis analysis) {
        if (analysis.ChainKeys.Count == 0) {
            return;
        }
        var table = new Table { RecordViewRows = 0 }
            .Column("#").Column("Role").Column("Name").Column("Key").Column("Signature").Column("Expires").Column("Concern");
        foreach (var key in analysis.ChainKeys) {
            bool p256 = CertificateChainKeyInspector.IsPublicP256CaKey(key, analysis.ChainsToPublicRoot);
            string? concern = CertificateChainKeyInspector.DescribeConcern(key, analysis.ChainsToPublicRoot);
            table.Row(
                key.Index.ToString(CultureInfo.InvariantCulture),
                key.Role.ToString(),
                Markup.Escape(key.Name),
                p256 ? $"[warn]{Markup.Escape(key.Key.DisplayName)}[/]" : Markup.Escape(key.Key.DisplayName),
                key.WeakSignatureHash ? $"[fail]{Markup.Escape(key.SignatureHashName)}[/]" : Markup.Escape(key.SignatureHashName),
                key.NotAfterUtc.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture),
                concern == null ? string.Empty : $"[warn]{Markup.Escape(concern)}[/]");
        }
        string trust = analysis.ChainsToPublicRoot switch {
            true => "Chain ends in a publicly trusted root.",
            false => "Chain does not end in a publicly trusted root.",
            _ => "Chain does not reach a root."
        };
        Terminal.Write(new Panel(new Rows(table, TextBlock.FromMarkup($"[muted]{Markup.Escape(trust)}[/]")), Markup.Escape(title)));
    }
}
