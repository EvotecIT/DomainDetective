using System;
using System.Collections.Generic;
using System.Linq;
using ConsoleMonster.Layout;
using ConsoleMonster.Styling;
using ConsoleMonster.Text;
using ConsoleMonster.Widgets;
using DomainDetective.Views;

namespace DomainDetective.Reports.Console;

/// <summary>Days left on every certificate the website and mail server checks saw, soonest first.</summary>
internal static class CertificateExpiryView {
    // The same limit at which the mail server check starts to warn.
    private const int SoonDays = 14;
    private const int MaxRows = 10;

    /// <summary>The bars, or null when no certificate was read.</summary>
    public static IWidget? Build(DomainAssessment domain) {
        List<(string Host, int Days)> certificates = Certificates(domain);
        if (certificates.Count == 0) {
            return null;
        }
        var bars = new BarChart("certificate-days");
        foreach ((string host, int days) in certificates.Take(MaxRows)) {
            bars.Add(RichText.Plain(days < 0 ? $"{host}, expired" : host), Math.Max(0, days), days < 0 ? ThemeToken.Fail : days <= SoonDays ? ThemeToken.Warn : ThemeToken.Pass);
        }
        var rows = new Rows(bars) { Gap = 1 };
        if (certificates.Count > MaxRows) {
            rows.Add(TextBlock.Plain($"and {certificates.Count - MaxRows} more with longer to go", ThemeToken.Muted));
        }
        rows.Add(TextBlock.Plain($"red: expired, amber: {SoonDays} days or less", ThemeToken.Muted));
        return rows;
    }

    internal static List<(string Host, int Days)> Certificates(DomainAssessment domain) {
        List<object> sources = domain.Checks.SelectMany(static c => c.Sources).Distinct().ToList();
        IEnumerable<(string Host, int Days)> web = sources.OfType<CertificateInfo>().Concat(sources.OfType<WebsiteInfo>().Select(static w => w.Certificate).OfType<CertificateInfo>())
            .Where(static c => c.ValidTo.HasValue)
            .Select(static c => (Host(c.Url ?? c.Subject), DaysLeft(c.ValidTo!.Value)));
        IEnumerable<(string Host, int Days)> mail = sources.OfType<MailTlsInfo>().SelectMany(static m => m.Servers)
            .Where(static s => s.CertificateNotAfter.HasValue)
            .Select(static s => ($"{s.HostName}:{s.Port}", DaysLeft(s.CertificateNotAfter!.Value)));
        // The same server can be probed on several addresses; the certificate that runs out first is the one to renew.
        return web.Concat(mail)
            .GroupBy(static c => c.Host, StringComparer.OrdinalIgnoreCase)
            .Select(static g => (g.Key, g.Min(static c => c.Days)))
            .OrderBy(static c => c.Item2).ThenBy(static c => c.Key, StringComparer.OrdinalIgnoreCase)
            .ToList();
    }

    /// <summary>Whole days left, negative from the moment it expires. The stored count is 0 on the last day, on the first day after it, and when a request failed after the handshake.</summary>
    private static int DaysLeft(DateTime expires) => (int)Math.Floor((expires.ToUniversalTime() - DateTime.UtcNow).TotalDays);

    private static string Host(string? url) => Uri.TryCreate(url, UriKind.Absolute, out Uri? uri) && uri.Host.Length > 0 ? uri.Host : url ?? "certificate";
}
