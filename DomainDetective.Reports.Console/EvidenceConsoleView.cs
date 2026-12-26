using System;
using System.Collections.Generic;
using System.Linq;
using ConsoleMonster.Layout;
using ConsoleMonster.Styling;
using ConsoleMonster.Widgets;

namespace DomainDetective.Reports.Console;

/// <summary>Draws evidence that is not a check of its own: DMARC failure reports, S/MIME certificates, Autodiscover answers and takeover risk.</summary>
public static class EvidenceConsoleView {
    // The same limit at which certificate views start to warn.
    private const int RenewDays = 30;

    /// <summary>One message that failed DMARC, as a receiver reported it.</summary>
    public static IWidget Build(DmarcForensicReport report) {
        if (report == null) throw new ArgumentNullException(nameof(report));
        var failure = new Rows { Gap = 1 };
        bool known = !string.IsNullOrWhiteSpace(report.AuthFailure);
        failure.Add(ViewParts.Finding(known ? StatusKind.Fail : StatusKind.Info, known ? $"Failed: {report.AuthFailure}" : "The report does not say what failed", string.Empty,
            report.IdentityAlignment.Count == 0 ? string.Empty : $"Aligned with the From domain: {string.Join(", ", report.IdentityAlignment)}"));
        if (!string.IsNullOrWhiteSpace(report.DeliveryResult)) {
            failure.Add(TextBlock.Plain($"The receiver's decision: {report.DeliveryResult}"));
        }
        foreach (string problem in report.ValidationMessages) {
            failure.Add(ViewParts.Finding(StatusKind.Warn, "Problem in the report", string.Empty, problem));
        }
        var message = ViewParts.Details(("From", report.HeaderFrom), ("Envelope sender", report.OriginalMailFrom), ("Recipient", report.OriginalRcptTo),
            ("Sent by", report.SourceIp), ("Arrived", report.ArrivalDate == null ? null : ViewParts.Time(report.ArrivalDate)));
        var page = new Rows { Gap = 1 }
            .Add(new HeaderBar(string.IsNullOrWhiteSpace(report.HeaderFrom) ? "DMARC failure" : report.HeaderFrom!) { Subtitle = $"sent by {report.SourceIp}", Detail = "DMARC failure report" })
            .Add(ViewParts.Pair(new Panel(failure, "What failed"), new Panel(message, "Message")));
        if (new[] { report.DkimDomain, report.DkimIdentity, report.DkimSelector, report.SpfDns }.Any(static value => !string.IsNullOrWhiteSpace(value))) {
            page.Add(new Panel(ViewParts.Details(("DKIM domain", report.DkimDomain), ("DKIM selector", report.DkimSelector), ("DKIM identity", report.DkimIdentity), ("SPF record", report.SpfDns)), "Signature and SPF"));
        }
        return page;
    }

    /// <summary>An S/MIME certificate from a file.</summary>
    /// <param name="certificate">Analyzed certificate.</param>
    /// <param name="title">Heading, usually the file name.</param>
    public static IWidget Build(SmimeCertificateAnalysis certificate, string? title = null) {
        if (certificate == null) throw new ArgumentNullException(nameof(certificate));
        var checks = new StatusList()
            .Add("Made for secure email", certificate.HasSecureEmailEku ? StatusKind.Pass : StatusKind.Fail, certificate.HasSecureEmailEku ? "yes" : "no")
            .Add("Trusted issuer", certificate.IsTrustedRoot ? StatusKind.Pass : StatusKind.Warn, certificate.IsTrustedRoot ? "yes" : "not on this computer")
            .Add("Valid certificate chain", certificate.IsValid ? StatusKind.Pass : StatusKind.Fail, certificate.IsValid ? "yes" : "no");
        var page = new Rows { Gap = 1 }
            .Add(new HeaderBar(title ?? certificate.Certificate.Subject) { Subtitle = "S/MIME certificate" })
            .Add(ViewParts.Pair(new Panel(Expiry(certificate.DaysToExpire, certificate.IsExpired), "Expiry"), new Panel(checks, "Can it sign and encrypt mail?"), 40))
            .Add(new Panel(ViewParts.Details(("Issued to", certificate.Certificate.Subject), ("Issued by", certificate.Certificate.Issuer),
                ("Valid from", ViewParts.Date(certificate.Certificate.NotBefore)), ("Valid to", ViewParts.Date(certificate.Certificate.NotAfter)),
                ("Serial number", certificate.Certificate.SerialNumber), ("Thumbprint", certificate.Certificate.Thumbprint)), "Details"));
        return page;
    }

    /// <summary>A server certificate read from a file, without contacting the server that uses it.</summary>
    /// <param name="certificate">Certificate information.</param>
    /// <param name="title">Heading, usually the file name.</param>
    public static IWidget Build(DomainDetective.Views.CertificateInfo certificate, string? title = null) {
        if (certificate == null) throw new ArgumentNullException(nameof(certificate));
        bool forServers = certificate.AllowsServerAuthentication || !certificate.HasEnhancedKeyUsageExtension;
        var checks = new StatusList()
            .Add("Can be used by a web server", forServers ? StatusKind.Pass : StatusKind.Fail, forServers ? "yes" : "no")
            .Add("Strong key", certificate.WeakKey ? StatusKind.Fail : StatusKind.Pass, $"{certificate.KeyAlgorithm} {certificate.KeySize}")
            .Add("Strong signature", certificate.Sha1Signature ? StatusKind.Fail : StatusKind.Pass, certificate.Sha1Signature ? "SHA-1" : "yes")
            .Add("Trusted issuer", !certificate.ChainValidationPerformed ? certificate.IsSelfSigned ? StatusKind.Warn : StatusKind.Skip : certificate.IsValid ? StatusKind.Pass : StatusKind.Fail,
                !certificate.ChainValidationPerformed ? certificate.IsSelfSigned ? "self-signed" : "not checked" : certificate.IsValid ? "yes" : "no");
        return new Rows { Gap = 1 }
            .Add(new HeaderBar(title ?? certificate.CertificateSubject ?? "Certificate") { Subtitle = "server certificate" })
            .Add(ViewParts.Pair(new Panel(Expiry(certificate.DaysToExpire, certificate.IsExpired), "Expiry"), new Panel(checks, "Can a server use it?"), 40))
            .Add(new Panel(ViewParts.Details(("Issued to", certificate.CertificateSubject), ("Covers", string.Join(", ", certificate.SubjectAlternativeNames ?? Array.Empty<string>())),
                ("Issued by", certificate.CertificateIssuer), ("Valid from", ViewParts.Date(certificate.ValidFrom)), ("Valid to", ViewParts.Date(certificate.ValidTo))), "Details"));
    }

    private static IWidget Expiry(int days, bool expired) => new Rows(
        ViewParts.Figure(ViewParts.Number(Math.Abs(days)), expired ? StatusKind.Fail : days <= RenewDays ? StatusKind.Warn : StatusKind.Pass),
        TextBlock.Plain(expired ? "days since it expired" : "days until it expires")) { Gap = 1 };

    /// <summary>What each Autodiscover address answered.</summary>
    public static IWidget Build(string domain, IReadOnlyList<AutodiscoverEndpointResult> endpoints) {
        if (endpoints == null) throw new ArgumentNullException(nameof(endpoints));
        var rows = new Rows { Gap = 1 };
        foreach (AutodiscoverEndpointResult endpoint in endpoints) {
            bool found = endpoint.DiscoverySucceeded || endpoint.JsonValid;
            var notes = new List<string>();
            if (!string.IsNullOrWhiteSpace(endpoint.Error)) {
                notes.Add(endpoint.Error!);
            }
            if (!string.IsNullOrWhiteSpace(endpoint.FinalUrl) && endpoint.FinalUrl != endpoint.Url) {
                notes.Add($"Redirected to {endpoint.FinalUrl}");
            }
            if (endpoint.AuthenticationRequired) {
                notes.Add("Found: the service asks for a sign-in.");
            }
            if (!string.IsNullOrWhiteSpace(endpoint.JsonEndpointUrl)) {
                notes.Add($"Points to {endpoint.JsonEndpointUrl}");
            }
            if (endpoint.BudgetExhausted) {
                notes.Add("Not finished: the time limit was reached.");
            }
            string answer = endpoint.StatusCode > 0 ? $"HTTP {endpoint.StatusCode}, {endpoint.ElapsedMilliseconds} ms" : "no answer";
            rows.Add(ViewParts.Finding(found ? StatusKind.Pass : StatusKind.Skip, endpoint.Url ?? "-", $"{endpoint.Method}, {answer}", string.Join("\n", notes)));
        }
        ViewParts.End(rows, endpoints.Count, 0, "No addresses were tried.");
        return new Panel(rows, $"Autodiscover addresses for {ConsoleMonster.Text.Markup.Escape(domain)}");
    }

    /// <summary>Whether someone else could take over the service a domain points to.</summary>
    public static IWidget Build(string domain, TakeoverCnameAnalysis takeover) {
        if (takeover == null) throw new ArgumentNullException(nameof(takeover));
        (StatusKind status, string verdict) = takeover.Status == TakeoverStatus.Unclaimed ? (StatusKind.Fail, "Someone else can take over this name.")
            : takeover.Status == TakeoverStatus.InUse ? (StatusKind.Pass, "The name at the provider is in use.")
            : takeover.IsTakeoverRisk ? (StatusKind.Warn, "Check whether the name at the provider is still yours.")
            : takeover.CnameRecordExists ? (StatusKind.Pass, "No takeover risk was found.") : (StatusKind.Pass, "The name is not an alias, so there is nothing to take over.");
        return new Panel(ViewParts.Finding(status, verdict, string.Empty, takeover.Target == null ? string.Empty : $"It points to {takeover.Target}"),
            $"Takeover risk for {ConsoleMonster.Text.Markup.Escape(domain)}");
    }
}
