using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using ConsoleMonster.Layout;
using ConsoleMonster.Styling;
using ConsoleMonster.Text;
using ConsoleMonster.Widgets;
using DomainDetective.Views;

namespace DomainDetective.Reports.Console;

/// <summary>Draws single lookups in the terminal: registration, an SPF test for one server and an email address.</summary>
public static class LookupConsoleView {
    // The same limit at which the WHOIS check starts to warn.
    private const int RenewDays = 30;

    /// <summary>Registration data from WHOIS.</summary>
    public static IWidget Build(WhoisInfo whois) {
        if (whois == null) throw new ArgumentNullException(nameof(whois));
        var protection = new StatusList()
            .Add("Transfer lock", whois.RegistrarLocked ? StatusKind.Pass : StatusKind.Warn, whois.RegistrarLocked ? "on" : "not seen")
            .Add("Private contact data", StatusKind.Info, whois.PrivacyProtected ? "yes" : "not seen");
        if (!string.IsNullOrWhiteSpace(whois.Raw?.DnsSec)) {
            protection.Add("DNSSEC", StatusKind.Info, whois.Raw!.DnsSec!);
        }
        return Registration(whois.Subject, "WHOIS", whois.WhoisServer, whois.DaysUntilExpiration, whois.IsExpired,
            whois.Raw?.CreationDate, whois.ExpiryDate, whois.Registrar, whois.Raw?.RegisteredTo, protection, whois.NameServers);
    }

    /// <summary>Registration data from RDAP.</summary>
    public static IWidget Build(RdapInfo rdap) {
        if (rdap == null) throw new ArgumentNullException(nameof(rdap));
        var protection = new StatusList();
        bool locked = rdap.StatusValues.Any(static status => status.EndsWith("TransferProhibited", StringComparison.OrdinalIgnoreCase));
        protection.Add("Transfer lock", locked ? StatusKind.Pass : StatusKind.Warn, locked ? "on" : "not seen");
        protection.Add("On hold", rdap.HasHoldStatus ? StatusKind.Fail : StatusKind.Pass, rdap.HasHoldStatus ? "yes, the domain does not resolve" : "no");
        foreach (string status in rdap.StatusValues) {
            protection.Add(RichText.Plain(status), StatusKind.Info);
        }
        return Registration(rdap.UnicodeName ?? rdap.Subject, "RDAP", null, rdap.DaysUntilExpiration, rdap.DaysUntilExpiration <= 0, rdap.CreationDate, rdap.ExpiryDate, rdap.Registrar, null, protection, rdap.NameServers);
    }

    private static Rows Registration(string domain, string source, string? server, int? days, bool expired, string? created, string? expires, string? registrar, string? owner,
        StatusList protection, IReadOnlyList<string> nameServers) {
        // Days are whole ones, so a registration that ran out within the last day has 0 of them.
        StatusKind status = expired ? StatusKind.Fail : days switch { null => StatusKind.Info, < 0 => StatusKind.Fail, <= RenewDays => StatusKind.Warn, _ => StatusKind.Pass };
        var renewal = new Rows { Gap = 1 };
        renewal.Add(ViewParts.Figure(days is int left ? ViewParts.Number(Math.Abs(left)) : "?", status));
        renewal.Add(TextBlock.Plain((days, expired) switch { (null, true) => "It has expired.", (0, true) => "It expired less than a day ago.", (null, _) => "The expiry date is not published.", (< 0, _) => "days since it expired", _ => "days until it expires" }));

        var details = new KeyValueList();
        details.Value("Registrar", registrar ?? "-");
        if (!string.IsNullOrWhiteSpace(owner)) {
            details.Value("Registered to", owner!);
        }
        details.Value("Created", Day(created));
        details.Value("Expires", Day(expires));

        var names = new Rows();
        foreach (string name in nameServers) {
            names.Add(TextBlock.Plain(name.ToLowerInvariant()));
        }
        if (nameServers.Count == 0) {
            names.Add(TextBlock.Plain("None", ThemeToken.Muted));
        }
        return new Rows { Gap = 1 }
            .Add(new HeaderBar(domain.ToLowerInvariant()) { Subtitle = source, Detail = server })
            .Add(ViewParts.Pair(new Panel(renewal, "Registration"), new Panel(details, "Details"), 40))
            .Add(ViewParts.Pair(new Panel(protection, "Protection"), new Panel(names, "Name servers")));
    }

    /// <summary>The date part of a registry timestamp, or the text itself when it is written another way.</summary>
    private static string Day(string? value) => DateTimeOffset.TryParse(value, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out DateTimeOffset time)
        ? ViewParts.Date(time) : value ?? "-";

    /// <summary>Whether a server may send mail for a domain, and the record that decided it.</summary>
    public static IWidget Build(SpfHostEvaluation evaluation) {
        if (evaluation == null) throw new ArgumentNullException(nameof(evaluation));
        (StatusKind status, string meaning) = evaluation.Verdict switch {
            "pass" => (StatusKind.Pass, "This server may send mail for the domain."),
            "fail" => (StatusKind.Fail, "This server may not send mail for the domain."),
            "softfail" => (StatusKind.Warn, "This server is probably not allowed to send mail for the domain."),
            "neutral" => (StatusKind.Warn, "The domain does not say whether this server may send mail."),
            "none" => (StatusKind.Warn, "The domain has no SPF record."),
            "temperror" => (StatusKind.Warn, "A DNS lookup failed. Try again later."),
            "permerror" => (StatusKind.Fail, "The SPF record is broken, so receivers cannot use it."),
            _ => (StatusKind.Info, string.Empty)
        };
        var verdict = new Rows(ViewParts.Figure(evaluation.Verdict, status), TextBlock.Plain(meaning)) { Gap = 1 };

        var tree = new Tree { CompactGuides = true };
        List<string> path = evaluation.Chain.Count > 0 ? evaluation.Chain : new List<string> { evaluation.Subject };
        TreeNode node = tree.Root;
        foreach (string domain in path) {
            node = node.Add(domain);
        }
        if (!string.IsNullOrEmpty(evaluation.MatchedToken)) {
            node.Add(evaluation.MatchedToken!, status);
        }
        var lookups = new BarChart { Maximum = 10, Role = evaluation.LookupsExceeded ? ThemeToken.Fail : evaluation.DnsLookups >= 8 ? ThemeToken.Warn : ThemeToken.Pass };
        lookups.Add("DNS lookups of 10", evaluation.DnsLookups);
        var decided = new Rows(tree, lookups) { Gap = 1 };
        if (evaluation.VoidLookupsExceeded) {
            decided.Add(TextBlock.Plain("More than two lookups found nothing, which receivers treat as a permanent error."));
        }

        var details = new KeyValueList();
        details.Value("Sender", evaluation.Sender);
        details.Value("Server name", evaluation.Helo);
        return new Rows { Gap = 1 }
            .Add(new HeaderBar(evaluation.IpAddress) { Subtitle = $"sending for {evaluation.Subject}", Detail = "SPF" })
            .Add(new Panel(verdict, "Verdict"))
            .Add(ViewParts.Pair(new Panel(decided, "Decided by"), new Panel(details, "Tested as")));
    }

    /// <summary>Whether an email address can receive mail, step by step.</summary>
    public static IWidget Build(EmailAddressValidationAnalysis email) {
        if (email == null) throw new ArgumentNullException(nameof(email));
        StatusKind status = email.IsReachable switch {
            EmailReachabilityStatus.Safe => StatusKind.Pass,
            EmailReachabilityStatus.Risky => StatusKind.Warn,
            EmailReachabilityStatus.Invalid => StatusKind.Fail,
            _ => StatusKind.Info
        };
        var verdict = new Rows(ViewParts.Figure(email.IsReachable.ToString(), status)) { Gap = 1 };
        if (!string.IsNullOrWhiteSpace(email.Syntax.Suggestion)) {
            verdict.Add(TextBlock.Plain($"Did you mean {email.Syntax.Suggestion}?"));
        }

        var steps = new Rows { Gap = 1 };
        steps.Add(ViewParts.Finding(email.Syntax.IsValidSyntax ? StatusKind.Pass : StatusKind.Fail, "Written correctly", string.Empty, email.Syntax.Error ?? string.Empty));
        steps.Add(ViewParts.Finding(!email.Mx.Checked ? StatusKind.Skip : email.Mx.AcceptsMail ? StatusKind.Pass : email.Mx.Error == null ? StatusKind.Fail : StatusKind.Skip,
            "Domain accepts mail", email.Mx.Checked ? string.Empty : "not checked", email.Mx.Error ?? (email.Mx.HasNullMx ? "The domain says it accepts no mail." : email.Mx.PrimaryHost ?? string.Empty)));
        bool reached = email.Smtp.Checked && (email.Smtp.CanConnectSmtp || email.Smtp.UsedProviderWebCheck);
        steps.Add(ViewParts.Finding(!email.Smtp.Checked ? StatusKind.Skip : reached ? StatusKind.Pass : StatusKind.Warn,
            "Mail server answers", email.Smtp.Checked ? string.Empty : "not checked", email.Smtp.Error ?? email.Smtp.Host ?? string.Empty));
        // Reaching the server is not an answer about the mailbox: the connection can still end early.
        bool rejected = email.Smtp.IsPermanentFailure || email.Smtp.IsDisabled;
        bool answered = reached && (rejected || email.Smtp.IsDeliverable || email.Smtp.IsTemporaryFailure || email.Smtp.IsCatchAll || email.Smtp.HasFullInbox);
        steps.Add(ViewParts.Finding(!answered ? StatusKind.Skip : email.Smtp.IsDeliverable ? StatusKind.Pass : rejected ? StatusKind.Fail : StatusKind.Warn,
            "Mailbox exists", answered ? string.Empty : reached ? "no answer" : "not checked", email.Smtp.RcptToResponse ?? string.Empty));

        var flags = new StatusList()
            .Add("Disposable address", email.Misc.IsDisposable ? StatusKind.Warn : StatusKind.Pass, YesNo(email.Misc.IsDisposable))
            .Add("Shared role address", email.Misc.IsRoleAccount ? StatusKind.Warn : StatusKind.Pass, YesNo(email.Misc.IsRoleAccount))
            .Add("Free provider", StatusKind.Info, YesNo(email.Misc.IsFreeProvider));
        if (answered) {
            flags.Add("Accepts any name", email.Smtp.IsCatchAll ? StatusKind.Warn : StatusKind.Pass, YesNo(email.Smtp.IsCatchAll))
                .Add("Mailbox full", email.Smtp.HasFullInbox ? StatusKind.Warn : StatusKind.Pass, YesNo(email.Smtp.HasFullInbox))
                .Add("Mailbox disabled", email.Smtp.IsDisabled ? StatusKind.Fail : StatusKind.Pass, YesNo(email.Smtp.IsDisabled));
        }
        if (email.Misc.HaveIBeenPwned is bool leaked) {
            flags.Add("Seen in a data breach", leaked ? StatusKind.Warn : StatusKind.Pass, YesNo(leaked));
        }
        var page = new Rows { Gap = 1 }
            .Add(new HeaderBar(email.Input) { Subtitle = "email address" })
            .Add(new Panel(verdict, "Can it receive mail?"))
            .Add(ViewParts.Pair(new Panel(steps, "Step by step"), new Panel(flags, "Good to know")));
        if (!string.IsNullOrWhiteSpace(email.Misc.GravatarUrl)) {
            // The address is too long for the list beside the steps, which would cut it off.
            page.Add(new Panel(TextBlock.Plain(email.Misc.GravatarUrl!), "Gravatar image"));
        }
        return page;
    }

    private static string YesNo(bool value) => value ? "yes" : "no";
}
