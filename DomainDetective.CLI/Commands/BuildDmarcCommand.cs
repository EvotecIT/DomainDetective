namespace DomainDetective.CLI;

/// <summary>Asks for the policy and reporting choices and prints the DMARC record.</summary>
internal sealed class BuildDmarcCommand {
    public int Execute(CancellationToken cancellationToken) {
        string policy = Choose("What should happen to mail that fails DMARC?",
            new Choice("none", "Monitor only") { Description = "Deliver it and send reports" },
            new Choice("quarantine", "Quarantine") { Description = "Treat it as suspicious, usually the spam folder" },
            new Choice("reject", "Reject") { Description = "Refuse it" });
        string subdomains = Choose("And for subdomains?",
            new Choice("", "Same as the domain"), new Choice("none", "Monitor only"),
            new Choice("quarantine", "Quarantine"), new Choice("reject", "Reject"));
        string aggregate = AskReports("Send daily summary reports to", "mailto:dmarc@example.com");
        string failure = AskReports("Send a report for each failure to", "leave empty unless you need them");
        string failureOptions = failure.Length == 0 ? "" : Choose("Report a failure when",
            new Choice("", "Both SPF and DKIM fail to align"), new Choice("1", "Either SPF or DKIM fails to align"),
            new Choice("d", "A DKIM signature is invalid"), new Choice("s", "SPF fails"));
        string dkim = AskAlignment("DKIM domain");
        string spf = AskAlignment("SPF domain");

        // One record on standard output and nothing else, ready to paste or redirect.
        Console.WriteLine(BuildRecord(policy, subdomains, aggregate, failure, failureOptions, dkim, spf));
        return ExitCode.Success;

        string Choose(string title, params Choice[] choices) => new SelectPrompt<string>(title, choices).Show(cancellationToken: cancellationToken);
        string AskAlignment(string title) => Choose(title,
            new Choice("", "Relaxed") { Description = "Subdomains match" }, new Choice("s", "Strict") { Description = "Exact match only" });
        string AskReports(string title, string placeholder) =>
            new TextPrompt(title) { Placeholder = placeholder, Default = "", Validator = ValidateReportAddresses }.Show(cancellationToken: cancellationToken).Trim();
    }

    /// <summary>Writes the record; empty answers leave their tag out.</summary>
    internal static string BuildRecord(string policy, string subdomains, string aggregate, string failure, string failureOptions, string dkim, string spf) {
        var record = new System.Text.StringBuilder("v=DMARC1; p=").Append(policy).Append(';');
        void Add(string tag, string value) {
            if (value.Length > 0) {
                record.Append(' ').Append(tag).Append('=').Append(value).Append(';');
            }
        }
        Add("sp", subdomains);
        Add("rua", aggregate);
        Add("ruf", failure);
        Add("fo", failureOptions);
        Add("adkim", dkim);
        Add("aspf", spf);
        return record.ToString();
    }

    internal static string? ValidateReportAddresses(string input) {
        foreach (string address in input.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)) {
            if (address.Contains(';') || !Uri.TryCreate(address, UriKind.Absolute, out Uri? uri) || uri.Scheme is not ("mailto" or "https")) {
                return "Use addresses such as mailto:dmarc@example.com, separated by commas.";
            }
        }
        return null;
    }
}
