namespace DomainDetective.CLI;

internal static partial class CommandBindings {
    internal static Command CreateAnalyzeMessageHeader() {
        var command = new Command("AnalyzeMessageHeader", "Analyze message header.") { Group = "Email" };
        command.Examples.Add(new CommandExample("DomainDetective AnalyzeMessageHeader --file ./headers.txt --json"));
        var binding = new CommandBinding<AnalyzeMessageHeaderSettings>(command);
        binding.Option(new[] { "--file" }, "File containing the message header.", "path", s => s.File, (s, v) => s.File = v);
        binding.Option(new[] { "--header" }, "Message header text.", "value", s => s.Header, (s, v) => s.Header = v);
        binding.Option(new[] { "--json" }, "Output JSON results.", null, s => s.Json, (s, v) => s.Json = v);
        binding.Option(new[] { "--expected-mx" }, "Expected public MX host. May be supplied multiple times.", "host", s => s.ExpectedMx, (s, v) => s.ExpectedMx = v);
        binding.Option(new[] { "--trusted-authserv-id" }, "Exact trusted authserv-id, repeatable.", "id", s => s.TrustedAuthServIds, (s, v) => s.TrustedAuthServIds = v);
        binding.Option(new[] { "--verify-signatures" }, "Verify DKIM/ARC using original MIME bytes, including the body.", null, s => s.VerifySignatures, (s, v) => s.VerifySignatures = v);
        binding.Option(new[] { "--max-mime-header-bytes" }, "Maximum raw bytes in one MIME header during original-message analysis.", "bytes", s => s.MaximumMimeHeaderBytes, (s, v) => s.MaximumMimeHeaderBytes = v);
        binding.Option(new[] { "--max-mime-compliance-issues" }, "Maximum retained MIME compliance issues across the entire message.", "count", s => s.MaximumMimeComplianceIssues, (s, v) => s.MaximumMimeComplianceIssues = v);
        binding.Option(new[] { "--allow-dns" }, "Explicitly permit public-key TXT lookups.", null, s => s.AllowDns, (s, v) => s.AllowDns = v);
        binding.Option(new[] { "--public-keys" }, "JSON dictionary of offline TXT public keys indexed by DNS name.", "path", s => s.PublicKeys, (s, v) => s.PublicKeys = v);
        binding.Option(new[] { "--report" }, "Write a plain-text evidence report.", "path", s => s.Report, (s, v) => s.Report = v);
        binding.SetAction((context, settings) => Task.FromResult(new AnalyzeMessageHeaderCommand().Execute(settings, context.CancellationToken)), s => s.Validate());
        return command;
    }
}
