using System;
using System.Collections.Generic;
using System.Globalization;
using System.Management.Automation;
using System.Net.Http;
using System.Threading.Tasks;
using ConsoleMonster;
using ConsoleMonster.Interactive;
using ConsoleMonster.Text;
using DomainDetective;

namespace DomainDetective.PowerShell {
    /// <summary>Builds a DMARC record string.</summary>
    /// <para>Part of the DomainDetective project.</para>
    /// <example>
    ///   <summary>Create a DMARC record.</summary>
    ///   <code>New-DDDmarcRecord -Policy reject -AggregateUri mailto:reports@example.com</code>
    /// </example>
    [Cmdlet(VerbsCommon.New, "DDDmarcRecord")]
    [Alias("New-DmarcRecord")]
    [OutputType(typeof(string))]
    public sealed class CmdletNewDmarcRecord : AsyncPSCmdlet {
        /// <summary>Main DMARC policy.</summary>
        [Parameter(Position = 0)]
        [ValidateSet("none", "quarantine", "reject")]
        public string Policy { get; set; } = "none";

        /// <summary>Policy applied to subdomains.</summary>
        [Parameter]
        [ValidateSet("none", "quarantine", "reject")]
        public string? SubPolicy { get; set; }

        /// <summary>Aggregate report URI(s).</summary>
        [Parameter]
        public string? AggregateUri { get; set; }

        /// <summary>Forensic report URI(s).</summary>
        [Parameter]
        public string? ForensicUri { get; set; }

        /// <summary>Percentage of mail subjected to the policy.</summary>
        [Parameter]
        [ValidateRange(0, 100)]
        public int? Percent { get; set; }

        /// <summary>DKIM alignment mode.</summary>
        [Parameter]
        [ValidateSet("r", "s")]
        public string? DkimAlignment { get; set; }

        /// <summary>SPF alignment mode.</summary>
        [Parameter]
        [ValidateSet("r", "s")]
        public string? SpfAlignment { get; set; }

        /// <summary>Failure reporting options.</summary>
        [Parameter]
        public string? FailureOptions { get; set; }

        /// <summary>Reporting interval in seconds.</summary>
        [Parameter]
        [ValidateRange(0, int.MaxValue)]
        public int? ReportingInterval { get; set; }

        /// <summary>Domain name for publishing.</summary>
        [Parameter]
        public string? DomainName { get; set; }

        /// <summary>DNS provider API endpoint.</summary>
        [Parameter]
        public Uri? DnsApiUrl { get; set; }

        /// <summary>Publish the record via DNS provider.</summary>
        [Parameter]
        public SwitchParameter Publish { get; set; }

        /// <summary>Prompt step by step for all options.</summary>
        [Parameter]
        public SwitchParameter StepByStep { get; set; }

        /// <summary>
        /// Prompts for parameters when <see cref="StepByStep"/> is specified.
        /// </summary>
        protected override Task BeginProcessingAsync() {
            if (StepByStep) {
                PromptForParameters();
            }
            return Task.CompletedTask;
        }

        /// <summary>
        /// Builds and outputs the final DMARC record string.
        /// </summary>
        protected override async Task EndProcessingAsync() {
            var parts = new List<string> { "v=DMARC1", $"p={Policy}" };
            if (!string.IsNullOrWhiteSpace(SubPolicy)) {
                parts.Add($"sp={SubPolicy}");
            }
            if (!string.IsNullOrWhiteSpace(AggregateUri)) {
                parts.Add($"rua={AggregateUri}");
            }
            if (!string.IsNullOrWhiteSpace(ForensicUri)) {
                parts.Add($"ruf={ForensicUri}");
            }
            if (Percent.HasValue) {
                parts.Add($"pct={Percent.Value}");
            }
            if (!string.IsNullOrWhiteSpace(DkimAlignment)) {
                parts.Add($"adkim={DkimAlignment}");
            }
            if (!string.IsNullOrWhiteSpace(SpfAlignment)) {
                parts.Add($"aspf={SpfAlignment}");
            }
            if (!string.IsNullOrWhiteSpace(FailureOptions)) {
                parts.Add($"fo={FailureOptions}");
            }
            if (ReportingInterval.HasValue) {
                parts.Add($"ri={ReportingInterval.Value}");
            }
            var record = string.Join("; ", parts) + ";";
            WriteObject(record);
            Terminal.WriteMarkupLine($"[green]{Markup.Escape(record)}[/]");
            if (Publish) {
                await PublishRecordAsync(record).ConfigureAwait(false);
            }
        }

        private async Task PublishRecordAsync(string record) {
            if (DnsApiUrl == null || string.IsNullOrWhiteSpace(DomainName)) {
                WriteWarning("DnsApiUrl and DomainName are required for publishing.");
                return;
            }
            try {
                var client = SharedHttpClient.Instance;
                var data = new Dictionary<string, string> {
                    ["domain"] = DomainName!,
                    ["record"] = record
                };
                using var response = await client.PostAsync(DnsApiUrl, new FormUrlEncodedContent(data)).ConfigureAwait(false);
                if (!response.IsSuccessStatusCode) {
                    WriteWarning($"Publish failed: {response.StatusCode}");
                }
            } catch (Exception ex) {
                WriteWarning($"Publish failed: {ex.Message}");
            }
        }

        /// <summary>
        /// Asks for every option, offering the values already supplied as defaults.
        /// </summary>
        /// <param name="options">Prompt options; <c>null</c> uses the console.</param>
        internal void PromptForParameters(InteractiveOptions? options = null) {
            Policy = AskChoice("Policy (p)", Policy, options, "none", "quarantine", "reject")!;
            SubPolicy = AskChoice("Subdomain policy (sp)", SubPolicy, options, "inherit", "none", "quarantine", "reject");
            AggregateUri = AskText("Aggregate report URI (rua) [optional]", AggregateUri, options);
            ForensicUri = AskText("Forensic report URI (ruf) [optional]", ForensicUri, options);
            Percent = AskNumber("Percent (pct) [0-100, optional]", Percent, 100, options);
            DkimAlignment = AskChoice("DKIM alignment (adkim) [optional]", DkimAlignment, options, "default", "r", "s");
            SpfAlignment = AskChoice("SPF alignment (aspf) [optional]", SpfAlignment, options, "default", "r", "s");
            FailureOptions = AskText("Failure options (fo) [optional]", FailureOptions, options);
            ReportingInterval = AskNumber("Reporting interval (ri) [seconds, optional]", ReportingInterval, int.MaxValue, options);
            DomainName = AskText("Domain name [optional]", DomainName, options);
            var apiUrl = AskText("DNS provider API endpoint [optional]", DnsApiUrl?.ToString(), options,
                text => IsHttpUrl(text) ? null : "Enter an http or https URL or leave it blank.");
            if (Uri.TryCreate(apiUrl, UriKind.Absolute, out var endpoint)) {
                DnsApiUrl = endpoint;
            }
            Publish = new ConfirmPrompt("Publish record via DNS provider?", Publish.IsPresent).Show(options, CancelToken);
        }

        /// <summary>Asks for one of the choices. "inherit" and "default" leave the tag out of the record.</summary>
        private string? AskChoice(string title, string? current, InteractiveOptions? options, params string[] choices) {
            var selected = Array.Find(choices, choice => string.Equals(choice, current, StringComparison.OrdinalIgnoreCase)) ?? choices[0];
            var answer = new SelectPrompt<string>(title, choices) { Default = selected }.Show(options, CancelToken);
            return answer is "inherit" or "default" ? null : answer;
        }

        /// <summary>Asks for text; an empty answer keeps the current value or leaves it blank.</summary>
        private string AskText(string title, string? current, InteractiveOptions? options, Func<string, string?>? validator = null) {
            return new TextPrompt(title) { Default = current ?? string.Empty, Validator = validator }.Show(options, CancelToken);
        }

        /// <summary>
        /// Asks for an optional whole number. This is a text prompt because <see cref="NumberPrompt"/> does not accept an empty answer.
        /// </summary>
        private int? AskNumber(string title, int? current, int maximum, InteractiveOptions? options) {
            var answer = AskText(title, current?.ToString(CultureInfo.InvariantCulture), options,
                text => TryParseNumber(text, maximum, out _) ? null : $"Enter a whole number from 0 to {maximum} or leave it blank.");
            return TryParseNumber(answer, maximum, out var number) ? number : null;
        }

        private static bool IsHttpUrl(string text) {
            return Uri.TryCreate(text, UriKind.Absolute, out var uri) && (uri.Scheme == Uri.UriSchemeHttp || uri.Scheme == Uri.UriSchemeHttps);
        }

        private static bool TryParseNumber(string text, int maximum, out int number) {
            return int.TryParse(text.Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out number) && number <= maximum;
        }
    }
}
