using System;
using System.Collections.Generic;
using System.Linq;
using System.Management.Automation;
using System.Threading.Tasks;
using ConsoleMonster.Interactive;
using DomainDetective.Reports;

namespace DomainDetective.PowerShell {
    /// <summary>Asks what to check and shows the result.</summary>
    /// <para>Asks for the domains, the checks and what to return. The report is the same one Show-DDSecurityReport draws.</para>
    /// <example>
    ///   <summary>Launch the wizard.</summary>
    ///   <code>Invoke-DDDomainWizard</code>
    /// </example>
    [Cmdlet(VerbsLifecycle.Invoke, "DDDomainWizard")]
    [Alias("Invoke-DomainWizard")]
    [OutputType(typeof(DomainSummary), typeof(DomainHealthCheck), typeof(string))]
    public sealed class CmdletInvokeDomainWizard : AsyncPSCmdlet {
        /// <summary>What a run covers. No checks means the default set.</summary>
        internal readonly struct Selection {
            internal Selection(HealthCheckType[]? checks, bool plainHttp = false, bool takeover = false) {
                Checks = checks;
                PlainHttp = plainHttp;
                Takeover = takeover;
            }

            internal HealthCheckType[]? Checks { get; }
            internal bool PlainHttp { get; }
            internal bool Takeover { get; }
        }

        /// <summary>The ready-made selections; anything else is picked check by check.</summary>
        internal static Selection? GetPreset(string name) {
            return name switch {
                "quick" => new Selection(new[] { HealthCheckType.SPF, HealthCheckType.DMARC, HealthCheckType.MX, HealthCheckType.NS }),
                "standard" => new Selection(null, plainHttp: true, takeover: true),
                "email" => new Selection(new[] {
                    HealthCheckType.SPF, HealthCheckType.DMARC, HealthCheckType.DKIM, HealthCheckType.MX,
                    HealthCheckType.MTASTS, HealthCheckType.TLSRPT, HealthCheckType.SMTPBANNER
                }),
                "dns" => new Selection(new[] {
                    HealthCheckType.DNSSEC, HealthCheckType.CAA, HealthCheckType.DANE, HealthCheckType.NS,
                    HealthCheckType.DELEGATION, HealthCheckType.ZONETRANSFER
                }),
                _ => null
            };
        }

        /// <summary>Asks the questions, runs the checks and shows or returns the results.</summary>
        protected override async Task ProcessRecordAsync() {
            string[] domains = new TextPrompt("Domains, separated by commas") { Placeholder = "example.com", Required = true }
                .Show(cancellationToken: CancelToken)
                .Split(new[] { ',', ';', ' ' }, StringSplitOptions.RemoveEmptyEntries);
            Selection selection = AskSelection();
            string output = new SelectPrompt<string>("What do you want back?", new[] {
                new Choice("report", "Report") { Description = "Shown here: score, what to fix first and every check" },
                new Choice("summary", "Summary objects") { Description = "One per domain, for the pipeline" },
                new Choice("detailed", "Full result objects") { Description = "Everything collected, for the pipeline" },
                new Choice("json", "JSON")
            }).Show(cancellationToken: CancelToken);

            var views = new List<object>();
            var progress = new ProgressRecord(1, "Checking domains", "Starting");
            for (int index = 0; index < domains.Length; index++) {
                string domain = domains[index];
                progress.StatusDescription = domain;
                progress.PercentComplete = index * 100 / domains.Length;
                WriteProgress(progress);
                DomainHealthCheck health = await RunAsync(domain, selection).ConfigureAwait(false);
                switch (output) {
                    case "summary":
                        WriteObject(health.BuildSummary());
                        break;
                    case "detailed":
                        WriteObject(health);
                        continue;
                    case "json":
                        WriteObject(health.ToJson());
                        break;
                    default:
                        var errors = new List<string>();
                        // Includes what the plain HTTP and takeover probes found, which are not among the selected checks.
                        views.AddRange(HealthCheckReportItems.BuildItems(health, domain, null, true, errors));
                        errors.ForEach(error => WriteWarning($"Report evidence is incomplete: {error}"));
                        break;
                }
                health.Dispose();
            }
            progress.RecordType = ProgressRecordType.Completed;
            WriteProgress(progress);

            DomainAssessmentReport report = DomainAssessmentBuilder.Build(views);
            if (report.Domains.Count > 0) {
                this.WriteReport(report);
            }
        }

        private Selection AskSelection() {
            string preset = new SelectPrompt<string>("What should be checked?", new[] {
                new Choice("quick", "Quick") { Description = "SPF, DMARC, MX and name servers" },
                new Choice("standard", "Standard") { Description = "The default checks, plain HTTP and subdomain takeover" },
                new Choice("email", "Email") { Description = "Mail authentication, transport and servers" },
                new Choice("dns", "DNS") { Description = "DNSSEC, CAA, DANE, delegation and zone transfer" },
                new Choice("custom", "Custom") { Description = "Pick the checks" }
            }) { Default = "standard" }.Show(cancellationToken: CancelToken);
            if (GetPreset(preset) is { } selection) {
                return selection;
            }
            HealthCheckType[] checks = new MultiSelectPrompt<HealthCheckType>("Checks", SelectableChecks(), DescribeCheck) { Minimum = 1 }
                .Show(cancellationToken: CancelToken).ToArray();
            return new Selection(checks,
                new ConfirmPrompt("Also check the plain HTTP site?", false).Show(cancellationToken: CancelToken),
                new ConfirmPrompt("Also look for subdomain takeover?", false).Show(cancellationToken: CancelToken));
        }

        private static IEnumerable<HealthCheckType> SelectableChecks() {
            return Enum.GetValues(typeof(HealthCheckType)).Cast<HealthCheckType>().Where(DomainHealthCheck.SupportsDomainVerification);
        }

        private static string DescribeCheck(HealthCheckType check) {
            return DomainHealthCheck.GetCheckDescription(check) is { } description ? $"{check}: {description.Summary}" : check.ToString();
        }

        /// <summary>Runs the checks. One that fails is reported, and what the others collected is kept.</summary>
        private async Task<DomainHealthCheck> RunAsync(string domain, Selection selection) {
            var health = new DomainHealthCheck { Verbose = false, Progress = false };
            health.ConfigureExecution();
            health.ExecutionOptions.IncludePlainHttp = selection.PlainHttp;
            health.ExecutionOptions.IncludeTakeoverCname = selection.Takeover;
            try {
                await health.Verify(domain, selection.Checks, cancellationToken: CancelToken).ConfigureAwait(false);
            } catch (Exception ex) when (!CancelToken.IsCancellationRequested) {
                WriteWarning($"Scan incomplete for {domain}: {ex.Message}");
            }
            return health;
        }
    }
}
