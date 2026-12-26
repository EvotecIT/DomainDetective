using System;
using System.Collections.Generic;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Globalization;
using DomainDetective.Helpers;
using System.Management.Automation;
using System.Threading.Tasks;
using System.Xml.Linq;

namespace DomainDetective.PowerShell {
    /// <summary>Parses DMARC aggregate XML reports.</summary>
    /// <para>Part of the DomainDetective project.</para>
    /// <example>
    ///   <summary>Summarize aggregate reports.</summary>
    ///   <code>Get-ChildItem ./reports/*.xml | Test-DDDmarcAggregate</code>
    /// </example>
    /// <summary>Controls how DMARC aggregate records are summarized.</summary>
    public enum DmarcAggregateSummarizeBy {
        /// <summary>Summarize by RFC5322.From domain.</summary>
        Domain,
        /// <summary>Summarize by source IP address.</summary>
        Ip,
        /// <summary>Summarize by header_from field.</summary>
        HeaderFrom,
        /// <summary>Summarize by reporting organization/email (from report_metadata).</summary>
        Reporter,
        /// <summary>Summarize by origin ASN (enrichment).</summary>
        Asn,
        /// <summary>Summarize by country (enrichment).</summary>
        Country
    }

    /// <summary>
    /// Cmdlet to parse DMARC aggregate reports and summarize failures.
    /// </summary>
    [Cmdlet(VerbsDiagnostic.Test, "DDDmarcAggregate")]
    [Alias("Test-EmailDmarcAggregate", "Test-DmarcAggregate")]
    public sealed class CmdletTestDmarcAggregate : ExportableAsyncPSCmdlet {
        /// <para>Path to a report file, a directory, or a wildcard pattern (supports .xml|.gz|.zip).</para>
        [Parameter(Mandatory = true, Position = 0, ValueFromPipeline = true, ValueFromPipelineByPropertyName = true)]
        [ValidateNotNullOrEmpty]
        public string Path { get; set; } = string.Empty;

        /// <para>Maximum expanded report size in MiB. The default is 50; 0 means unlimited.</para>
        [Parameter]
        [ValidateRange(0, int.MaxValue)]
        public int MaxUncompressedMb { get; set; } = 50;

        /// <summary>Summarization mode: Domain (default), Ip, or HeaderFrom.</summary>
        [Parameter(Mandatory = false)]
        public DmarcAggregateSummarizeBy SummarizeBy { get; set; } = DmarcAggregateSummarizeBy.Domain;

        /// <summary>When set, attempts to de-duplicate reports using report-id + date range.</summary>
        [Parameter(Mandatory = false)]
        public SwitchParameter Deduplicate { get; set; }

        /// <summary>Emit JSON for the summary to the pipeline.</summary>
        [Parameter(Mandatory = false)]
        public SwitchParameter Json { get; set; }

        private readonly List<DmarcAggregateReport> _reports = new();
        private readonly HashSet<string> _seenReports = new(StringComparer.OrdinalIgnoreCase);

        /// <summary>Reads the reports. The summary covers every input, so it is written once all of them are read.</summary>
        protected override Task ProcessRecordAsync() {
            string path = FileSystemPathResolver.Resolve(this, Path);
            string[] files;
            try {
                files = ExpandPaths(path).ToArray();
            } catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) {
                WriteError(new ErrorRecord(ex, "ReportPathFailed", ErrorCategory.ReadError, path));
                return Task.CompletedTask;
            }
            if (files.Length == 0) {
                if (Directory.Exists(path) || path.IndexOf('*') >= 0 || path.IndexOf('?') >= 0) {
                    WriteWarning($"No DMARC aggregate reports (.xml, .gz, .zip) found in '{path}'.");
                } else {
                    WriteError(new ErrorRecord(new FileNotFoundException($"DMARC aggregate report not found: {path}", path),
                        "ReportNotFound", ErrorCategory.ObjectNotFound, path));
                }
                return Task.CompletedTask;
            }
            foreach (string file in files) {
                CancelToken.ThrowIfCancellationRequested();
                try {
                    var report = DmarcReportParser.Parse(file, null, (long)MaxUncompressedMb * 1024L * 1024L);
                    if (Deduplicate.IsPresent && !string.IsNullOrWhiteSpace(report.ReportId)
                        && !_seenReports.Add($"{report.ReportId}|{report.RangeBeginUtc?.UtcDateTime:o}|{report.RangeEndUtc?.UtcDateTime:o}|{report.ReporterOrgName}|{report.PolicyPublished?.Domain}")) {
                        continue;
                    }
                    _reports.Add(report);
                } catch (Exception ex) {
                    WriteWarning($"Failed to parse '{file}': {ex.Message}");
                }
            }
            return Task.CompletedTask;
        }

        /// <summary>Writes one summary over all reports.</summary>
        protected override async Task EndProcessingAsync() {
            if (_reports.Count > 0) {
                var records = _reports.SelectMany(static report => report.Records.Select(record => (Report: report, Record: record))).ToList();
                if (SummarizeBy is DmarcAggregateSummarizeBy.Asn or DmarcAggregateSummarizeBy.Country) {
                    await DmarcAggregateEnrichment.EnrichAsync(records.Select(static item => item.Record), CancelToken);
                }
                IReadOnlyList<object> rows = Summarize(records);
                if (Json.IsPresent) {
                    WriteObject(System.Text.Json.JsonSerializer.Serialize(rows, DomainDetective.Helpers.JsonOptions.Default));
                } else {
                    WriteObject(rows, true);
                }
                // A report is organized by domain, so each From domain has its own rows there.
                var views = records.Where(static item => !string.IsNullOrWhiteSpace(item.Record.HeaderFrom))
                    .GroupBy(static item => item.Record.HeaderFrom, StringComparer.OrdinalIgnoreCase)
                    .Select(group => new DmarcAggregateSummaryInfo(group.Key, SummarizeBy, group.ToList(), Summarize(group.ToList())))
                    .Cast<object>().ToArray();
                AddExport($"dmarc-aggregate-{SummarizeBy.ToString().ToLowerInvariant()}", "DMARC Aggregate Report", views, rows,
                    $"DMARC Aggregate Report - {SummarizeBy}");
            }
            await base.EndProcessingAsync();
        }

        private IReadOnlyList<object> Summarize(IReadOnlyList<(DmarcAggregateReport Report, DmarcAggregateRecord Record)> items) {
            var records = items.Select(static item => item.Record).ToList();
            return SummarizeBy switch {
                DmarcAggregateSummarizeBy.Ip => records.SummarizeFailuresByIp().OrderByDescending(static x => x.Count).Cast<object>().ToList(),
                DmarcAggregateSummarizeBy.HeaderFrom => records.SummarizeFailuresByHeaderFrom().OrderByDescending(static x => x.Count).Cast<object>().ToList(),
                DmarcAggregateSummarizeBy.Reporter => items.SummarizeFailuresByReporter().OrderByDescending(static x => x.Count).Cast<object>().ToList(),
                DmarcAggregateSummarizeBy.Asn => records.SummarizeFailuresByAsn().OrderByDescending(static x => x.Count).Cast<object>().ToList(),
                DmarcAggregateSummarizeBy.Country => records.SummarizeFailuresByCountry().OrderByDescending(static x => x.Count).Cast<object>().ToList(),
                _ => SummarizeByDomain(records).OrderByDescending(static x => x.TotalCount).Cast<object>().ToList()
            };
        }

        private static IEnumerable<string> ExpandPaths(string input) {
            var exts = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { ".xml", ".gz", ".gzip", ".zip" };
            if (Directory.Exists(input)) {
                return Directory.EnumerateFiles(input).Where(f => exts.Contains(System.IO.Path.GetExtension(f)));
            }
            if (input.IndexOf('*') >= 0 || input.IndexOf('?') >= 0) {
                var dir = System.IO.Path.GetDirectoryName(input);
                var pat = System.IO.Path.GetFileName(input);
                if (string.IsNullOrEmpty(dir)) dir = ".";
                var matches = Directory.EnumerateFiles(dir, pat);
                return matches.Where(f => exts.Contains(System.IO.Path.GetExtension(f)));
            }
            return File.Exists(input) ? new [] { input } : Array.Empty<string>();
        }

        private static IEnumerable<DmarcAggregateSummary> SummarizeByDomain(IEnumerable<DmarcAggregateRecord> records) {
            var table = new Dictionary<string, DmarcAggregateSummary>(StringComparer.OrdinalIgnoreCase);
            foreach (var r in records) {
                var domain = r.HeaderFrom;
                if (string.IsNullOrWhiteSpace(domain)) continue;
                if (!table.TryGetValue(domain, out var s)) {
                    s = new DmarcAggregateSummary { Domain = domain };
                    table.Add(domain, s);
                }
                s.TotalCount += r.Count;
                if (r.IsPass) s.PassCount += r.Count; else s.FailCount += r.Count;
            }
            return table.Values;
        }
    }

    /// <summary>Rows of one From domain, in the form reports read.</summary>
    internal sealed class DmarcAggregateSummaryInfo {
        internal DmarcAggregateSummaryInfo(string domain, DmarcAggregateSummarizeBy by,
            IReadOnlyList<(DmarcAggregateReport Report, DmarcAggregateRecord Record)> items, IReadOnlyList<object> rows) {
            Subject = domain;
            Reports = items.Select(static item => item.Report).Distinct().Count();
            Messages = items.Sum(static item => (long)item.Record.Count);
            FailedMessages = items.Where(static item => !item.Record.IsPass).Sum(static item => (long)item.Record.Count);
            Summary = $"{Messages} messages in {Reports} reports, {FailedMessages} failed DMARC";
            if (by != DmarcAggregateSummarizeBy.Domain) Failures = rows;
        }

        /// <summary>From domain.</summary>
        public string Subject { get; }

        /// <summary>Short result.</summary>
        public string Summary { get; }

        /// <summary>Number of reports that mention the domain.</summary>
        public int Reports { get; }

        /// <summary>Messages seen.</summary>
        public long Messages { get; }

        /// <summary>Messages that failed DMARC.</summary>
        public long FailedMessages { get; }

        /// <summary>Failures in the requested grouping.</summary>
        public IReadOnlyList<object> Failures { get; } = Array.Empty<object>();
    }

    /// <summary>Summarized DMARC aggregate statistics for a domain.</summary>
    /// <para>Part of the DomainDetective project.</para>
    public sealed class DmarcAggregateSummary {
        /// <summary>Domain name the statistics apply to.</summary>
        public string Domain { get; set; } = string.Empty;

        /// <summary>Total messages seen for the domain.</summary>
        public long TotalCount { get; set; }

        /// <summary>Messages passing DMARC evaluation.</summary>
        public long PassCount { get; set; }

        /// <summary>Messages failing DMARC evaluation.</summary>
        public long FailCount { get; set; }
    }
}
