using System;
using System.Management.Automation;
using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;
using DomainDetective.Reports;

namespace DomainDetective.PowerShell {
    /// <summary>
    /// Base cmdlet providing common -Export* parameters and helpers.
    /// </summary>
    public abstract class ExportableAsyncPSCmdlet : ParallelAsyncPSCmdlet {
        /// <summary>Desired export format(s). Accepts Html, Json, Word, Pdf, Excel, Markdown and MarkdownHtml.</summary>
        /// <para>Combine formats in one request, for example <c>-ExportFormat Word,Pdf,Html</c>. Word and PDF share the same paper report.</para>
        [Parameter(Mandatory = false)]
        [Alias("Report")]
        [ValidateSet("Html","Json","Word","Pdf","Excel","Markdown","MarkdownHtml", IgnoreCase = true)]
        public ReportFormat[]? ExportFormat { get; set; }

        /// <summary>Output file or folder for export, relative to the current location. Results for several domains share a named file; in a folder most commands write one file per domain.</summary>
        [Parameter(Mandatory = false)]
        public string? ExportPath { get; set; }

        /// <summary>Open export in browser when applicable.</summary>
        [Parameter(Mandatory = false)]
        [Alias("OpenReport")]
        public SwitchParameter OpenInBrowser { get; set; }

        /// <summary>Emit artifacts (scan.json, metrics.json, progress.jsonl).</summary>
        [Parameter(Mandatory = false)]
        [Alias("Artifacts")]
        public SwitchParameter ExportArtifacts { get; set; }

        /// <summary>Destination directory for artifacts when emitted.</summary>
        [Parameter(Mandatory = false)]
        [Alias("ArtifactsPath")]
        public string? ArtifactsDirectory { get; set; }

        /// <summary>Attempts to open the specified report file.</summary>
        /// <param name="path">Path to the report.</param>
        protected void TryOpenReport(string? path)
        {
            if (string.IsNullOrWhiteSpace(path)) return;
            try {
                var psi = new System.Diagnostics.ProcessStartInfo { FileName = path, UseShellExecute = true };
                System.Diagnostics.Process.Start(psi);
            } catch { }
        }

        /// <summary>Determines whether an export was requested.</summary>
        /// <returns><c>true</c> if export options were specified; otherwise, <c>false</c>.</returns>
        protected bool IsExportRequested()
            => (ExportFormat != null && ExportFormat.Length > 0)
               || !string.IsNullOrWhiteSpace(ExportPath)
               || OpenInBrowser.IsPresent;

        /// <summary>Returns requested formats or a single fallback format.</summary>
        protected IReadOnlyList<ReportFormat> GetRequestedFormatsOrDefault(ReportFormat fallback)
            => (ExportFormat != null && ExportFormat.Length > 0) ? ExportFormat : new[] { fallback };

        /// <summary>
        /// True when several subjects always share one Word, PDF, HTML, Excel or Markdown report. Otherwise each subject has
        /// its own, unless <see cref="ExportPath"/> names a file.
        /// </summary>
        protected virtual bool CombineReports => false;

        /// <summary>Collects a result for the requested export, which is written when the command ends.</summary>
        /// <param name="label">Subject of the result, used in file names and titles.</param>
        /// <param name="reportName">Name of the report, such as "MX Report".</param>
        /// <param name="views">Views to include in the report.</param>
        /// <param name="json">Data for JSON exports. By default the analysis behind the views.</param>
        /// <param name="title">Title used instead of the report name and label.</param>
        /// <param name="subject">Key of the result when one JSON file holds several. By default the label.</param>
        protected internal void AddExport(string label, string reportName, IReadOnlyList<object> views, object? json = null, string? title = null, string? subject = null) {
            // An empty result with its own data, such as no DMARC failures, is still a result.
            if (!IsExportRequested() || (views.Count == 0 && json == null)) {
                return;
            }
            object? data = null;
            if (GetRequestedFormatsOrDefault(ExportDefaults.Format).Contains(ReportFormat.Json)) {
                try {
                    // Written now because some commands reuse their analysis for the next input.
                    data = System.Text.Json.JsonSerializer.SerializeToElement(json ?? GetJsonData(views), DomainDetective.Helpers.JsonOptions.Default);
                } catch (Exception ex) when (ex is NotSupportedException or System.Text.Json.JsonException or InvalidOperationException) {
                    WriteExportError(new InvalidOperationException($"Json export failed: {ex.Message}", ex), label);
                }
            }
            lock (_exports) {
                _exports.Add(new PendingExport(label, reportName, views, data, title, subject ?? label));
            }
        }

        /// <summary>Collects a single result for the requested export.</summary>
        protected internal void AddExport(string label, string reportName, object view, object? json = null, string? title = null, string? subject = null)
            => AddExport(label, reportName, new[] { view }, json, title, subject);

        /// <summary>Writes the collected results.</summary>
        protected override Task EndProcessingAsync() {
            PendingExport[] exports;
            lock (_exports) {
                exports = _exports.ToArray();
                _exports.Clear();
            }
            if (exports.Length == 0) {
                return Task.CompletedTask;
            }

            string? path;
            string directory;
            try {
                path = string.IsNullOrWhiteSpace(ExportPath) ? null : ResolveFileSystemPath(ExportPath!);
                directory = path != null ? string.Empty
                    : ResolveFileSystemPath(string.IsNullOrWhiteSpace(ExportDefaults.OutputDirectory) ? "." : ExportDefaults.OutputDirectory);
            } catch (Exception ex) when (ex is not PipelineStoppedException) {
                WriteExportError(ex, ExportPath ?? ExportDefaults.OutputDirectory);
                return Task.CompletedTask;
            }

            var formats = GetRequestedFormatsOrDefault(ExportDefaults.Format).Distinct().ToArray();
            var documents = formats.Where(format => format != ReportFormat.Json).ToArray();
            bool oneFile = path != null && ReportPathHelper.IsFilePath(path);
            // The same subject can arrive twice through the pipeline and would otherwise overwrite its own file.
            var bySubject = exports.GroupBy(export => export.Label, StringComparer.OrdinalIgnoreCase).Select(group => group.ToArray()).ToArray();
            var together = new[] { exports };
            // Different subjects, such as a_b.example and a.b.example, can lead to the same file name.
            var usedNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var fileLabels = bySubject.ToDictionary(group => group[0].Label, group => {
                string label = group[0].Label;
                for (int number = 2; !usedNames.Add(ReportPathHelper.GetSafeFileName(label)); number++) {
                    label = $"{group[0].Label}_{number}";
                }
                return label;
            }, StringComparer.OrdinalIgnoreCase);
            string GetFileLabel(PendingExport[] group) => group.Length > 0 && group.All(export =>
                string.Equals(export.Label, group[0].Label, StringComparison.OrdinalIgnoreCase)) ? fileLabels[group[0].Label] : GetLabel(group);

            if (documents.Length > 0) {
                foreach (var group in oneFile || CombineReports ? together : bySubject) {
                    WriteDocuments(group, documents, formats, path, directory, GetFileLabel(group));
                }
            }
            if (formats.Contains(ReportFormat.Json)) {
                foreach (var group in oneFile ? together : bySubject) {
                    // Results that could not be converted were reported when they were collected.
                    WriteJson(group.Where(export => export.Json != null).ToArray(), formats, path, directory, GetFileLabel(group));
                }
            }
            return Task.CompletedTask;
        }

        private void WriteDocuments(PendingExport[] exports, ReportFormat[] documents, ReportFormat[] formats, string? path, string directory, string fileLabel) {
            string label = GetLabel(exports);
            string title = exports.Select(export => export.Title).Distinct().Count() == 1 && exports[0].Title != null
                ? exports[0].Title! : $"{exports[0].ReportName} — {label}";
            try {
                CompositionExportHelper.WriteReports(exports.SelectMany(export => export.Views).ToArray(), documents, path, fileLabel,
                    ReportScope.Normal, title, OpenInBrowser.IsPresent || ExportDefaults.OpenInBrowser, TryOpenReport, out _, CancelToken,
                    directory, formats);
            } catch (AggregateException ex) {
                foreach (Exception failure in ex.InnerExceptions) {
                    WriteExportError(failure, path ?? label);
                }
            } catch (Exception ex) when (ex is not OperationCanceledException && ex is not PipelineStoppedException) {
                WriteExportError(ex, path ?? label);
            }
        }

        private void WriteJson(PendingExport[] exports, ReportFormat[] formats, string? path, string directory, string fileLabel) {
            if (exports.Length == 0) {
                return;
            }
            CancelToken.ThrowIfCancellationRequested();
            try {
                // One subject keeps its own shape. Several are keyed by subject because the data alone doesn't always name it.
                var bySubject = exports.GroupBy(export => export.Subject, StringComparer.OrdinalIgnoreCase)
                    .ToDictionary(group => group.Key, group => Unwrap(group.Select(export => export.Json!).ToArray()));
                object data = bySubject.Count == 1 ? bySubject.Values.First() : bySubject;
                string output = ReportPathHelper.ResolveOutputPathForFormat(path, directory, fileLabel, ReportFormat.Json, formats);
                System.IO.File.WriteAllText(output, System.Text.Json.JsonSerializer.Serialize(data, DomainDetective.Helpers.JsonOptions.Default));
                WriteVerbose($"JSON saved: {output}");
                if (OpenInBrowser.IsPresent || ExportDefaults.OpenInBrowser) {
                    TryOpenReport(output);
                }
            } catch (Exception ex) when (ex is not OperationCanceledException && ex is not PipelineStoppedException) {
                WriteExportError(new InvalidOperationException($"Json export failed: {ex.Message}", ex), path ?? fileLabel);
            }
        }

        /// <summary>Reports a failed export as an error, so <c>-ErrorAction Stop</c> and <c>$?</c> see it.</summary>
        protected void WriteExportError(Exception exception, object? target)
            => WriteError(new ErrorRecord(exception, "ExportFailed", ErrorCategory.WriteError, target));

        /// <summary>Resolves a path against the current PowerShell location, which can differ from the process directory.</summary>
        protected string ResolveFileSystemPath(string path) {
            string root = System.IO.Path.IsPathRooted(path) ? System.IO.Path.GetPathRoot(path) ?? string.Empty : string.Empty;
            if (root.Length >= (System.IO.Path.DirectorySeparatorChar == '\\' ? 3 : 1)) {
                return path;
            }
            string resolved = GetUnresolvedProviderPathFromPSPath(path);
            // A trailing separator marks a directory.
            bool isDirectory = path.EndsWith("/", StringComparison.Ordinal) || path.EndsWith("\\", StringComparison.Ordinal);
            return isDirectory ? resolved.TrimEnd('/', '\\') + System.IO.Path.DirectorySeparatorChar : resolved;
        }

        private static string GetLabel(PendingExport[] exports) {
            string[] labels = exports.Select(export => export.Label).Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
            return labels.Length switch {
                1 => labels[0],
                2 => $"{labels[0]}+{labels[1]}",
                _ => $"{labels[0]}+{labels[1]}(+{labels.Length - 2})"
            };
        }

        private static object GetJsonData(IReadOnlyList<object> views)
            => Unwrap(views.Select(view => view.GetType().GetProperty("Raw")?.GetValue(view) ?? view).ToArray());

        private static object Unwrap(object[] values) => values.Length == 1 ? values[0] : values;

        private readonly List<PendingExport> _exports = new();

        private sealed class PendingExport {
            internal PendingExport(string label, string reportName, IReadOnlyList<object> views, object? json, string? title, string subject) {
                Label = label;
                ReportName = reportName;
                Views = views;
                Json = json;
                Title = title;
                Subject = subject;
            }

            internal string Label { get; }
            internal string ReportName { get; }
            internal IReadOnlyList<object> Views { get; }
            internal object? Json { get; }
            internal string? Title { get; }
            internal string Subject { get; }
        }
    }
}
