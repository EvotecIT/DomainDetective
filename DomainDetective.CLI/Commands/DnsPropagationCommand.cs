using DnsClientX;
using DomainDetective;
using System.Diagnostics.CodeAnalysis;
using System.IO;
using System.Text.Json;
using System.Threading;
using DomainDetective.Helpers;

namespace DomainDetective.CLI;

/// <summary>
/// Settings for <see cref="DnsPropagationCommand"/>.
/// </summary>
internal sealed class DnsPropagationSettings {
    /// <summary>Domain to query.</summary>
    public string Domain { get; set; } = string.Empty;

    /// <summary>Record type to check.</summary>
    public DnsRecordType RecordType { get; set; } = DnsRecordType.A;

    /// <summary>Optional file containing DNS server definitions.</summary>
    public FileInfo? ServersFile { get; set; }

    /// <summary>Output JSON results.</summary>
    public bool Json { get; set; }

    /// <summary>Compare results across servers.</summary>
    public bool Compare { get; set; }

    /// <summary>Directory for storing snapshots.</summary>
    public DirectoryInfo? SnapshotPath { get; set; }

    /// <summary>Show differences to previous snapshot.</summary>
    public bool Diff { get; set; }

    /// <summary>Maximum number of concurrent queries.</summary>
    public int MaxParallelism { get; set; }

    /// <summary>Disable progress display.</summary>
    public bool NoProgress { get; set; }

    /// <summary>Include geolocation information.</summary>
    public bool Geo { get; set; }

    /// <summary>Verify that server IPs are announced by expected ASNs.</summary>
    public bool ValidateAsn { get; set; }
}

/// <summary>
/// Checks DNS propagation across multiple public servers.
/// </summary>
internal sealed class DnsPropagationCommand {
    /// <inheritdoc/>
    [RequiresUnreferencedCode("Calls System.Text.Json.JsonSerializer.Serialize<TValue>(TValue, JsonSerializerOptions)")]
    [RequiresDynamicCode("Calls System.Text.Json.JsonSerializer.Serialize<TValue>(TValue, JsonSerializerOptions)")]
    public async Task<int> ExecuteAsync(DnsPropagationSettings settings, CancellationToken cancellationToken) {
        if (string.IsNullOrWhiteSpace(settings.Domain)) {
            throw new CliUsageException("Name the domain to look up with --domain.");
        }
        var analysis = new DnsPropagationAnalysis { SnapshotDirectory = settings.SnapshotPath?.FullName };
        if (settings.ServersFile != null) {
            analysis.LoadServers(settings.ServersFile.FullName, clearExisting: true);
        } else {
            analysis.LoadBuiltinServers();
        }
        var servers = analysis.Servers;
        if (settings.ValidateAsn) {
            await analysis.ValidateServerAsnsAsync(new InternalLogger());
        }

        var domain = CliHelpers.ToAscii(settings.Domain);

        Task<List<DnsPropagationResult>> QueryAsync(IProgress<double>? progress) =>
            analysis.QueryAsync(domain, settings.RecordType, servers, cancellationToken, progress, settings.MaxParallelism, settings.Geo);
        List<DnsPropagationResult> results = settings.NoProgress || settings.Json
            ? await QueryAsync(null)
            : await CliOutput.RunWithStatusAsync($"Asking {servers.Count} DNS servers about {domain}", status =>
                QueryAsync(new Progress<double>(percent => status.Update($"Asking {servers.Count} DNS servers about {Markup.Escape(domain)}, {percent:0}% done"))));
        IEnumerable<string>? changes = null;
        if (settings.Diff && settings.SnapshotPath != null) {
            changes = analysis.GetSnapshotChanges(domain, settings.RecordType, results);
        }

        if (settings.SnapshotPath != null) {
            analysis.SaveSnapshot(domain, settings.RecordType, results);
        }

        if (settings.Compare) {
            var details = DnsPropagationAnalysis.GetComparisonDetails(results);
            if (settings.Json) {
                Console.WriteLine(JsonSerializer.Serialize(details, JsonOptions.Default));
            } else {
                foreach (var d in details) {
                    var country = d.Country?.ToName() ?? string.Empty;
                    var location = d.Location?.ToName() ?? string.Empty;
                    Console.WriteLine($"{d.Records}: {d.IPAddress} ({country}/{location})");
                }
            }
        } else {
            if (settings.Json) {
                Console.WriteLine(JsonSerializer.Serialize(results, JsonOptions.Default));
            } else {
                foreach (var r in results) {
                    var records = r.Records.Select(rec => {
                        if (settings.Geo && r.Geo != null && r.Geo.TryGetValue(rec, out var info)) {
                            return $"{rec} ({info.Country}/{info.Region})";
                        }
                        return rec;
                    });
                    Console.WriteLine($"{r.Server.IPAddress} {r.Success} {string.Join(',', records)}");
                }
            }
        }
        string[] changed = changes?.ToArray() ?? Array.Empty<string>();
        if (changed.Length > 0) {
            // With --json the results are the document on standard output, so the comparison goes beside it.
            TextWriter output = settings.Json ? Console.Error : Console.Out;
            output.WriteLine("Changes since last snapshot:");
            foreach (string line in changed) {
                output.WriteLine(line);
            }
        }
        return 0;
    }
}
