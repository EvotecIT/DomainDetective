using System.Diagnostics.CodeAnalysis;
using System.Net;
using System.Text.Json;
using System.Threading;
using DnsClientX;
using DomainDetective.Helpers;
using DomainDetective.Network;
using DomainDetective.Reports.Console;

namespace DomainDetective.CLI;

/// <summary>Settings for <see cref="DnsBenchmarkCommand"/>.</summary>
internal sealed class DnsBenchmarkSettings {
    /// <summary>Servers to compare with the current one, separated by commas.</summary>
    public string? Servers { get; set; }

    /// <summary>Names to look up, separated by commas.</summary>
    public string Domains { get; set; } = "example.com,wikipedia.org,github.com,mozilla.org";

    /// <summary>Record types to look up, separated by commas.</summary>
    public string Types { get; set; } = "A";

    /// <summary>How often each question is asked.</summary>
    public int Attempts { get; set; } = 5;

    /// <summary>Questions in flight at the same time, over all servers.</summary>
    public int MaxParallelism { get; set; } = 4;

    /// <summary>Time a server has to answer.</summary>
    public int TimeoutMs { get; set; } = 2000;

    /// <summary>Ask the public servers over HTTPS.</summary>
    public bool Https { get; set; }

    /// <summary>Open a new connection for every question.</summary>
    public bool NewConnections { get; set; }

    /// <summary>Output JSON.</summary>
    public bool Json { get; set; }
}

/// <summary>Finds the fastest reliable DNS server.</summary>
internal sealed class DnsBenchmarkCommand {
    internal const string Current = "Current server";
    private const int MaxQuestions = 5000;

    // All of them answer plain DNS at the address and DNS over HTTPS at the endpoint.
    private static readonly (string Name, string Address, DnsEndpoint Https)[] Known = {
        ("Cloudflare", "1.1.1.1", DnsEndpoint.Cloudflare),
        ("Google", "8.8.8.8", DnsEndpoint.Google),
        ("Quad9", "9.9.9.9", DnsEndpoint.Quad9),
        ("OpenDNS", "208.67.222.222", DnsEndpoint.OpenDNS),
        ("AdGuard", "94.140.14.14", DnsEndpoint.AdGuard)
    };

    /// <summary>Runs the benchmark.</summary>
    [RequiresUnreferencedCode("Calls System.Text.Json.JsonSerializer.Serialize<TValue>(TValue, JsonSerializerOptions)")]
    [RequiresDynamicCode("Calls System.Text.Json.JsonSerializer.Serialize<TValue>(TValue, JsonSerializerOptions)")]
    public async Task<int> ExecuteAsync(DnsBenchmarkSettings settings, CancellationToken cancellationToken) {
        string[] domains = Split(settings.Domains).Select(CliHelpers.ToAscii).Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
        DnsRecordType[] types = Split(settings.Types).Select(static type => Enum.TryParse(type, ignoreCase: true, out DnsRecordType parsed) && Enum.IsDefined(parsed)
            ? parsed : throw new CliUsageException($"'{type}' is not a record type.")).Distinct().ToArray();
        if (domains.Length == 0 || types.Length == 0) {
            throw new CliUsageException("Name at least one domain and one record type.");
        }
        if (types.Contains(DnsRecordType.ANY)) {
            throw new CliUsageException("Servers may answer ANY with any record they like, which says nothing about them. Name the record types.");
        }
        if (settings.Attempts < 1 || settings.MaxParallelism is < 1 or > 32 || settings.TimeoutMs is < 100 or > 60000) {
            throw new CliUsageException("Use at least 1 attempt, 1 to 32 questions at the same time and a timeout of 100 to 60000 ms.");
        }
        List<ResolverExecutionTarget> targets = Targets(settings.Servers, settings.Https);
        // One more for each server, because the first question is not measured.
        long questions = targets.Count * ((long)domains.Length * types.Length * settings.Attempts + 1);
        if (questions > MaxQuestions) {
            throw new CliUsageException($"This asks {questions} questions. Public servers may block you after so many, so the limit is {MaxQuestions}.");
        }

        var options = new ResolverQueryRunOptions {
            TimeoutMs = settings.TimeoutMs, MaxRetries = 1,
            ConnectionMode = settings.NewConnections ? ResolverQueryConnectionMode.Cold : ResolverQueryConnectionMode.Warm
        };
        Task<ResolverQueryAttemptResult[]> RunAsync(string[] names, DnsRecordType[] records, int attempts, Action<int, int>? progress) =>
            ResolverBenchmarkRunner.RunAsync(targets, names, records, attempts, settings.MaxParallelism, options, progress, cancellationToken: cancellationToken);
        async Task<ResolverQueryAttemptResult[]> MeasureAsync(Action<int, int>? progress) {
            if (CliDataSources.DnsBenchmark is { } example) {
                return await example(targets, domains, types, settings.Attempts, progress, cancellationToken);
            }
            // The first questions of a program take longer, which would count against the first server.
            await RunAsync(domains.Take(1).ToArray(), types.Take(1).ToArray(), 1, null);
            return await RunAsync(domains, types, settings.Attempts, progress);
        }

        ResolverQueryAttemptResult[] attempts = settings.Json
            ? await MeasureAsync(null)
            : await CliOutput.RunWithStatusAsync($"Asking {targets.Count} DNS servers", status =>
                MeasureAsync((done, total) => {
                    // Without a terminal every update is a line of its own.
                    if (!Console.IsErrorRedirected || done * 4 / total != (done - 1) * 4 / total) {
                        status.Update($"Asking {targets.Count} DNS servers, {done} of {total} questions");
                    }
                }));
        cancellationToken.ThrowIfCancellationRequested();

        DnsBenchmarkSummary summary = DnsBenchmarkSummary.Create(attempts, Current);
        if (settings.Json) {
            Console.WriteLine(JsonSerializer.Serialize(summary, JsonOptions.Default));
        } else {
            Terminal.Write(DnsBenchmarkConsoleView.Build(summary));
        }
        return summary.Servers.Any(static server => server.Answered > 0) ? 0 : 1;
    }

    /// <summary>The current server of this computer, and the named or the well-known ones.</summary>
    internal static List<ResolverExecutionTarget> Targets(string? servers, bool https) {
        var targets = new List<ResolverExecutionTarget> { new() { DisplayName = Current, BuiltInEndpoint = DnsEndpoint.System } };
        string[] entries = Split(servers);
        foreach (string entry in entries.Length == 0 ? Known.Select(static known => known.Name) : entries) {
            // "Office=10.0.0.53" names a server. A web address can contain the same character later on.
            int separator = entry.IndexOf('=');
            string name = separator > 0 && entry.IndexOfAny(new[] { '@', '/', ':' }, 0, separator) < 0 ? entry.Substring(0, separator).Trim() : string.Empty;
            string address = name.Length == 0 ? entry : entry.Substring(separator + 1).Trim();
            var known = Known.FirstOrDefault(item => string.Equals(item.Name, address, StringComparison.OrdinalIgnoreCase));
            if (known.Name != null && https) {
                targets.Add(new ResolverExecutionTarget { DisplayName = name.Length == 0 ? known.Name : name, BuiltInEndpoint = known.Https });
                continue;
            }
            string endpoint = known.Address ?? address;
            if (IPAddress.TryParse(endpoint, out IPAddress? ip)) {
                endpoint = ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6 ? $"udp@[{ip}]:53" : $"udp@{ip}:53";
            }
            DnsResolverEndpoint[] parsed = EndpointParser.TryParseMany(new[] { endpoint }, out _);
            // A single word is more likely a misspelled name than a host.
            if (parsed.Length != 1 || endpoint.IndexOfAny(new[] { '.', ':' }) < 0) {
                throw new CliUsageException($"'{entry}' is not a DNS server. Use {string.Join(", ", Known.Select(static item => item.Name))}, an address, or a name and an address such as Office=10.0.0.53.");
            }
            targets.Add(new ResolverExecutionTarget { DisplayName = name.Length > 0 ? name : known.Name ?? address, ExplicitEndpoint = parsed[0] });
        }
        string? twice = targets.GroupBy(static target => target.DisplayName, StringComparer.OrdinalIgnoreCase).FirstOrDefault(static group => group.Count() > 1)?.Key;
        return twice == null ? targets : throw new CliUsageException($"The server '{twice}' is listed twice.");
    }

    private static string[] Split(string? values) => (values ?? string.Empty).Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
}
