using System.Globalization;
using System.Runtime.CompilerServices;
using System.Text.Json;
using System.Text.RegularExpressions;
using DnsClientX;
using DomainDetective;
using DomainDetective.CLI;
using DomainDetective.Reports;
using DomainDetective.Views;

namespace TerminalFrames;

/// <summary>The invented domain every capture is about: its DNS zone, registration, certificates and earlier result.</summary>
internal static partial class ExampleData {
    /// <summary>Checks that DNS alone can answer, so a run needs no network.</summary>
    private static readonly HealthCheckType[] SavedChecks = {
        HealthCheckType.MX, HealthCheckType.SPF, HealthCheckType.DKIM, HealthCheckType.DMARC, HealthCheckType.TLSRPT, HealthCheckType.CAA, HealthCheckType.SOA
    };

    /// <summary>Makes the CLI answer from the example data instead of the network.</summary>
    internal static void Use(string folder, TimeSpan delay) {
        Dictionary<string, DnsAnswer[]> zone = ReadZone(Path.Combine(folder, "zone.json"));
        void Register(RdapAnalysis analysis) => SetRegistration(analysis, _ => File.ReadAllTextAsync(Path.Combine(folder, "registration.json")));
        CliDataSources.HealthCheck = health => {
            Answer(health, zone, delay);
            Register(health.RdapAnalysis);
        };
        CliDataSources.Registration = Register;
        CliDataSources.DnsBenchmark = (targets, names, types, attempts, progress, token) => MeasureAsync(Path.Combine(folder, "dns-servers.json"), delay, targets, names, types, attempts, progress, token);
    }

    /// <summary>Writes the files the commands read into a folder, with every date set relative to today.</summary>
    internal static async Task PrepareAsync(string inputs, string folder) {
        Directory.CreateDirectory(folder);
        foreach (string file in new[] { "zone.json", "zone-last-week.json", "registration.json", "baseline.json", "dns-servers.json" }) {
            File.WriteAllText(Path.Combine(folder, file), Dated(File.ReadAllText(Path.Combine(inputs, file))));
        }

        var snapshot = JsonSerializer.Deserialize<CertificateInventorySnapshot>(Dated(File.ReadAllText(Path.Combine(inputs, "certificates.json"))),
            new JsonSerializerOptions(JsonSerializerDefaults.Web))!;
        foreach (CertificateInventoryEntry entry in snapshot.Entries) {
            entry.DaysToExpire = entry.NotAfterUtc is { } end ? (int)Math.Floor((end - snapshot.CapturedAtUtc).TotalDays) : 0;
        }
        using (var monitor = new CertificateMonitor { CacheDirectory = Path.Combine(folder, "certificates") }) {
            if (monitor.SaveInventorySnapshot(snapshot).Length == 0) {
                throw new InvalidOperationException("The example certificate inventory could not be saved.");
            }
        }

        await SaveResultAsync(folder, "zone-last-week.json", "last-week.json", DateTimeOffset.UtcNow.AddDays(-7)).ConfigureAwait(false);
        await SaveResultAsync(folder, "zone.json", "today.json", DateTimeOffset.UtcNow).ConfigureAwait(false);
    }

    /// <summary>Saves what <c>report --save-result</c> saves, for the checks DNS alone can answer.</summary>
    private static async Task SaveResultAsync(string folder, string zone, string result, DateTimeOffset time) {
        using var health = new DomainHealthCheck { Progress = false, Verbose = false };
        Answer(health, ReadZone(Path.Combine(folder, zone)), TimeSpan.Zero);
        await health.Verify("contoso.example", SavedChecks).ConfigureAwait(false);
        DomainAssessmentReport report = DomainAssessmentBuilder.Build(Converters.ConvertChecks(health), new DomainAssessmentOptions { GeneratedAtUtc = time });
        await File.WriteAllTextAsync(Path.Combine(folder, result), DomainAssessmentJson.Serialize(report)).ConfigureAwait(false);
    }

    /// <summary>Gives resolvers and the domain's own name servers the same answers, so a check that compares them has both.</summary>
    private static void Answer(DomainHealthCheck health, Dictionary<string, DnsAnswer[]> zone, TimeSpan delay) {
        health.DnsConfiguration.QueryDnsResponseOverride = async (name, type, token) => {
            await Task.Delay(delay, token).ConfigureAwait(false);
            return Respond(zone, name, type);
        };
        Authoritative(health.MXAnalysis) = (_, name, type, _) => Task.FromResult<DnsResponse?>(Respond(zone, name, type));
    }

    /// <summary>Gives every server of a benchmark the answer times from the example data.</summary>
    private static async Task<ResolverBenchmarkReport> MeasureAsync(string file, TimeSpan delay, IReadOnlyList<ResolverExecutionTarget> targets, string[] names, DnsRecordType[] types,
        int attempts, Action<int, int>? progress, CancellationToken token) {
        using JsonDocument json = JsonDocument.Parse(await File.ReadAllTextAsync(file, token).ConfigureAwait(false));
        var results = new List<ResolverQueryAttemptResult>();
        int total = targets.Count * names.Length * types.Length * attempts;
        foreach (ResolverExecutionTarget target in targets) {
            JsonElement server = json.RootElement.GetProperty(target.DisplayName);
            double[] times = server.GetProperty("times").EnumerateArray().Select(static time => time.GetDouble()).ToArray();
            int index = 0;
            foreach ((string name, DnsRecordType type) in names.SelectMany(name => types.SelectMany(type => Enumerable.Repeat((name, type), attempts)))) {
                double time = times[index++ % times.Length];
                await Task.Delay(delay, token).ConfigureAwait(false);
                results.Add(new ResolverQueryAttemptResult {
                    Target = target.DisplayName, CandidateId = target.CandidateId, Name = name, RecordType = type,
                    Resolver = server.GetProperty("address").GetString()!, Elapsed = TimeSpan.FromMilliseconds(time),
                    Response = new DnsResponse { Status = time > 0 ? DnsResponseCode.NoError : DnsResponseCode.ServerFailure }
                });
                progress?.Invoke(results.Count, total);
            }
        }
        return ResolverBenchmarkReportBuilder.Build(results, names, types, attempts, 1, 2000, new ResolverBenchmarkPolicy());
    }

    private static DnsResponse Respond(Dictionary<string, DnsAnswer[]> zone, string name, DnsRecordType type) => new() {
        Status = DnsResponseCode.NoError, IsAuthoritativeAnswer = true, IsRecursionAvailable = true,
        Questions = new[] { new DnsQuestion { Name = name, OriginalName = name, Type = type } },
        Answers = Find(zone, name, type),
        Authorities = zone.Where(item => item.Key.EndsWith(" SOA", StringComparison.Ordinal) && $".{name.TrimEnd('.')}".EndsWith($".{item.Key[..^4]}", StringComparison.OrdinalIgnoreCase))
            .SelectMany(static item => item.Value).ToArray(),
        Additional = Array.Empty<DnsAnswer>()
    };

    internal static Dictionary<string, DnsAnswer[]> ReadZone(string path) {
        var zone = new Dictionary<string, DnsAnswer[]>(StringComparer.OrdinalIgnoreCase);
        using JsonDocument json = JsonDocument.Parse(File.ReadAllText(path));
        foreach (JsonProperty name in json.RootElement.EnumerateObject()) {
            foreach (JsonProperty type in name.Value.EnumerateObject()) {
                zone[Key(name.Name, type.Name)] = type.Value.EnumerateArray().Select(value => new DnsAnswer {
                    Name = name.Name, Type = Enum.Parse<DnsRecordType>(type.Name), TTL = 3600, DataRaw = value.GetString()!
                }).ToArray();
            }
        }
        return zone;
    }

    internal static DnsAnswer[] Find(Dictionary<string, DnsAnswer[]> zone, string name, DnsRecordType type) =>
        zone.TryGetValue(Key(name, type.ToString()), out DnsAnswer[]? answers) ? answers : Array.Empty<DnsAnswer>();

    private static string Key(string name, string type) => $"{name.TrimEnd('.')} {type}";

    /// <summary>Replaces <c>{today+30d}</c> with that date, so "days left" is the same on every recording.</summary>
    internal static string Dated(string text) => DateToken().Replace(text, static match =>
        // Half a day of slack keeps whole-day counts from changing while a recording runs.
        DateTimeOffset.UtcNow.AddDays(double.Parse(match.Groups[1].Value, CultureInfo.InvariantCulture)).AddHours(12).ToString("yyyy-MM-ddTHH:mm:ssZ", CultureInfo.InvariantCulture));

    [GeneratedRegex(@"\{today([+-]\d+)d\}")]
    private static partial Regex DateToken();

    // The library's own test seams, reached from here so the library needs no change for the website.
    [UnsafeAccessor(UnsafeAccessorKind.Field, Name = "_queryAuthoritative")]
    private static extern ref Func<string, string, DnsRecordType, CancellationToken, Task<DnsResponse?>> Authoritative(MXAnalysis analysis);

    [UnsafeAccessor(UnsafeAccessorKind.Method, Name = "set_QueryOverride")]
    private static extern void SetRegistration(RdapAnalysis analysis, Func<string, Task<string>>? query);
}
