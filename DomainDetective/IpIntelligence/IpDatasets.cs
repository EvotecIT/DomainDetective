using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.IO.Compression;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;

namespace DomainDetective.IpIntelligence;

/// <summary>Downloadable offline IP datasets.</summary>
public enum IpDatasetKind {
    /// <summary>DB-IP IP to Country Lite (CC BY 4.0, monthly, no account).</summary>
    DbIpLiteCountry,
    /// <summary>DB-IP IP to City Lite (CC BY 4.0, monthly, no account). Includes the country.</summary>
    DbIpLiteCity,
    /// <summary>DB-IP IP to ASN Lite (CC BY 4.0, monthly, no account).</summary>
    DbIpLiteAsn,
    /// <summary>IPinfo Lite, country and ASN (CC BY-SA 4.0, needs an IPinfo token).</summary>
    IpinfoLite,
    /// <summary>MaxMind GeoLite2 Country CSV (needs a MaxMind account ID and licence key).</summary>
    GeoLite2Country,
    /// <summary>MaxMind GeoLite2 City CSV (needs a MaxMind account ID and licence key).</summary>
    GeoLite2City,
    /// <summary>MaxMind GeoLite2 ASN CSV (needs a MaxMind account ID and licence key).</summary>
    GeoLite2Asn
}

/// <summary>Credentials and settings for <see cref="IpDatasets.UpdateAsync"/>.</summary>
public sealed class IpDatasetUpdateOptions {
    /// <summary>HTTP client for downloads. Defaults to <see cref="SharedHttpClient.Instance"/>.</summary>
    public HttpClient? HttpClient { get; set; }

    /// <summary>IPinfo access token, required for <see cref="IpDatasetKind.IpinfoLite"/>.</summary>
    public string? IpinfoToken { get; set; }

    /// <summary>MaxMind account ID, required for the GeoLite2 datasets.</summary>
    public string? MaxMindAccountId { get; set; }

    /// <summary>MaxMind licence key, required for the GeoLite2 datasets.</summary>
    public string? MaxMindLicenseKey { get; set; }

    /// <summary>Download even when the folder already holds the current DB-IP release.</summary>
    public bool Force { get; set; }
}

/// <summary>What a dataset update did. Written beside the dataset as <c>&lt;name&gt;.manifest.json</c>.</summary>
public sealed class IpDatasetManifest {
    /// <summary>Dataset kind.</summary>
    public IpDatasetKind Kind { get; set; }

    /// <summary>Release, for example "2026-12" (DB-IP), "20261128" (MaxMind) or the download date (IPinfo).</summary>
    public string Version { get; set; } = string.Empty;

    /// <summary>Download URL without credentials.</summary>
    public string SourceUrl { get; set; } = string.Empty;

    /// <summary>When the file was downloaded.</summary>
    public DateTimeOffset RetrievedUtc { get; set; }

    /// <summary>SHA-256 of the downloaded file, lower-case hex.</summary>
    public string Sha256 { get; set; } = string.Empty;

    /// <summary>Ranges loaded when the download was checked.</summary>
    public int RangeCount { get; set; }
}

/// <summary>Result of <see cref="IpDatasets.UpdateAsync"/>.</summary>
public sealed class IpDatasetUpdateResult {
    /// <summary>True when a new file was downloaded and swapped in; false when the current release was already present.</summary>
    public bool Updated { get; init; }

    /// <summary>Path of the dataset file or folder.</summary>
    public string Path { get; init; } = string.Empty;

    /// <summary>Manifest of the dataset now in place.</summary>
    public IpDatasetManifest Manifest { get; init; } = new();

    /// <summary>The dataset loaded while the download was checked, ready to use; null when nothing was downloaded.</summary>
    public IpRangeDataset? Dataset { get; init; }
}

/// <summary>
/// Downloads, checks and loads offline IP datasets in a folder the caller chooses. An update downloads to a temporary
/// name, loads the result to prove it parses and only then replaces the previous copy, so a failed or partial download
/// never replaces a working dataset. Datasets are not bundled with the library because of their size and licences.
/// </summary>
public static class IpDatasets {
    /// <summary>File or folder name used for <paramref name="kind"/> inside the dataset folder.</summary>
    /// <param name="kind">Dataset kind.</param>
    public static string FileName(IpDatasetKind kind) => kind switch {
        IpDatasetKind.DbIpLiteCountry => "dbip-country-lite.csv.gz",
        IpDatasetKind.DbIpLiteCity => "dbip-city-lite.csv.gz",
        IpDatasetKind.DbIpLiteAsn => "dbip-asn-lite.csv.gz",
        IpDatasetKind.IpinfoLite => "ipinfo_lite.csv.gz",
        IpDatasetKind.GeoLite2Country => "GeoLite2-Country-CSV",
        IpDatasetKind.GeoLite2City => "GeoLite2-City-CSV",
        IpDatasetKind.GeoLite2Asn => "GeoLite2-ASN-CSV",
        _ => throw new ArgumentOutOfRangeException(nameof(kind))
    };

    /// <summary>Reads the manifest of a dataset in <paramref name="folder"/>, or null when there is none.</summary>
    /// <param name="kind">Dataset kind.</param>
    /// <param name="folder">Dataset folder.</param>
    public static IpDatasetManifest? ReadManifest(IpDatasetKind kind, string folder) {
        string path = ManifestPath(kind, folder);
        if (!File.Exists(path)) {
            return null;
        }
        try {
            return JsonSerializer.Deserialize<IpDatasetManifest>(File.ReadAllText(path));
        } catch (JsonException) {
            return null;
        }
    }

    /// <summary>True when <paramref name="folder"/> holds the dataset.</summary>
    /// <param name="kind">Dataset kind.</param>
    /// <param name="folder">Dataset folder.</param>
    public static bool Exists(IpDatasetKind kind, string folder) {
        string path = Path.Combine(folder, FileName(kind));
        return IsDirectory(kind) ? Directory.Exists(path) : File.Exists(path);
    }

    /// <summary>Loads a dataset previously downloaded into <paramref name="folder"/>.</summary>
    /// <param name="kind">Dataset kind.</param>
    /// <param name="folder">Dataset folder.</param>
    public static IpRangeDataset Load(IpDatasetKind kind, string folder) {
        if (string.IsNullOrWhiteSpace(folder)) {
            throw new ArgumentNullException(nameof(folder));
        }
        return LoadFrom(kind, Path.Combine(folder, FileName(kind)), ReadManifest(kind, folder)?.Version);
    }

    /// <summary>
    /// Downloads the current release of <paramref name="kind"/> into <paramref name="folder"/>, checks that it loads and
    /// swaps it in. DB-IP releases are monthly; a release the folder already holds is not downloaded again unless
    /// <see cref="IpDatasetUpdateOptions.Force"/> is set. IPinfo and MaxMind files are downloaded on every call,
    /// so schedule those to match the provider's update cadence.
    /// </summary>
    /// <param name="kind">Dataset kind.</param>
    /// <param name="folder">Dataset folder; created when missing.</param>
    /// <param name="options">Credentials and settings.</param>
    /// <param name="cancellationToken">Cancellation token.</param>
    public static async Task<IpDatasetUpdateResult> UpdateAsync(IpDatasetKind kind, string folder, IpDatasetUpdateOptions? options = null, CancellationToken cancellationToken = default) {
        if (string.IsNullOrWhiteSpace(folder)) {
            throw new ArgumentNullException(nameof(folder));
        }
        options ??= new IpDatasetUpdateOptions();
        List<Source> sources = Sources(kind, options, DateTimeOffset.UtcNow);
        Directory.CreateDirectory(folder);
        HttpClient client = options.HttpClient ?? SharedHttpClient.Instance;
        string target = Path.Combine(folder, FileName(kind));
        IpDatasetManifest? current = ReadManifest(kind, folder);
        // DB-IP names each monthly release, so a release the folder already holds is never downloaded twice.
        string? present = !options.Force && IsDbIp(kind) && current != null && Exists(kind, folder) ? current.Version : null;

        // The staging name keeps the file extension, which tells the loader the file is gzip-compressed.
        string staging = Path.Combine(folder, "." + Guid.NewGuid().ToString("N") + "." + FileName(kind));
        string download = staging + ".download";
        try {
            Source? source = await DownloadAsync(client, sources, download, present, cancellationToken).ConfigureAwait(false);
            if (source == null) {
                return new IpDatasetUpdateResult { Updated = false, Path = target, Manifest = current! };
            }
            string sha256 = HashFile(download);
            string version = source.Version;
            if (IsDirectory(kind)) {
                version = ExtractGeoLite2(download, staging) is { Length: > 0 } fromArchive ? fromArchive : version;
            } else {
                File.Move(download, staging);
            }

            IpRangeDataset dataset = LoadFrom(kind, staging, version);
            if (dataset.RangeCount == 0) {
                throw new InvalidDataException($"The downloaded {kind} dataset contains no ranges.");
            }

            Swap(staging, target, IsDirectory(kind));
            var manifest = new IpDatasetManifest {
                Kind = kind,
                Version = version,
                SourceUrl = source.DisplayUrl,
                RetrievedUtc = DateTimeOffset.UtcNow,
                Sha256 = sha256,
                RangeCount = dataset.RangeCount
            };
            WriteAllTextAtomic(ManifestPath(kind, folder), JsonSerializer.Serialize(manifest, new JsonSerializerOptions { WriteIndented = true }));
            return new IpDatasetUpdateResult { Updated = true, Path = target, Manifest = manifest, Dataset = dataset };
        } finally {
            TryDelete(download);
            TryDelete(staging);
        }
    }

    internal static IpRangeDataset LoadFrom(IpDatasetKind kind, string path, string? version) => kind switch {
        IpDatasetKind.DbIpLiteCountry or IpDatasetKind.DbIpLiteCity or IpDatasetKind.DbIpLiteAsn => IpRangeDataset.LoadDbIpLite(path, version),
        IpDatasetKind.IpinfoLite => IpRangeDataset.LoadIpinfoLite(path, version),
        _ => IpRangeDataset.LoadGeoLite2(path, version)
    };

    private sealed class Source {
        internal string Url = string.Empty;
        internal string DisplayUrl = string.Empty;
        internal string Version = string.Empty;
        internal AuthenticationHeaderValue? Authorization;
    }

    private static bool IsDbIp(IpDatasetKind kind) => kind is IpDatasetKind.DbIpLiteCountry or IpDatasetKind.DbIpLiteCity or IpDatasetKind.DbIpLiteAsn;

    private static bool IsDirectory(IpDatasetKind kind) => kind is IpDatasetKind.GeoLite2Country or IpDatasetKind.GeoLite2City or IpDatasetKind.GeoLite2Asn;

    private static string ManifestPath(IpDatasetKind kind, string folder) => Path.Combine(folder, FileName(kind) + ".manifest.json");

    private static List<Source> Sources(IpDatasetKind kind, IpDatasetUpdateOptions options, DateTimeOffset now) {
        var list = new List<Source>();
        if (IsDbIp(kind)) {
            string edition = kind == IpDatasetKind.DbIpLiteCountry ? "country" : kind == IpDatasetKind.DbIpLiteCity ? "city" : "asn";
            // A new month's file appears during the first days of the month, so fall back to last month's.
            foreach (DateTimeOffset month in new[] { now, now.AddMonths(-1) }) {
                string version = month.ToString("yyyy-MM", CultureInfo.InvariantCulture);
                string url = $"https://download.db-ip.com/free/dbip-{edition}-lite-{version}.csv.gz";
                list.Add(new Source { Url = url, DisplayUrl = url, Version = version });
            }
            return list;
        }
        if (kind == IpDatasetKind.IpinfoLite) {
            if (string.IsNullOrWhiteSpace(options.IpinfoToken)) {
                throw new ArgumentException("IPinfo Lite needs an IPinfo token.", nameof(options));
            }
            const string url = "https://ipinfo.io/data/ipinfo_lite.csv.gz";
            list.Add(new Source { Url = url + "?token=" + Uri.EscapeDataString(options.IpinfoToken!.Trim()), DisplayUrl = url, Version = now.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture) });
            return list;
        }
        if (string.IsNullOrWhiteSpace(options.MaxMindAccountId) || string.IsNullOrWhiteSpace(options.MaxMindLicenseKey)) {
            throw new ArgumentException("GeoLite2 downloads need a MaxMind account ID and licence key.", nameof(options));
        }
        string editionId = FileName(kind);
        string maxMindUrl = $"https://download.maxmind.com/geoip/databases/{editionId}/download?suffix=zip";
        string credentials = Convert.ToBase64String(Encoding.UTF8.GetBytes(options.MaxMindAccountId!.Trim() + ":" + options.MaxMindLicenseKey!.Trim()));
        list.Add(new Source { Url = maxMindUrl, DisplayUrl = maxMindUrl, Version = now.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture), Authorization = new AuthenticationHeaderValue("Basic", credentials) });
        return list;
    }

    /// <summary>Downloads the first source that exists; returns null when that source is the release already present.</summary>
    private static async Task<Source?> DownloadAsync(HttpClient client, List<Source> sources, string path, string? present, CancellationToken cancellationToken) {
        for (int i = 0; i < sources.Count; i++) {
            Source source = sources[i];
            if (present != null && string.Equals(source.Version, present, StringComparison.Ordinal)) {
                return null;
            }
            using var request = new HttpRequestMessage(HttpMethod.Get, source.Url);
            if (source.Authorization != null) {
                request.Headers.Authorization = source.Authorization;
            }
            using HttpResponseMessage response = await client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, cancellationToken).ConfigureAwait(false);
            if (response.StatusCode == HttpStatusCode.NotFound && i < sources.Count - 1) {
                continue;
            }
            if (!response.IsSuccessStatusCode) {
                throw new HttpRequestException($"Downloading {source.DisplayUrl} failed with {(int)response.StatusCode} {response.ReasonPhrase}.");
            }
            using Stream body = await response.Content.ReadAsStreamAsync().ConfigureAwait(false);
            using (var file = new FileStream(path, FileMode.Create, FileAccess.Write, FileShare.None, 1 << 16)) {
                await body.CopyToAsync(file, 1 << 16, cancellationToken).ConfigureAwait(false);
            }
            return source;
        }
        throw new HttpRequestException("No download source answered.");
    }

    /// <summary>Extracts the CSV files of a GeoLite2 archive into <paramref name="directory"/>; returns the release date in the archive.</summary>
    private static string ExtractGeoLite2(string archive, string directory) {
        Directory.CreateDirectory(directory);
        string version = string.Empty;
        string root = Path.GetFullPath(directory);
        using ZipArchive zip = ZipFile.OpenRead(archive);
        foreach (ZipArchiveEntry entry in zip.Entries) {
            string name = Path.GetFileName(entry.FullName);
            if (!name.EndsWith(".csv", StringComparison.OrdinalIgnoreCase)) {
                continue;
            }
            if (!name.Contains("-Blocks-") && !name.EndsWith("-Locations-en.csv", StringComparison.OrdinalIgnoreCase)) {
                continue;
            }
            string destination = Path.GetFullPath(Path.Combine(root, name));
            if (!destination.StartsWith(root, StringComparison.OrdinalIgnoreCase)) {
                continue;
            }
            entry.ExtractToFile(destination, overwrite: true);
            // Entries sit in a folder such as "GeoLite2-City-CSV_20261128/".
            int underscore = entry.FullName.IndexOf('_');
            int slash = entry.FullName.IndexOf('/');
            if (version.Length == 0 && underscore > 0 && slash > underscore) {
                version = entry.FullName.Substring(underscore + 1, slash - underscore - 1);
            }
        }
        return version;
    }

    /// <summary>Moves <paramref name="staging"/> over <paramref name="target"/>, keeping the old copy until the move succeeds.</summary>
    internal static void Swap(string staging, string target, bool directory) {
        if (!directory) {
            if (File.Exists(target)) {
                File.Replace(staging, target, null);
            } else {
                File.Move(staging, target);
            }
            return;
        }
        string? previous = null;
        if (Directory.Exists(target)) {
            previous = target + ".previous-" + Guid.NewGuid().ToString("N");
            Directory.Move(target, previous);
        }
        try {
            Directory.Move(staging, target);
        } catch {
            if (previous != null) {
                Directory.Move(previous, target);
            }
            throw;
        }
        if (previous != null) {
            TryDelete(previous);
        }
    }

    internal static void WriteAllTextAtomic(string path, string text) {
        string temp = path + "." + Guid.NewGuid().ToString("N") + ".tmp";
        File.WriteAllText(temp, text, new UTF8Encoding(false));
        Swap(temp, path, directory: false);
    }

    private static string HashFile(string path) {
        using SHA256 sha = SHA256.Create();
        using FileStream stream = File.OpenRead(path);
        byte[] hash = sha.ComputeHash(stream);
        var builder = new StringBuilder(hash.Length * 2);
        foreach (byte b in hash) {
            builder.Append(b.ToString("x2", CultureInfo.InvariantCulture));
        }
        return builder.ToString();
    }

    private static void TryDelete(string path) {
        try {
            if (File.Exists(path)) {
                File.Delete(path);
            }
            else if (Directory.Exists(path)) {
                Directory.Delete(path, recursive: true);
            }
        } catch (IOException) {
        } catch (UnauthorizedAccessException) {
        }
    }
}
