using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Net;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace DomainDetective.IpIntelligence;

/// <summary>
/// An offline IP dataset loaded into memory: DB-IP Lite, IPinfo Lite or MaxMind GeoLite2 CSV. Lookups are a binary
/// search over sorted ranges, so millions of ranges answer in microseconds. Files ending in <c>.gz</c> are read
/// compressed. Datasets are not bundled; <see cref="IpDatasets"/> downloads them.
/// </summary>
public sealed class IpRangeDataset : IIpIntelligenceProvider {
    private readonly IpRangeTable<IpRangeValue> _table;

    private IpRangeDataset(string name, IpDataAttribution attribution, IpLocationBasis basis, IpRangeTable<IpRangeValue> table, string version) {
        Name = name;
        Attribution = attribution;
        LocationBasis = basis;
        _table = table;
        Version = version;
    }

    /// <inheritdoc />
    public string Name { get; }

    /// <inheritdoc />
    public IpDataAttribution Attribution { get; }

    /// <summary>Release of the data, for example "2026-12" for DB-IP, when known.</summary>
    public string Version { get; }

    /// <summary>Number of ranges held after adjacent ranges with the same value were joined.</summary>
    public int RangeCount => _table.Count;

    /// <summary>Number of IPv4 ranges held.</summary>
    public int IPv4RangeCount => _table.IPv4Count;

    /// <summary>Number of IPv6 ranges held.</summary>
    public int IPv6RangeCount => _table.IPv6Count;

    private IpLocationBasis LocationBasis { get; }

    /// <summary>Looks up <paramref name="address"/> synchronously.</summary>
    /// <param name="address">Address to look up.</param>
    /// <returns>The record for the most specific matching range, or null.</returns>
    public IpIntelligenceRecord? Lookup(IPAddress address) {
        if (address == null) {
            throw new ArgumentNullException(nameof(address));
        }
        IpRangeValue? value = _table.Find(IpNumber.From(address), out IpNumber first, out IpNumber last);
        if (value == null) {
            return null;
        }
        return new IpIntelligenceRecord {
            Source = Name,
            LocationBasis = value.CountryCode.Length == 0 ? IpLocationBasis.None : value.RegisteredCountry ? IpLocationBasis.Registration : LocationBasis,
            CountryCode = value.CountryCode,
            CountryName = value.CountryName.Length > 0 ? value.CountryName : CountryNames.Lookup(value.CountryCode),
            Region = value.Region,
            City = value.City,
            Asn = value.Asn,
            AsOrganization = value.AsOrganization,
            Network = IpNumber.FormatRange(first, last)
        };
    }

    /// <inheritdoc />
    public Task<IpIntelligenceRecord?> LookupAsync(IPAddress address, CancellationToken cancellationToken = default) =>
        Task.FromResult(Lookup(address));

    /// <summary>
    /// Loads a DB-IP Lite CSV file (<c>dbip-country-lite</c>, <c>dbip-city-lite</c> or <c>dbip-asn-lite</c>). The
    /// edition is recognised from the number of columns.
    /// </summary>
    /// <param name="path">Path to the <c>.csv</c> or <c>.csv.gz</c> file.</param>
    /// <param name="version">Release to report, for example "2026-12".</param>
    public static IpRangeDataset LoadDbIpLite(string path, string? version = null) {
        using TextReader reader = OpenText(path);
        return ReadDbIpLite(reader, version ?? string.Empty);
    }

    /// <summary>Loads the IPinfo Lite CSV file (<c>ipinfo_lite.csv.gz</c>), which has country and ASN columns.</summary>
    /// <param name="path">Path to the <c>.csv</c> or <c>.csv.gz</c> file.</param>
    /// <param name="version">Release to report.</param>
    public static IpRangeDataset LoadIpinfoLite(string path, string? version = null) {
        using TextReader reader = OpenText(path);
        return ReadIpinfoLite(reader, version ?? string.Empty);
    }

    /// <summary>
    /// Loads a MaxMind GeoLite2 CSV edition (Country, City or ASN) from a folder holding its
    /// <c>*-Blocks-IPv4.csv</c>, <c>*-Blocks-IPv6.csv</c> and, for Country and City, <c>*-Locations-en.csv</c> files.
    /// </summary>
    /// <param name="directory">Folder with the extracted CSV files.</param>
    /// <param name="version">Release to report, for example "20261128".</param>
    public static IpRangeDataset LoadGeoLite2(string directory, string? version = null) {
        if (string.IsNullOrWhiteSpace(directory)) {
            throw new ArgumentNullException(nameof(directory));
        }
        if (!Directory.Exists(directory)) {
            throw new DirectoryNotFoundException(directory);
        }
        string[] blocks = Directory.GetFiles(directory, "*-Blocks-IPv*.csv").OrderBy(static p => p, StringComparer.OrdinalIgnoreCase).ToArray();
        if (blocks.Length == 0) {
            throw new FormatException("No GeoLite2 *-Blocks-IPv4.csv or *-Blocks-IPv6.csv file was found in " + directory + ".");
        }
        string? locationsPath = Directory.GetFiles(directory, "*-Locations-en.csv").FirstOrDefault();
        TextReader? locations = locationsPath == null ? null : OpenText(locationsPath);
        var readers = new List<TextReader>();
        try {
            foreach (string block in blocks) {
                readers.Add(OpenText(block));
            }
            string edition = Path.GetFileName(blocks[0]);
            edition = edition.Substring(0, edition.IndexOf("-Blocks-", StringComparison.OrdinalIgnoreCase));
            return ReadGeoLite2(edition, readers, locations, version ?? string.Empty);
        } finally {
            locations?.Dispose();
            foreach (TextReader reader in readers) {
                reader.Dispose();
            }
        }
    }

    internal static IpRangeDataset ReadDbIpLite(TextReader reader, string version) {
        var builder = new IpRangeTableBuilder<IpRangeValue>();
        var strings = new StringPool();
        int columns = 0;
        string edition = "DB-IP Lite";
        var fields = new List<string>(8);
        string? line;
        while ((line = reader.ReadLine()) != null) {
            if (!Csv.Split(line, fields) || fields.Count < 3) {
                continue;
            }
            // The edition follows from the column count of the first usable row; a malformed row before it must not
            // decide it.
            int rowColumns = columns != 0 ? columns : fields.Count;
            // A row shorter than its edition needs (ASN and city rows need four fields) is skipped, not fatal.
            if (fields.Count < Math.Min(rowColumns, 4)) {
                continue;
            }
            if (!IpNumber.TryParse(fields[0], out IpNumber first) || !IpNumber.TryParse(fields[1], out IpNumber last)) {
                continue;
            }
            IpRangeValue value;
            if (rowColumns == 4) {
                int? asn = ParseAsn(fields[2]);
                if (asn == null) {
                    continue;
                }
                value = new IpRangeValue { Asn = asn, AsOrganization = strings.Get(fields[3]) };
            } else {
                string country = Country(fields[rowColumns == 3 ? 2 : 3]);
                if (country.Length == 0) {
                    continue;
                }
                value = rowColumns == 3
                    ? new IpRangeValue { CountryCode = strings.Get(country) }
                    : new IpRangeValue {
                        CountryCode = strings.Get(country),
                        Region = strings.Get(fields.Count > 4 ? fields[4] : string.Empty),
                        City = strings.Get(fields.Count > 5 ? fields[5] : string.Empty)
                    };
            }
            builder.Add(first, last, value);
            if (columns == 0) {
                columns = rowColumns;
                edition = columns switch {
                    3 => "DB-IP IP to Country Lite",
                    4 => "DB-IP IP to ASN Lite",
                    _ => "DB-IP IP to City Lite"
                };
            }
        }
        if (columns == 0) {
            throw new FormatException("The DB-IP file contained no usable rows.");
        }
        return new IpRangeDataset(edition, IpDataAttribution.DbIp, IpLocationBasis.Geolocation, builder.Build(), version);
    }

    internal static IpRangeDataset ReadIpinfoLite(TextReader reader, string version) {
        var fields = new List<string>(10);
        string? header = reader.ReadLine();
        if (header == null || !Csv.Split(header, fields)) {
            throw new FormatException("The IPinfo file has no header row.");
        }
        var columns = Columns(fields);
        int network = Column(columns, "network"), start = Column(columns, "start_ip"), end = Column(columns, "end_ip");
        int countryCode = Column(columns, "country_code"), country = Column(columns, "country");
        int asnColumn = Column(columns, "asn"), asName = Column(columns, "as_name");
        if (network < 0 && (start < 0 || end < 0)) {
            throw new FormatException("The IPinfo file has no network or start_ip/end_ip column.");
        }

        var builder = new IpRangeTableBuilder<IpRangeValue>();
        var strings = new StringPool();
        string? line;
        while ((line = reader.ReadLine()) != null) {
            if (!Csv.Split(line, fields)) {
                continue;
            }
            IpNumber first, last;
            if (network >= 0) {
                if (!IpNumber.TryParseCidr(Field(fields, network), out first, out last)) {
                    continue;
                }
            } else if (!IpNumber.TryParse(Field(fields, start), out first) || !IpNumber.TryParse(Field(fields, end), out last)) {
                continue;
            }
            var value = new IpRangeValue {
                CountryCode = strings.Get(Country(Field(fields, countryCode))),
                CountryName = strings.Get(Field(fields, country)),
                Asn = ParseAsn(Field(fields, asnColumn)),
                AsOrganization = strings.Get(Field(fields, asName))
            };
            if (value.CountryCode.Length == 0 && value.Asn == null) {
                continue;
            }
            builder.Add(first, last, value);
        }
        return new IpRangeDataset("IPinfo Lite", IpDataAttribution.Ipinfo, IpLocationBasis.Geolocation, builder.Build(), version);
    }

    internal static IpRangeDataset ReadGeoLite2(string edition, IEnumerable<TextReader> blocks, TextReader? locations, string version) {
        var strings = new StringPool();
        var places = new Dictionary<string, IpRangeValue>(StringComparer.Ordinal);
        var fields = new List<string>(16);
        if (locations != null) {
            string? header = locations.ReadLine();
            if (header != null && Csv.Split(header, fields)) {
                var columns = Columns(fields);
                int id = Column(columns, "geoname_id"), code = Column(columns, "country_iso_code"), name = Column(columns, "country_name");
                int region = Column(columns, "subdivision_1_name"), city = Column(columns, "city_name");
                string? line;
                while ((line = locations.ReadLine()) != null) {
                    if (!Csv.Split(line, fields) || Field(fields, id).Length == 0) {
                        continue;
                    }
                    places[Field(fields, id)] = new IpRangeValue {
                        CountryCode = strings.Get(Country(Field(fields, code))),
                        CountryName = strings.Get(Field(fields, name)),
                        Region = strings.Get(Field(fields, region)),
                        City = strings.Get(Field(fields, city))
                    };
                }
            }
        }

        var builder = new IpRangeTableBuilder<IpRangeValue>();
        var registeredPlaces = new Dictionary<string, IpRangeValue>(StringComparer.Ordinal);
        bool isAsn = false;
        foreach (TextReader reader in blocks) {
            string? header = reader.ReadLine();
            if (header == null || !Csv.Split(header, fields)) {
                continue;
            }
            var columns = Columns(fields);
            int network = Column(columns, "network");
            int geoname = Column(columns, "geoname_id"), registered = Column(columns, "registered_country_geoname_id");
            int asnColumn = Column(columns, "autonomous_system_number"), asOrg = Column(columns, "autonomous_system_organization");
            isAsn |= asnColumn >= 0;
            if (network < 0) {
                throw new FormatException("The GeoLite2 blocks file has no network column.");
            }
            string? line;
            while ((line = reader.ReadLine()) != null) {
                if (!Csv.Split(line, fields) || !IpNumber.TryParseCidr(Field(fields, network), out IpNumber first, out IpNumber last)) {
                    continue;
                }
                IpRangeValue? value;
                if (asnColumn >= 0) {
                    int? asn = ParseAsn(Field(fields, asnColumn));
                    if (asn == null) {
                        continue;
                    }
                    value = new IpRangeValue { Asn = asn, AsOrganization = strings.Get(Field(fields, asOrg)) };
                } else {
                    string id = Field(fields, geoname);
                    if (id.Length > 0) {
                        if (!places.TryGetValue(id, out value)) {
                            continue;
                        }
                    } else {
                        // No geolocation for the block: fall back to the holder's registered country, marked as such.
                        id = Field(fields, registered);
                        if (id.Length == 0 || !places.TryGetValue(id, out IpRangeValue? place)) {
                            continue;
                        }
                        if (!registeredPlaces.TryGetValue(id, out value)) {
                            value = new IpRangeValue { CountryCode = place.CountryCode, CountryName = place.CountryName, RegisteredCountry = true };
                            registeredPlaces[id] = value;
                        }
                    }
                }
                builder.Add(first, last, value);
            }
        }
        if (!isAsn && places.Count == 0) {
            throw new FormatException("The GeoLite2 " + edition + " locations file is missing or empty.");
        }
        return new IpRangeDataset("MaxMind " + edition, IpDataAttribution.MaxMind, IpLocationBasis.Geolocation, builder.Build(), version);
    }

    /// <summary>
    /// Reads the small "ip,country,region" CSV used by <see cref="GeoIpAnalysis"/>. The first column may hold an address,
    /// a CIDR prefix or a "first-last" range; the first line is a header.
    /// </summary>
    internal static IpRangeDataset ReadSimpleCsv(TextReader reader, string name) {
        var builder = new IpRangeTableBuilder<IpRangeValue>();
        var fields = new List<string>(4);
        reader.ReadLine();
        string? line;
        while ((line = reader.ReadLine()) != null) {
            if (!Csv.Split(line, fields) || fields.Count < 2) {
                continue;
            }
            string target = fields[0];
            IpNumber first, last;
            int dash = target.IndexOf('-');
            if (dash > 0) {
                if (!IpNumber.TryParse(target.Substring(0, dash), out first) || !IpNumber.TryParse(target.Substring(dash + 1), out last)) {
                    continue;
                }
            } else if (!IpNumber.TryParseCidr(target, out first, out last)) {
                continue;
            }
            // The region is the rest of the line, so an unquoted comma inside it stays part of the region.
            string region = fields.Count > 2 ? string.Join(",", fields.Skip(2)).Trim() : string.Empty;
            builder.Add(first, last, new IpRangeValue { CountryCode = fields[1].Trim(), Region = region });
        }
        return new IpRangeDataset(name, new IpDataAttribution(name, string.Empty, string.Empty, string.Empty), IpLocationBasis.Geolocation, builder.Build(), string.Empty);
    }

    internal static TextReader OpenText(string path) {
        if (string.IsNullOrWhiteSpace(path)) {
            throw new ArgumentNullException(nameof(path));
        }
        Stream stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read, 1 << 16);
        if (path.EndsWith(".gz", StringComparison.OrdinalIgnoreCase)) {
            stream = new GZipStream(stream, CompressionMode.Decompress);
        }
        return new StreamReader(stream, Encoding.UTF8, true, 1 << 16);
    }

    private static Dictionary<string, int> Columns(List<string> header) {
        var map = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        for (int i = 0; i < header.Count; i++) {
            string name = header[i].Trim().TrimStart('﻿');
            if (!map.ContainsKey(name)) {
                map[name] = i;
            }
        }
        return map;
    }

    private static int Column(Dictionary<string, int> columns, string name) => columns.TryGetValue(name, out int index) ? index : -1;

    private static string Field(List<string> fields, int index) => index >= 0 && index < fields.Count ? fields[index].Trim() : string.Empty;

    private static string Country(string code) {
        code = code.Trim();
        // DB-IP uses ZZ for unassigned or reserved space.
        return code.Length == 2 && !string.Equals(code, "ZZ", StringComparison.OrdinalIgnoreCase) ? code.ToUpperInvariant() : string.Empty;
    }

    private static int? ParseAsn(string text) {
        text = text.Trim();
        if (text.StartsWith("AS", StringComparison.OrdinalIgnoreCase)) {
            text = text.Substring(2);
        }
        return int.TryParse(text, NumberStyles.None, CultureInfo.InvariantCulture, out int asn) && asn > 0 ? asn : null;
    }

    private sealed class StringPool {
        private readonly Dictionary<string, string> _values = new(StringComparer.Ordinal);

        internal string Get(string value) {
            value = value.Trim();
            if (value.Length == 0) {
                return string.Empty;
            }
            if (_values.TryGetValue(value, out string? existing)) {
                return existing;
            }
            _values[value] = value;
            return value;
        }
    }
}

/// <summary>The values stored for a range. Equal values are stored once.</summary>
internal sealed class IpRangeValue : IEquatable<IpRangeValue> {
    internal string CountryCode { get; init; } = string.Empty;
    internal string CountryName { get; init; } = string.Empty;
    internal string Region { get; init; } = string.Empty;
    internal string City { get; init; } = string.Empty;
    internal int? Asn { get; init; }
    internal string AsOrganization { get; init; } = string.Empty;

    /// <summary>The country is the holder's registered country, not a geolocation of the range.</summary>
    internal bool RegisteredCountry { get; init; }

    public bool Equals(IpRangeValue? other) =>
        other != null && Asn == other.Asn && RegisteredCountry == other.RegisteredCountry &&
        string.Equals(CountryCode, other.CountryCode, StringComparison.Ordinal) &&
        string.Equals(CountryName, other.CountryName, StringComparison.Ordinal) &&
        string.Equals(Region, other.Region, StringComparison.Ordinal) &&
        string.Equals(City, other.City, StringComparison.Ordinal) &&
        string.Equals(AsOrganization, other.AsOrganization, StringComparison.Ordinal);

    public override bool Equals(object? obj) => Equals(obj as IpRangeValue);

    public override int GetHashCode() {
        unchecked {
            int hash = Asn ?? 0;
            hash = hash * 31 + CountryCode.GetHashCode();
            hash = hash * 31 + Region.GetHashCode();
            hash = hash * 31 + City.GetHashCode();
            hash = hash * 31 + AsOrganization.GetHashCode();
            return hash;
        }
    }
}

/// <summary>Minimal RFC 4180 field splitter: quoted fields, doubled quotes and commas inside quotes.</summary>
internal static class Csv {
    internal static bool Split(string line, List<string> fields) {
        fields.Clear();
        if (line.Length == 0 || line[0] == '#') {
            return false;
        }
        var current = new StringBuilder();
        bool quoted = false;
        for (int i = 0; i < line.Length; i++) {
            char c = line[i];
            if (quoted) {
                if (c == '"') {
                    if (i + 1 < line.Length && line[i + 1] == '"') {
                        current.Append('"');
                        i++;
                    } else {
                        quoted = false;
                    }
                } else {
                    current.Append(c);
                }
            } else if (c == '"') {
                quoted = true;
            } else if (c == ',') {
                fields.Add(current.ToString());
                current.Clear();
            } else {
                current.Append(c);
            }
        }
        fields.Add(current.ToString());
        return true;
    }
}

/// <summary>English country names from ISO codes, for datasets that publish codes only.</summary>
internal static class CountryNames {
    private static readonly System.Collections.Concurrent.ConcurrentDictionary<string, string> Cache = new(StringComparer.OrdinalIgnoreCase);

    internal static string Lookup(string code) {
        if (string.IsNullOrEmpty(code)) {
            return string.Empty;
        }
        return Cache.GetOrAdd(code, static c => {
            try {
                return new RegionInfo(c).EnglishName;
            } catch (ArgumentException) {
                return string.Empty;
            }
        });
    }
}
