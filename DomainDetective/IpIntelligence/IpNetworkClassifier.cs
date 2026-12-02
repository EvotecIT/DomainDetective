using DomainDetective.Providers.Endpoint;
using DomainDetective.Providers.Hosting;
using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.Json;
using System.Threading;

namespace DomainDetective.IpIntelligence;

/// <summary>What kind of network an address belongs to.</summary>
public enum IpNetworkCategory {
    /// <summary>No signal decided the category.</summary>
    Unknown,
    /// <summary>A public cloud platform.</summary>
    Cloud,
    /// <summary>A content delivery network or edge proxy.</summary>
    Cdn,
    /// <summary>Server, VPS or colocation hosting.</summary>
    Hosting,
    /// <summary>Address space an organisation holds for its own use (provider-independent or directly assigned).</summary>
    Enterprise,
    /// <summary>An internet access provider: residential, business or mobile connectivity.</summary>
    Isp,
    /// <summary>A university, school or research network.</summary>
    Education
}

/// <summary>Signals about one address for <see cref="IpNetworkClassifier"/>. Any of them may be missing.</summary>
public sealed class IpNetworkClassificationInput {
    /// <summary>Match in a <see cref="HostingRangeCatalog"/>.</summary>
    public HostingAttribution? Hosting { get; set; }

    /// <summary>Announcing or registered autonomous system.</summary>
    public int? Asn { get; set; }

    /// <summary>Organisation operating the autonomous system.</summary>
    public string? AsOrganization { get; set; }

    /// <summary>Registered network name (RDAP <c>name</c>).</summary>
    public string? NetworkName { get; set; }

    /// <summary>Registry allocation type (RDAP <c>type</c>), for example <c>ASSIGNED PI</c>.</summary>
    public string? NetworkType { get; set; }

    /// <summary>Organisation holding the network.</summary>
    public string? Organization { get; set; }
}

/// <summary>The category of a network and the evidence that decided it.</summary>
public sealed class IpNetworkClassification {
    /// <summary>Category.</summary>
    public IpNetworkCategory Category { get; init; }

    /// <summary>Provider named by the hosting catalog, when it decided the category.</summary>
    public string Provider { get; init; } = string.Empty;

    /// <summary>High for a published provider range, Medium for a provider network or a name match, Low for weaker hints.</summary>
    public EndpointAttributionConfidence Confidence { get; init; }

    /// <summary>The signal that decided the category, for example <c>AS organisation "Example University" matched "univ*"</c>.</summary>
    public string Evidence { get; init; } = string.Empty;

    /// <summary>Category and provider, for example "Cloud (Amazon Web Services)".</summary>
    public override string ToString() => Provider.Length > 0 ? Category + " (" + Provider + ")" : Category.ToString();
}

/// <summary>
/// Classifies a network as cloud, CDN, hosting, enterprise, ISP or education. Checks run from strongest to weakest:
/// a published provider range, a provider autonomous system, words in the network holder and name, a registry type
/// that marks an end-user assignment, words in the AS organisation, then the remaining registry types. The words and
/// types come from rules data (<c>Data/ip_network_classification.json</c> by default), so they can be changed without code.
/// </summary>
public sealed class IpNetworkClassifier {
    private const string ResourceName = "DomainDetective.ip_network_classification.json";
    private static readonly Lazy<IpNetworkClassifier> Bundled = new(LoadBundled, LazyThreadSafetyMode.ExecutionAndPublication);

    private readonly List<(IpNetworkCategory Category, string[] Words)> _keywords;
    private readonly Dictionary<string, IpNetworkCategory> _types;

    private IpNetworkClassifier(List<(IpNetworkCategory, string[])> keywords, Dictionary<string, IpNetworkCategory> types) {
        _keywords = keywords;
        _types = types;
    }

    /// <summary>Classifier with the rules bundled with the library.</summary>
    public static IpNetworkClassifier Default => Bundled.Value;

    /// <summary>Loads rules from a JSON file in the bundled format.</summary>
    /// <param name="path">Path to the rules file.</param>
    public static IpNetworkClassifier LoadFile(string path) {
        if (string.IsNullOrWhiteSpace(path)) {
            throw new ArgumentNullException(nameof(path));
        }
        return Parse(File.ReadAllText(path));
    }

    /// <summary>
    /// Parses rules: <c>keywords</c> is an ordered list of <c>{ "category", "words" }</c>; <c>networkTypes</c> is a
    /// list of <c>{ "category", "types" }</c>.
    /// </summary>
    /// <param name="json">Rules JSON.</param>
    public static IpNetworkClassifier Parse(string json) {
        if (string.IsNullOrWhiteSpace(json)) {
            throw new ArgumentNullException(nameof(json));
        }
        using JsonDocument document = JsonDocument.Parse(json);
        var keywords = new List<(IpNetworkCategory, string[])>();
        var types = new Dictionary<string, IpNetworkCategory>(StringComparer.OrdinalIgnoreCase);
        if (document.RootElement.TryGetProperty("keywords", out JsonElement keywordRules)) {
            foreach (JsonElement rule in keywordRules.EnumerateArray()) {
                keywords.Add((ReadCategory(rule), ReadStrings(rule, "words").Select(static w => w.ToLowerInvariant()).ToArray()));
            }
        }
        if (document.RootElement.TryGetProperty("networkTypes", out JsonElement typeRules)) {
            foreach (JsonElement rule in typeRules.EnumerateArray()) {
                IpNetworkCategory category = ReadCategory(rule);
                foreach (string type in ReadStrings(rule, "types")) {
                    types[Normalize(type)] = category;
                }
            }
        }
        return new IpNetworkClassifier(keywords, types);
    }

    /// <summary>Classifies one address.</summary>
    /// <param name="input">Signals known about the address.</param>
    public IpNetworkClassification Classify(IpNetworkClassificationInput input) {
        if (input == null) {
            throw new ArgumentNullException(nameof(input));
        }

        // A catalog entry without a kind says who runs the range but not what kind of network it is, so the other
        // signals decide.
        IpNetworkCategory hostingCategory = input.Hosting?.Kind switch {
            HostingKind.Cloud => IpNetworkCategory.Cloud,
            HostingKind.Cdn => IpNetworkCategory.Cdn,
            HostingKind.Hosting => IpNetworkCategory.Hosting,
            _ => IpNetworkCategory.Unknown
        };
        if (input.Hosting != null && hostingCategory != IpNetworkCategory.Unknown) {
            IpNetworkCategory category = hostingCategory;
            bool range = input.Hosting.MatchKind == HostingMatchKind.PublishedRange;
            return new IpNetworkClassification {
                Category = category,
                Provider = input.Hosting.Provider,
                Confidence = input.Hosting.Confidence,
                Evidence = range
                    ? $"{input.Hosting.Provider} publishes {input.Hosting.MatchedBy}"
                    : $"{input.Hosting.MatchedBy} is a {input.Hosting.Provider} network"
            };
        }

        // The holder and name describe this block; the AS organisation may be an upstream that only announces it,
        // so a block the registry assigned to an end user is classified before the AS organisation is read.
        IpNetworkCategory? byType = null;
        if (!string.IsNullOrWhiteSpace(input.NetworkType) && _types.TryGetValue(Normalize(input.NetworkType!), out IpNetworkCategory typeCategory)) {
            byType = typeCategory;
        }
        IpNetworkClassification? result =
            MatchWords("Network holder", input.Organization, EndpointAttributionConfidence.Medium) ??
            MatchWords("Network name", input.NetworkName, EndpointAttributionConfidence.Low) ??
            (byType == IpNetworkCategory.Enterprise ? ByType(input.NetworkType!, byType.Value) : null) ??
            MatchWords("AS organisation", input.AsOrganization, EndpointAttributionConfidence.Medium) ??
            (byType.HasValue ? ByType(input.NetworkType!, byType.Value) : null);

        return result ?? new IpNetworkClassification { Category = IpNetworkCategory.Unknown, Confidence = EndpointAttributionConfidence.None };
    }

    private IpNetworkClassification? MatchWords(string field, string? value, EndpointAttributionConfidence confidence) {
        if (string.IsNullOrWhiteSpace(value)) {
            return null;
        }
        HashSet<string> words = Words(value!);
        foreach (var (category, keywords) in _keywords) {
            string? hit = keywords.FirstOrDefault(k => Matches(words, k));
            if (hit != null) {
                return new IpNetworkClassification {
                    Category = category,
                    Confidence = confidence,
                    Evidence = $"{field} \"{value!.Trim()}\" matched \"{hit}\""
                };
            }
        }
        return null;
    }

    private static IpNetworkClassification ByType(string type, IpNetworkCategory category) => new() {
        Category = category,
        Confidence = EndpointAttributionConfidence.Low,
        Evidence = $"Registry type {type.Trim()}"
    };

    private static bool Matches(HashSet<string> words, string keyword) {
        if (keyword.EndsWith("*", StringComparison.Ordinal)) {
            string prefix = keyword.Substring(0, keyword.Length - 1);
            return words.Any(w => w.StartsWith(prefix, StringComparison.Ordinal));
        }
        return words.Contains(keyword);
    }

    private static HashSet<string> Words(string text) {
        var words = new HashSet<string>(StringComparer.Ordinal);
        var current = new StringBuilder();
        foreach (char c in text.ToLowerInvariant()) {
            if (char.IsLetterOrDigit(c)) {
                current.Append(c);
            } else if (current.Length > 0) {
                words.Add(current.ToString());
                current.Clear();
            }
        }
        if (current.Length > 0) {
            words.Add(current.ToString());
        }
        return words;
    }

    private static string Normalize(string type) => string.Join(" ", type.Trim().Split(new[] { ' ', '\t' }, StringSplitOptions.RemoveEmptyEntries)).ToUpperInvariant();

    private static IpNetworkCategory ReadCategory(JsonElement rule) {
        string text = rule.TryGetProperty("category", out JsonElement value) ? value.GetString() ?? string.Empty : string.Empty;
        if (!Enum.TryParse(text, ignoreCase: true, out IpNetworkCategory category) || category == IpNetworkCategory.Unknown) {
            throw new FormatException($"'{text}' is not an IP network category.");
        }
        return category;
    }

    private static IEnumerable<string> ReadStrings(JsonElement rule, string property) {
        if (!rule.TryGetProperty(property, out JsonElement values) || values.ValueKind != JsonValueKind.Array) {
            yield break;
        }
        foreach (JsonElement value in values.EnumerateArray()) {
            string text = value.GetString()?.Trim() ?? string.Empty;
            if (text.Length > 0) {
                yield return text;
            }
        }
    }

    private static IpNetworkClassifier LoadBundled() {
        using Stream? resource = typeof(IpNetworkClassifier).Assembly.GetManifestResourceStream(ResourceName);
        if (resource == null) {
            return new IpNetworkClassifier(new List<(IpNetworkCategory, string[])>(), new Dictionary<string, IpNetworkCategory>());
        }
        using var reader = new StreamReader(resource, Encoding.UTF8);
        return Parse(reader.ReadToEnd());
    }
}
