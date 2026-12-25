using System;
using System.Collections.Generic;
using System.Net.Http;
using System.Threading;
using System.Threading.Tasks;

namespace DomainDetective;

/// <summary>
/// robots.txt handling for respectful resource discovery.
/// </summary>
public partial class WebStaticScanAnalysis
{
    private static readonly System.Collections.Concurrent.ConcurrentDictionary<string, RobotsRules?> _robotsCache = new System.Collections.Concurrent.ConcurrentDictionary<string, RobotsRules?>(System.StringComparer.OrdinalIgnoreCase);
    /// <summary>Provides robots rules functionality.</summary>
    public sealed class RobotsRules
    {
        private const int MaxRules = 50_000;
        private bool _incomplete;
        private readonly List<string> _allow = new();
        private readonly List<string> _disallow = new();
        /// <summary>Gets the sitemaps value.</summary>
        public List<string> Sitemaps { get; } = new List<string>();
        /// <summary>Adds allow.</summary>
        public void AddAllow(string raw) => Add(_allow, raw);
        /// <summary>Adds disallow.</summary>
        public void AddDisallow(string raw) => Add(_disallow, raw);

        /// <summary>
        /// Whether the rules allow a path. The longest matching rule wins, and Allow wins a tie (RFC 9309).
        /// With more rules than are kept nothing is allowed, because the missing ones may forbid it.
        /// </summary>
        public bool IsAllowed(string path) => string.IsNullOrEmpty(path) || !_incomplete && LongestMatch(_allow, path) >= LongestMatch(_disallow, path);

        private void Add(List<string> rules, string raw)
        {
            if (string.IsNullOrWhiteSpace(raw)) { return; }
            if (_allow.Count + _disallow.Count < MaxRules) {
                rules.Add(raw);
            } else {
                _incomplete = true;
            }
        }

        private static int LongestMatch(List<string> rules, string path)
        {
            int longest = 0;
            foreach (string rule in rules)
            {
                if (rule.Length > longest && Matches(rule, path)) { longest = rule.Length; }
            }
            return longest;
        }

        /// <summary>Matches the start of a path, or all of it when the rule ends in "$". A "*" stands for any text.</summary>
        private static bool Matches(string rule, string path)
        {
            bool wholePath = rule[rule.Length - 1] == '$';
            string[] parts = (wholePath ? rule.Substring(0, rule.Length - 1) : rule).Split('*');
            if (!path.StartsWith(parts[0], StringComparison.OrdinalIgnoreCase)) { return false; }
            int position = parts[0].Length;
            for (int index = 1; index < parts.Length; index++)
            {
                if (wholePath && index == parts.Length - 1)
                {
                    return path.Length - parts[index].Length >= position && path.EndsWith(parts[index], StringComparison.OrdinalIgnoreCase);
                }
                int found = path.IndexOf(parts[index], position, StringComparison.OrdinalIgnoreCase);
                if (found < 0) { return false; }
                position = found + parts[index].Length;
            }
            return !wholePath || position == path.Length;
        }
    }

    internal static RobotsRules ParseRobotsRules(string text)
    {
        var rules = new RobotsRules();
        if (string.IsNullOrWhiteSpace(text)) return rules;
        bool inGlobal = false;
        foreach (var raw in text.Split(new[] { "\r\n", "\n" }, StringSplitOptions.RemoveEmptyEntries))
        {
            var line = raw.Trim();
            if (line.StartsWith("#")) continue;
            if (line.StartsWith("User-agent:", StringComparison.OrdinalIgnoreCase))
            {
                var ua = line.Substring("User-agent:".Length).Trim();
                inGlobal = ua == "*";
                continue;
            }
            if (!inGlobal) continue;
            if (line.StartsWith("Disallow:", StringComparison.OrdinalIgnoreCase))
            {
                var path = line.Substring("Disallow:".Length).Trim();
                if (string.IsNullOrEmpty(path)) continue;
                rules.AddDisallow(path);
            }
            else if (line.StartsWith("Allow:", StringComparison.OrdinalIgnoreCase))
            {
                var path = line.Substring("Allow:".Length).Trim();
                if (string.IsNullOrEmpty(path)) continue;
                rules.AddAllow(path);
            }
            else if (line.StartsWith("Sitemap:", StringComparison.OrdinalIgnoreCase))
            {
                var url = line.Substring("Sitemap:".Length).Trim();
                if (!string.IsNullOrWhiteSpace(url)) rules.Sitemaps.Add(url);
            }
        }
        return rules;
    }

    private async Task<RobotsRules?> GetRobotsRulesAsync(Uri baseUri, HttpClient http, CancellationToken token)
    {
        try
        {
            // In-memory per-host cache for the duration of the process
            var host = baseUri.Host;
            if (_robotsCache.TryGetValue(host, out var cached)) return cached;

            var robotsUrl = new Uri(baseUri, "/robots.txt");
            using var resp = await http.GetAsync(robotsUrl, HttpCompletionOption.ResponseHeadersRead, token);
            if (!resp.IsSuccessStatusCode) return null;
            var text = await Helpers.BoundedHttpContentReader.ReadTextAsync(resp.Content, RobotsTxtAnalysis.MaxDownloadBytes, http.Timeout, token);
            if (string.IsNullOrWhiteSpace(text)) return null;
            var rules = ParseRobotsRules(text);
            _robotsCache[host] = rules;
            try {
                lock (_sync)
                {
                    foreach (var s in rules.Sitemaps)
                    {
                        if (!RobotsSitemaps.Contains(s)) RobotsSitemaps.Add(s);
                    }
                }
            } catch { }
            return rules;
        }
        catch { return null; }
    }
}
