using System.Linq;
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
        RobotsFile file = RobotsTxtParser.Parse(text);
        rules.Sitemaps.AddRange(file.Sitemaps.Where(static url => !string.IsNullOrWhiteSpace(url)));
        // One group may name several agents, and several groups may name "*" (RFC 9309 section 2.2.1).
        foreach (var directive in file.Groups.Where(static group => group.UserAgents.Contains("*")).SelectMany(static group => group.Directives))
        {
            if (string.IsNullOrEmpty(directive.Value)) continue;
            if (directive.Type == RobotsDirectiveType.Disallow) rules.AddDisallow(directive.Value);
            else if (directive.Type == RobotsDirectiveType.Allow) rules.AddAllow(directive.Value);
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
