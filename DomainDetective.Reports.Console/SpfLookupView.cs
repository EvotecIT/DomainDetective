using System;
using System.Collections.Generic;
using System.Linq;
using ConsoleMonster.Layout;
using ConsoleMonster.Styling;
using ConsoleMonster.Widgets;
using DomainDetective.Views;

namespace DomainDetective.Reports.Console;

/// <summary>Which SPF terms use up the ten DNS lookups a receiver allows.</summary>
internal static class SpfLookupView {
    private const int Limit = 10;

    /// <summary>One term that costs a lookup, with the terms of the record it brings in.</summary>
    internal sealed class Term {
        public Term(string label) => Label = label;

        public string Label { get; }

        public List<Term> Children { get; } = new();

        public int Lookups => 1 + Children.Sum(static c => c.Lookups);
    }

    /// <summary>The lookup bar and the tree behind it, or null when no SPF record was read.</summary>
    public static IWidget? Build(DomainAssessment domain) {
        SpfRecordInfo? spf = domain.Checks.SelectMany(static c => c.Sources).OfType<SpfRecordInfo>().FirstOrDefault(static s => s.SpfRecordExists);
        if (spf == null) {
            return null;
        }
        int total = spf.DnsLookupsCount;
        var used = new BarChart("spf-lookups") {
            Maximum = Limit, Role = total > Limit ? ThemeToken.Fail : total >= Limit - 2 ? ThemeToken.Warn : ThemeToken.Pass
        };
        used.Add("Used", total);
        List<Term>? terms = Terms(spf.Mechanisms, total);
        // The analysis stops counting at a loop or a broken include. Its total stands; a tree that disagrees would mislead.
        if (terms == null || terms.Count == 0 || terms.Sum(static t => t.Lookups) != total) {
            return used;
        }
        var tree = new Tree { CompactGuides = true };
        foreach (Term term in terms) {
            Add(tree.Root, term);
        }
        return new Rows(used, tree) { Gap = 1 };
    }

    private static void Add(TreeNode parent, Term term) {
        TreeNode node = parent.Add(term.Label, null, term.Children.Count == 0 ? null : AssessmentReportWording.Plural(term.Lookups, "lookup"));
        foreach (Term child in term.Children) {
            Add(node, child);
        }
    }

    /// <summary>Rebuilds the include tree from the flat list of terms and the path each was found on.</summary>
    /// <returns>The terms, or null once there are more than <paramref name="limit"/>, before a hostile record can grow the tree.</returns>
    internal static List<Term>? Terms(IReadOnlyList<SpfPartAnalysis> parts, int limit) {
        ILookup<string, SpfPartAnalysis> records = parts.ToLookup(static part => Key(part.Chain), StringComparer.OrdinalIgnoreCase);
        int left = limit;
        List<Term> terms = Terms(records, Array.Empty<string>(), ref left);
        return left < 0 ? null : terms;
    }

    private static string Key(IEnumerable<string> path) => string.Join("\n", path);

    private static List<Term> Terms(ILookup<string, SpfPartAnalysis> records, IReadOnlyList<string> path, ref int left) {
        List<SpfPartAnalysis> record = records[Key(path)].ToList();
        bool hasAll = record.Any(static p => p.Type == "all");
        var terms = new List<Term>();
        bool reachedAll = false;
        foreach (SpfPartAnalysis part in record) {
            reachedAll |= part.Type == "all";
            // Terms after "all" are never evaluated, and "redirect" only counts in a record without "all".
            bool counts = part.Type switch {
                "include" or "a" or "mx" or "ptr" or "exists" => !reachedAll,
                "redirect" => !hasAll,
                _ => false
            };
            if (!counts) {
                continue;
            }
            if (--left < 0) {
                break;
            }
            var term = new Term(part.Type == "include" ? part.Value : part.Value.Length == 0 ? part.Type : part.Type + ":" + part.Value);
            if (part.Type is "include" or "redirect" && part.Value.Length > 0 && !path.Contains(part.Value, StringComparer.OrdinalIgnoreCase)) {
                term.Children.AddRange(Terms(records, path.Concat(new[] { part.Value }).ToArray(), ref left));
            }
            terms.Add(term);
        }
        return terms;
    }
}
