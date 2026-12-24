using System;
using System.Collections.Generic;
using System.Diagnostics.CodeAnalysis;
using System.Linq;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using DomainDetective.Helpers;

namespace DomainDetective.CLI;

/// <summary>
/// Settings for <see cref="SearchDomainCommand"/>.
/// </summary>
internal sealed class SearchDomainSettings
{
    /// <summary>Keywords used to generate domains.</summary>
    public string[] Keywords { get; set; } = Array.Empty<string>();

    /// <summary>Optional prefix list.</summary>
    public string[] Prefixes { get; set; } = Array.Empty<string>();

    /// <summary>Optional suffix list.</summary>
    public string[] Suffixes { get; set; } = Array.Empty<string>();

    /// <summary>TLDs to use.</summary>
    public string[] Tlds { get; set; } = new[] { "com" };

    /// <summary>TLD preset name.</summary>
    public string? Preset { get; set; }

    /// <summary>Output format: text, json, json-stream, json-array.</summary>
    public string Output { get; set; } = "text";

    /// <summary>Minimum length for the domain label.</summary>
    public int MinLength { get; set; }

    /// <summary>Maximum length for the domain label.</summary>
    public int MaxLength { get; set; } = int.MaxValue;

    /// <summary>Number of concurrent RDAP requests.</summary>
    public int Concurrency { get; set; } = 10;
}

/// <summary>
/// Searches domain availability using RDAP.
/// </summary>
internal sealed class SearchDomainCommand
{
    /// <inheritdoc />
    [RequiresUnreferencedCode("Calls System.Text.Json.JsonSerializer.Serialize")]
    [RequiresDynamicCode("Calls System.Text.Json.JsonSerializer.Serialize")]
    public async Task<int> ExecuteAsync(SearchDomainSettings settings, CancellationToken cancellationToken)
    {
        if (settings.Keywords.Length == 0)
        {
            CliOutput.Error("No keywords provided.");
            return ExitCode.Usage;
        }

        var search = new DomainAvailabilitySearch
        {
            Prefixes = settings.Prefixes,
            Suffixes = settings.Suffixes,
            Tlds = settings.Tlds,
            MinLength = settings.MinLength,
            MaxLength = settings.MaxLength,
            Concurrency = settings.Concurrency
        };

        if (!string.IsNullOrWhiteSpace(settings.Preset))
        {
            search.TldPreset = settings.Preset;
        }

        var results = search.SearchAsync(settings.Keywords, cancellationToken);

        switch (settings.Output.ToLowerInvariant())
        {
            case "json":
            {
                var list = new List<DomainAvailabilityResult>();
                await foreach (var r in results)
                {
                    list.Add(r);
                }
                var json = JsonSerializer.Serialize(list, DomainDetective.Helpers.JsonOptions.Default);
                Console.WriteLine(json);
                break;
            }
            case "json-stream":
            {
                await foreach (var r in results)
                {
                    Console.WriteLine(JsonSerializer.Serialize(r, DomainDetective.Helpers.JsonOptions.Default));
                }
                break;
            }
            case "json-array":
            {
                var list = new List<DomainAvailabilityResult>();
                await foreach (var r in results)
                {
                    list.Add(r);
                }
                Console.WriteLine(JsonSerializer.Serialize(list, DomainDetective.Helpers.JsonOptions.Default));
                break;
            }
            default:
            {
                await foreach (var r in results)
                {
                    var (token, state) = r switch
                    {
                        { IsConclusive: false } => ("warn", "unknown"),
                        { Available: true } => ("pass", "available"),
                        _ => ("muted", "taken")
                    };
                    var reason = r.InconclusiveReason == null ? string.Empty : $" ({r.InconclusiveReason})";
                    Terminal.WriteMarkupLine($"[{token}]{Markup.Escape($"{r.Domain} - {state}{reason}")}[/]");
                }
                break;
            }
        }

        return 0;
    }
}
