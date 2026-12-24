using System.Threading.Tasks;

namespace DomainDetective.CLI;

/// <summary>
/// Settings for <see cref="SuggestDomainCommand"/>.
/// </summary>
internal sealed class SuggestDomainSettings
{
    /// <summary>Domain to check.</summary>
    public string Domain { get; set; } = string.Empty;
}

/// <summary>
/// Suggests available domains using alternative TLDs.
/// </summary>
internal sealed class SuggestDomainCommand
{
    /// <inheritdoc />
    public async Task<int> ExecuteAsync(SuggestDomainSettings settings, CancellationToken cancellationToken)
    {
        var search = new DomainAvailabilitySearch();
        await foreach (var result in search.CheckTldAlternativesAsync(settings.Domain, cancellationToken))
        {
            if (result.Available)
            {
                CliOutput.Line(result.Domain);
            }
            else if (!result.IsConclusive)
            {
                CliOutput.Warning($"{result.Domain} could not be checked: {result.InconclusiveReason}");
            }
        }

        return 0;
    }
}
