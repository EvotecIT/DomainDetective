using System;
using System.Threading.Tasks;

namespace DomainDetective.Example;

public static partial class Program
{
    /// <summary>
    /// Demonstrates checking a single domain using RDAP.
    /// </summary>
    public static async Task ExampleCheckDomainAvailability()
    {
        var search = new DomainAvailabilitySearch();
        var result = await search.CheckAsync("example.com");
        var state = !result.IsConclusive ? "unknown" : result.Available ? "available" : "taken";
        Console.WriteLine($"{result.Domain} is {state}");
    }
}
