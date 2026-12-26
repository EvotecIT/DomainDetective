namespace DomainDetective.Views;

/// <summary>States that DNS reported the checked domain as nonexistent, so its missing records are not findings about a real domain.</summary>
public sealed class DomainNotFoundInfo {
    /// <summary>Creates the statement for a domain.</summary>
    /// <param name="subject">Domain that DNS reported as nonexistent (NXDOMAIN).</param>
    public DomainNotFoundInfo(string subject) => Subject = subject;

    /// <summary>Domain that does not exist.</summary>
    public string Subject { get; }
}
