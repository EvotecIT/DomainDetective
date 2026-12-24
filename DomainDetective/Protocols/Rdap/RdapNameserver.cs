namespace DomainDetective
{
using System.Collections.Generic;
using System.Text.Json.Serialization;

/// <summary>
/// Represents an RDAP nameserver object.
/// </summary>
public sealed class RdapNameserver
{
    // A registry may send null instead of leaving a list out.
    private List<RdapDomainStatus> _status = new();
    private List<RdapEvent> _events = new();

    /// <summary>LDH name of the nameserver.</summary>
    [JsonPropertyName("ldhName")]
    public string? LdhName { get; set; }

    /// <summary>Registry handle of the nameserver.</summary>
    [JsonPropertyName("handle")]
    public string? Handle { get; set; }

    /// <summary>Addresses registered for the nameserver.</summary>
    [JsonPropertyName("ipAddresses")]
    public RdapNameserverAddresses? IpAddresses { get; set; }

    /// <summary>Status values of the nameserver.</summary>
    [JsonPropertyName("status")]
    public List<RdapDomainStatus> Status
    {
        get => _status;
        set => _status = value ?? new List<RdapDomainStatus>();
    }

    /// <summary>Events recorded for the nameserver.</summary>
    [JsonPropertyName("events")]
    public List<RdapEvent> Events
    {
        get => _events;
        set => _events = value ?? new List<RdapEvent>();
    }
}

/// <summary>IPv4 and IPv6 addresses of an RDAP nameserver.</summary>
public sealed class RdapNameserverAddresses
{
    /// <summary>IPv4 addresses.</summary>
    [JsonPropertyName("v4")]
    public List<string> V4 { get; set; } = new();

    /// <summary>IPv6 addresses.</summary>
    [JsonPropertyName("v6")]
    public List<string> V6 { get; set; } = new();
}
}
