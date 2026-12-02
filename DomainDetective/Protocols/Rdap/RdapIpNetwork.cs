namespace DomainDetective
{
using System;
using System.Collections.Generic;
using System.Text.Json.Serialization;

/// <summary>
/// Represents an IP network object in RDAP.
/// </summary>
public sealed class RdapIpNetwork
{
    private string? _cidr;

    /// <summary>Registry handle of the network, for example <c>NET-192-0-2-0-1</c>.</summary>
    [JsonPropertyName("handle")]
    public string? Handle { get; set; }

    /// <summary>Starting IP address.</summary>
    [JsonPropertyName("startAddress")]
    public string? StartAddress { get; set; }

    /// <summary>Ending IP address.</summary>
    [JsonPropertyName("endAddress")]
    public string? EndAddress { get; set; }

    /// <summary><c>v4</c> or <c>v6</c>.</summary>
    [JsonPropertyName("ipVersion")]
    public string? IpVersion { get; set; }

    /// <summary>
    /// Registry allocation type, for example <c>DIRECT ALLOCATION</c> or <c>REASSIGNED</c> (ARIN),
    /// <c>ALLOCATED PA</c> or <c>ASSIGNED PI</c> (RIPE NCC).
    /// </summary>
    [JsonPropertyName("type")]
    public string? Type { get; set; }

    /// <summary>Handle of the enclosing network, when the registry publishes one.</summary>
    [JsonPropertyName("parentHandle")]
    public string? ParentHandle { get; set; }

    /// <summary>CIDR notation for the network.</summary>
    [JsonPropertyName("cidr")]
    public string? Cidr {
        get {
            if (!string.IsNullOrEmpty(_cidr)) return _cidr;
            if (Cidr0Cidrs != null && Cidr0Cidrs.Length > 0) {
                var parts = new List<string>();
                foreach (var c in Cidr0Cidrs) {
                    if (!string.IsNullOrEmpty(c.V4Prefix) && c.Length.HasValue) parts.Add($"{c.V4Prefix}/{c.Length.Value}");
                    else if (!string.IsNullOrEmpty(c.V6Prefix) && c.Length.HasValue) parts.Add($"{c.V6Prefix}/{c.Length.Value}");
                }
                return parts.Count > 0 ? string.Join(", ", parts) : null;
            }
            return null;
        }
        set { _cidr = value; }
    }

    /// <summary>ARIN/extension style list of CIDR entries.</summary>
    [JsonPropertyName("cidr0_cidrs")]
    public RdapCidr0[]? Cidr0Cidrs { get; set; }

    /// <summary>Country code when provided by RDAP service.</summary>
    [JsonPropertyName("country")]
    public string? Country { get; set; }

    /// <summary>Display name when provided.</summary>
    [JsonPropertyName("name")]
    public string? Name { get; set; }

    /// <summary>Entities associated with this IP network (may include ASN orgs).</summary>
    [JsonPropertyName("entities")]
    public RdapEntity[]? Entities { get; set; }

    /// <summary>Registration, last-changed and other events.</summary>
    [JsonPropertyName("events")]
    public List<RdapEvent> Events { get; set; } = new();

    /// <summary>When the registry recorded the network, from the <c>registration</c> event.</summary>
    [JsonIgnore]
    public DateTimeOffset? Registered => RdapEvent.FindDate(Events, RdapEventAction.Registration);

    /// <summary>When the registration last changed, from the <c>last changed</c> event.</summary>
    [JsonIgnore]
    public DateTimeOffset? LastChanged => RdapEvent.FindDate(Events, RdapEventAction.LastChanged);

    /// <summary>The organisation or person holding the network (the <c>registrant</c> entity).</summary>
    [JsonIgnore]
    public RdapEntity? Registrant => RdapEntity.FindByRole(Entities, "registrant");

    /// <summary>Contact for abuse reports, from the <c>abuse</c> entity at any nesting level.</summary>
    [JsonIgnore]
    public RdapContact? AbuseContact => RdapEntity.FindByRole(Entities, "abuse")?.Contact;
}

/// <summary>
/// RDAP extension structure for CIDR notation entries.
/// See: https://www.arin.net/resources/registry/whois/rdap/ (cidr0)
/// </summary>
public sealed class RdapCidr0 {
    /// <summary>Gets or sets the v4 prefix value.</summary>
    [JsonPropertyName("v4prefix")]
    public string? V4Prefix { get; set; }
    /// <summary>Gets or sets the v6 prefix value.</summary>
    [JsonPropertyName("v6prefix")]
    public string? V6Prefix { get; set; }
    /// <summary>Gets or sets the length value.</summary>
    [JsonPropertyName("length")]
    public int? Length { get; set; }
}
}
