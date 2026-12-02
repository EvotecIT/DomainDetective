namespace DomainDetective
{
using System;
using System.Collections.Generic;
using System.Text.Json.Serialization;

/// <summary>
/// Represents an autonomous system number object in RDAP.
/// </summary>
public sealed class RdapAutnum
{
    /// <summary>Autonomous system handle.</summary>
    [JsonPropertyName("handle")]
    public string? Handle { get; set; }

    /// <summary>Starting ASN.</summary>
    [JsonPropertyName("startAutnum")]
    public int? Start { get; set; }

    /// <summary>Ending ASN.</summary>
    [JsonPropertyName("endAutnum")]
    public int? End { get; set; }

    /// <summary>Autonomous system name.</summary>
    [JsonPropertyName("name")]
    public string? Name { get; set; }

    /// <summary>Registry type, when published.</summary>
    [JsonPropertyName("type")]
    public string? Type { get; set; }

    /// <summary>Country code registered for the autonomous system.</summary>
    [JsonPropertyName("country")]
    public string? Country { get; set; }

    /// <summary>Holder, contacts and other entities.</summary>
    [JsonPropertyName("entities")]
    public List<RdapEntity> Entities { get; set; } = new();

    /// <summary>Registration, last-changed and other events.</summary>
    [JsonPropertyName("events")]
    public List<RdapEvent> Events { get; set; } = new();

    /// <summary>When the registry recorded the autonomous system.</summary>
    [JsonIgnore]
    public DateTimeOffset? Registered => RdapEvent.FindDate(Events, RdapEventAction.Registration);

    /// <summary>When the registration last changed.</summary>
    [JsonIgnore]
    public DateTimeOffset? LastChanged => RdapEvent.FindDate(Events, RdapEventAction.LastChanged);

    /// <summary>The organisation holding the autonomous system (the <c>registrant</c> entity).</summary>
    [JsonIgnore]
    public RdapEntity? Registrant => RdapEntity.FindByRole(Entities, "registrant");

    /// <summary>Contact for abuse reports, from the <c>abuse</c> entity at any nesting level.</summary>
    [JsonIgnore]
    public RdapContact? AbuseContact => RdapEntity.FindByRole(Entities, "abuse")?.Contact;
}
}
