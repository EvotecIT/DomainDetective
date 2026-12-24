namespace DomainDetective;

using System;
using System.Collections.Generic;
using System.Text.Json;
using System.Text.Json.Serialization;

/// <summary>
/// Represents an RDAP entity object.
/// </summary>
public sealed class RdapEntity
{
    // A registry may send null instead of leaving a list out.
    private List<string> _roles = new();
    private List<RdapDomainStatus> _status = new();
    private List<RdapEntity> _entities = new();
    private List<RdapEvent> _events = new();

    /// <summary>Entity handle.</summary>
    [JsonPropertyName("handle")]
    public string? Handle { get; set; }

    /// <summary>Roles assigned to the entity.</summary>
    [JsonPropertyName("roles")]
    public List<string> Roles
    {
        get => _roles;
        set => _roles = value ?? new List<string>();
    }

    /// <summary>Status values for the entity.</summary>
    [JsonPropertyName("status")]
    public List<RdapDomainStatus> Status
    {
        get => _status;
        set => _status = value ?? new List<RdapDomainStatus>();
    }

    /// <summary>Raw vCard array.</summary>
    [JsonPropertyName("vcardArray")]
    public JsonElement? VcardArray { get; set; }

    /// <summary>Entities nested under this one, for example the abuse contact of a registrant organisation.</summary>
    [JsonPropertyName("entities")]
    public List<RdapEntity> Entities
    {
        get => _entities;
        set => _entities = value ?? new List<RdapEntity>();
    }

    /// <summary>Events recorded for the entity.</summary>
    [JsonPropertyName("events")]
    public List<RdapEvent> Events
    {
        get => _events;
        set => _events = value ?? new List<RdapEvent>();
    }

    /// <summary>Name, organisation, e-mail addresses and phone numbers read from <see cref="VcardArray"/>.</summary>
    [JsonIgnore]
    public RdapContact? Contact => RdapContact.FromVcard(VcardArray);

    /// <summary>True when the entity has <paramref name="role"/> (case-insensitive).</summary>
    /// <param name="role">RDAP role such as <c>abuse</c>, <c>registrant</c> or <c>technical</c>.</param>
    public bool HasRole(string role)
    {
        foreach (string value in Roles ?? new List<string>())
        {
            if (string.Equals(value, role, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }
        return false;
    }

    /// <summary>
    /// Finds the first entity with <paramref name="role"/>, searching <paramref name="entities"/> and then the
    /// entities nested under them. Registries often place the abuse contact under the registrant organisation.
    /// </summary>
    /// <param name="entities">Top-level entities of an RDAP object.</param>
    /// <param name="role">RDAP role to look for.</param>
    /// <returns>The matching entity, or null.</returns>
    public static RdapEntity? FindByRole(IEnumerable<RdapEntity>? entities, string role)
    {
        if (entities == null || string.IsNullOrWhiteSpace(role))
        {
            return null;
        }

        var pending = new Queue<RdapEntity>();
        foreach (RdapEntity entity in entities)
        {
            if (entity != null)
            {
                pending.Enqueue(entity);
            }
        }

        // Breadth-first so a top-level abuse entity wins over one nested deeper; the depth bound guards against
        // a malformed response that nests without end.
        int visited = 0;
        while (pending.Count > 0 && visited++ < 256)
        {
            RdapEntity entity = pending.Dequeue();
            if (entity.HasRole(role))
            {
                return entity;
            }
            foreach (RdapEntity nested in entity.Entities ?? new List<RdapEntity>())
            {
                if (nested != null)
                {
                    pending.Enqueue(nested);
                }
            }
        }
        return null;
    }
}
