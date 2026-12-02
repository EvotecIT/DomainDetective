namespace DomainDetective;

using System;
using System.Collections.Generic;
using System.Text.Json;

/// <summary>Contact details read from the jCard (RFC 7095) of an RDAP entity.</summary>
public sealed class RdapContact
{
    /// <summary>Formatted name (<c>fn</c>).</summary>
    public string Name { get; init; } = string.Empty;

    /// <summary>vCard kind, usually <c>individual</c>, <c>org</c> or <c>group</c>.</summary>
    public string Kind { get; init; } = string.Empty;

    /// <summary>Organisation name (<c>org</c>), when given separately from <see cref="Name"/>.</summary>
    public string Organization { get; init; } = string.Empty;

    /// <summary>E-mail addresses.</summary>
    public IReadOnlyList<string> Emails { get; init; } = Array.Empty<string>();

    /// <summary>Phone numbers, without the <c>tel:</c> prefix.</summary>
    public IReadOnlyList<string> Phones { get; init; } = Array.Empty<string>();

    /// <summary>First e-mail address, or an empty string.</summary>
    public string Email => Emails.Count > 0 ? Emails[0] : string.Empty;

    /// <summary>Reads a contact from a jCard array; returns null when the value is not a jCard.</summary>
    /// <param name="vcardArray">The <c>vcardArray</c> member of an RDAP entity.</param>
    public static RdapContact? FromVcard(JsonElement? vcardArray)
    {
        if (!vcardArray.HasValue)
        {
            return null;
        }
        JsonElement card = vcardArray.Value;
        if (card.ValueKind != JsonValueKind.Array || card.GetArrayLength() < 2 || card[1].ValueKind != JsonValueKind.Array)
        {
            return null;
        }

        string name = string.Empty, kind = string.Empty, organization = string.Empty;
        var emails = new List<string>();
        var phones = new List<string>();
        foreach (JsonElement property in card[1].EnumerateArray())
        {
            if (property.ValueKind != JsonValueKind.Array || property.GetArrayLength() < 4 || property[0].ValueKind != JsonValueKind.String)
            {
                continue;
            }
            string value = ReadValue(property[3]);
            if (value.Length == 0)
            {
                continue;
            }
            switch (property[0].GetString()?.ToLowerInvariant())
            {
                case "fn":
                    if (name.Length == 0)
                    {
                        name = value;
                    }
                    break;
                case "kind":
                    if (kind.Length == 0)
                    {
                        kind = value;
                    }
                    break;
                case "org":
                    if (organization.Length == 0)
                    {
                        organization = value;
                    }
                    break;
                case "email":
                    AddDistinct(emails, StripScheme(value, "mailto:"));
                    break;
                case "tel":
                    AddDistinct(phones, StripScheme(value, "tel:"));
                    break;
            }
        }

        return new RdapContact
        {
            Name = name,
            Kind = kind,
            Organization = organization,
            Emails = emails,
            Phones = phones
        };
    }

    private static string ReadValue(JsonElement value)
    {
        switch (value.ValueKind)
        {
            case JsonValueKind.String:
                return (value.GetString() ?? string.Empty).Trim();
            case JsonValueKind.Array:
                // Structured values such as org ["Example", "Unit"]: keep the non-empty parts.
                var parts = new List<string>();
                foreach (JsonElement part in value.EnumerateArray())
                {
                    string text = ReadValue(part);
                    if (text.Length > 0)
                    {
                        parts.Add(text);
                    }
                }
                return string.Join(", ", parts);
            default:
                return string.Empty;
        }
    }

    private static string StripScheme(string value, string scheme) =>
        value.StartsWith(scheme, StringComparison.OrdinalIgnoreCase) ? value.Substring(scheme.Length).Trim() : value;

    private static void AddDistinct(List<string> list, string value)
    {
        if (value.Length == 0)
        {
            return;
        }
        foreach (string existing in list)
        {
            if (string.Equals(existing, value, StringComparison.OrdinalIgnoreCase))
            {
                return;
            }
        }
        list.Add(value);
    }
}
