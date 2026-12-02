namespace DomainDetective
{
using System;
using System.Collections.Generic;
using System.Globalization;
using System.Text.Json.Serialization;

/// <summary>
/// Represents an RDAP event entry.
/// </summary>
public sealed class RdapEvent
{
    /// <summary>Action type for the event.</summary>
    [JsonPropertyName("eventAction")]
    public RdapEventAction Action { get; set; }

    /// <summary>Date of the event.</summary>
    [JsonPropertyName("eventDate")]
    public string? Date { get; set; }

    /// <summary>Returns the date of the first event with <paramref name="action"/>, or null when absent or unparsable.</summary>
    /// <param name="events">Events of an RDAP object.</param>
    /// <param name="action">Event action to look for.</param>
    public static DateTimeOffset? FindDate(IEnumerable<RdapEvent>? events, RdapEventAction action)
    {
        if (events == null)
        {
            return null;
        }
        foreach (RdapEvent item in events)
        {
            if (item != null && item.Action == action && !string.IsNullOrWhiteSpace(item.Date) &&
                DateTimeOffset.TryParse(item.Date, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out DateTimeOffset value))
            {
                return value;
            }
        }
        return null;
    }
}
}
