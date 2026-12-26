namespace DomainDetective
{
using System;
using System.Collections.Generic;
using System.Text.Json;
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

    /// <summary>Addresses registered for the nameserver. Null when the registry sends them in a form RFC 9083 does not define.</summary>
    [JsonConverter(typeof(RdapNameserverAddressesConverter))]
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

/// <summary>
/// Reads the addresses without giving up the whole domain when they are malformed: some registries send a plain list instead of an
/// object with <c>v4</c> and <c>v6</c>.
/// </summary>
internal sealed class RdapNameserverAddressesConverter : JsonConverter<RdapNameserverAddresses?>
{
    public override RdapNameserverAddresses? Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
    {
        using var document = JsonDocument.ParseValue(ref reader);
        var addresses = new RdapNameserverAddresses();
        Collect(document.RootElement, addresses);
        return addresses.V4.Count + addresses.V6.Count == 0 ? null : addresses;
    }

    private static void Collect(JsonElement element, RdapNameserverAddresses addresses)
    {
        switch (element.ValueKind)
        {
            case JsonValueKind.Object:
                foreach (var property in element.EnumerateObject()) Collect(property.Value, addresses);
                break;
            case JsonValueKind.Array:
                foreach (var item in element.EnumerateArray()) Collect(item, addresses);
                break;
            case JsonValueKind.String when System.Net.IPAddress.TryParse(element.GetString(), out var address):
                var list = address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork ? addresses.V4 : addresses.V6;
                list.Add(element.GetString()!);
                break;
        }
    }

    public override void Write(Utf8JsonWriter writer, RdapNameserverAddresses? value, JsonSerializerOptions options)
    {
        writer.WriteStartObject();
        WriteList(writer, "v4", value?.V4);
        WriteList(writer, "v6", value?.V6);
        writer.WriteEndObject();
    }

    private static void WriteList(Utf8JsonWriter writer, string name, List<string>? addresses)
    {
        writer.WriteStartArray(name);
        foreach (var address in addresses ?? new List<string>()) writer.WriteStringValue(address);
        writer.WriteEndArray();
    }
}
}
