using System;
using System.Collections.Generic;

namespace DomainDetective;

/// <summary>An HTTPS record (RFC 9460) with what a connection to its endpoint showed.</summary>
public sealed class HttpsServiceRecord {
    /// <summary>Name that was asked about.</summary>
    public string Name { get; internal set; } = string.Empty;

    /// <summary>Whether browsers ignore the record because it is published next to an alias or requires a parameter they do not know.</summary>
    public bool Ignored { get; internal set; }

    /// <summary>The record as published.</summary>
    public string Value { get; internal set; } = string.Empty;

    /// <summary>Whether clients can read the record. They ignore one that is malformed.</summary>
    public bool Valid { get; internal set; }

    /// <summary>Priority; the lowest is preferred and 0 marks an alias.</summary>
    public int Priority { get; internal set; }

    /// <summary>Whether the record points to another name instead of describing an endpoint.</summary>
    public bool IsAlias { get; internal set; }

    /// <summary>Host that serves the name. A target of "." stands for the name itself.</summary>
    public string Target { get; internal set; } = string.Empty;

    /// <summary>Protocols the endpoint offers besides HTTP/1.1, such as h2 and h3.</summary>
    public IReadOnlyList<string> Alpn { get; internal set; } = Array.Empty<string>();

    /// <summary>Port, when the record names one.</summary>
    public int? Port { get; internal set; }

    /// <summary>Whether the endpoint also answers over TCP; false when the record offers only HTTP/3.</summary>
    public bool UsesTcp { get; internal set; } = true;

    /// <summary>IPv4 and IPv6 addresses the record suggests.</summary>
    public IReadOnlyList<string> AddressHints { get; internal set; } = Array.Empty<string>();

    /// <summary>Whether the record has an <c>ech</c> parameter.</summary>
    public bool HasEch { get; internal set; }

    /// <summary>Encrypted Client Hello configurations.</summary>
    public IReadOnlyList<EchConfig> EchConfigs { get; internal set; } = Array.Empty<EchConfig>();

    /// <summary>Address that was contacted; null when no connection was made.</summary>
    public string? CheckedAddress { get; internal set; }

    /// <summary>Whether the endpoint negotiates HTTP/2; null when it was not advertised or not checked.</summary>
    public bool? Http2Negotiated { get; internal set; }

    /// <summary>Whether the server answers over QUIC version 1, which HTTP/3 needs; false does not rule out other versions. Null when the record does not offer h3 or no answer came, which a firewall on either side can cause.</summary>
    public bool? QuicAnswered { get; internal set; }

    /// <summary>Whether the server has a valid certificate for every ECH public name; null when that was not checked.</summary>
    public bool? EchPublicNameTrusted { get; internal set; }
}
