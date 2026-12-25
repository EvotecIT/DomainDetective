using DnsClientX;
using System;
using System.Collections.Generic;
namespace DomainDetective {
    /// <summary>
    /// Result of a DNS propagation query for a single server.
    /// </summary>
    /// <para>Part of the DomainDetective project.</para>
    /// <remarks>
    /// Each result captures the raw answers returned by the resolver along
    /// with metadata about query success and duration.
    /// </remarks>
    public class DnsPropagationResult {
        /// <summary>Gets the server that was queried.</summary>
        public PublicDnsEntry Server { get; init; } = null!;
        /// <summary>Gets the name that was looked up, when known.</summary>
        public string? DomainName { get; init; }
        /// <summary>Gets the DNS record type that was queried.</summary>
        public DnsRecordType RecordType { get; init; }
        /// <summary>Gets the records returned by the server.</summary>
        public IEnumerable<string> Records { get; init; } = Array.Empty<string>();
        /// <summary>Gets the time the query took.</summary>
        public TimeSpan Duration { get; init; }
        /// <summary>Gets a value indicating whether the server returned at least one record.</summary>
        public bool Success { get; init; }
        /// <summary>Gets the response code of the server; null when no response arrived or the code is not known.</summary>
        public DnsResponseCode? Status { get; init; }
        /// <summary>
        /// Gets a value indicating whether the server answered the question, which includes saying that there are no such records.
        /// A timeout, SERVFAIL or REFUSED is not an answer.
        /// </summary>
        public bool Answered => Success || Status == DnsResponseCode.NoError || Status == DnsResponseCode.NXDomain;
        /// <summary>Gets the reason when no records were returned.</summary>
        public string Error { get; init; } = string.Empty;

        /// <summary>Gets geolocation information for returned IP addresses.</summary>
        public IReadOnlyDictionary<string, GeoLocationInfo>? Geo { get; init; }
    }
}
