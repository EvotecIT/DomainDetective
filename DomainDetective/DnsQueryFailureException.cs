using DnsClientX;
using System;

namespace DomainDetective;

/// <summary>
/// Thrown when a DNS lookup fails (for example SERVFAIL, REFUSED or a timeout), so the presence of a record
/// could not be established. A conclusive "no such record" answer does not throw.
/// </summary>
public sealed class DnsQueryFailureException : Exception {
    internal DnsQueryFailureException(string name, DnsRecordType type, DnsResponse response)
        : base($"DNS query for {name} ({type}) failed: {response.Status}. {response.Error}") {
        Response = response;
    }

    internal DnsResponse Response { get; }
}
