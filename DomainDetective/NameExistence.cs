using System;
using System.Threading;
using DnsClientX;

namespace DomainDetective;

/// <summary>Notes from the answers a run receives anyway whether one name exists. NXDOMAIN covers every record type (RFC 8020).</summary>
internal sealed class NameExistence {
    private readonly string _name;
    private int _exists;
    private int _missing;

    internal NameExistence(string name) => _name = name.TrimEnd('.');

    /// <summary>False only when a resolver reported NXDOMAIN and no other answer contradicts it; null when nothing was established.</summary>
    internal bool? Exists => Volatile.Read(ref _exists) != 0 ? true : Volatile.Read(ref _missing) != 0 ? false : null;

    internal void Observe(string name, DnsResponse response) {
        if (!string.IsNullOrEmpty(response.Error) || !string.Equals(name.TrimEnd('.'), _name, StringComparison.OrdinalIgnoreCase)) return;
        if (response.Status == DnsResponseCode.NoError || response.Answers?.Length > 0) {
            Volatile.Write(ref _exists, 1);
        } else if (response.Status == DnsResponseCode.NXDomain) {
            Volatile.Write(ref _missing, 1);
        }
    }
}
