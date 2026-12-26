using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;

namespace DomainDetective;

/// <summary>How good a cipher suite is, following RFC 9325.</summary>
public enum TlsCipherStrength {
    /// <summary>Forward secrecy and authenticated encryption.</summary>
    Recommended,
    /// <summary>Forward secrecy with CBC mode, for older clients.</summary>
    Acceptable,
    /// <summary>No forward secrecy.</summary>
    Weak,
    /// <summary>Known practical attacks, no encryption or no authentication.</summary>
    Insecure
}

/// <summary>A cipher suite that the server accepted.</summary>
public sealed class TlsAcceptedCipherSuite {
    /// <summary>Protocol version, such as <c>TLS 1.2</c>.</summary>
    public string Protocol { get; internal set; } = string.Empty;
    /// <summary>IANA name of the suite.</summary>
    public string Name { get; internal set; } = string.Empty;
    /// <summary>IANA number of the suite.</summary>
    public int Id { get; internal set; }
    /// <summary>Rating of the suite.</summary>
    public TlsCipherStrength Strength { get; internal set; }
    /// <summary>Why the suite is not recommended, or null.</summary>
    public string? Reason { get; internal set; }
    /// <summary>Key exchange group, or the size of the Diffie-Hellman prime.</summary>
    public string? KeyExchange { get; internal set; }
}

/// <summary>Lists the cipher suites of a server: offers all of them, removes the one the server picks and asks again until it refuses.</summary>
internal static class TlsCipherSuiteScan {
    // Some servers do not answer a hello with a very long list.
    private const int MaxOffered = 64;

    /// <summary>The accepted suites of one version. Accepted is null when the server did not say whether it speaks the version.</summary>
    internal sealed record VersionResult(ushort Version, bool? Accepted, bool Complete, IReadOnlyList<TlsAcceptedCipherSuite> Suites);

    internal static async Task<IReadOnlyList<VersionResult>> RunAsync(TlsHelloProbe.Connector connect, string serverName, TimeSpan timeout, TimeSpan totalTimeout, CancellationToken token) {
        var clock = Stopwatch.StartNew();
        // Every version has one connection at a time, so at most five are open together.
        ushort[] versions = { TlsClientHello.Tls13, TlsClientHello.Tls12, TlsClientHello.Tls11, TlsClientHello.Tls10, TlsClientHello.Ssl3 };
        return await Task.WhenAll(versions.Select(version => ScanVersionAsync(connect, serverName, version, timeout, () => totalTimeout - clock.Elapsed, token))).ConfigureAwait(false);
    }

    private static async Task<VersionResult> ScanVersionAsync(TlsHelloProbe.Connector connect, string serverName, ushort version, TimeSpan timeout,
        Func<TimeSpan> remaining, CancellationToken token) {
        var found = new List<TlsAcceptedCipherSuite>();
        ushort[] all = TlsCipherSuites.For(version).ToArray();
        bool complete = true;
        bool versionRefused = false;
        int closed = 0;
        for (int start = 0; start < all.Length && !versionRefused; start += MaxOffered) {
            List<ushort> offered = all.Skip(start).Take(MaxOffered).ToList();
            while (offered.Count > 0) {
                TlsServerFlight flight = await AskAsync(offered).ConfigureAwait(false);
                if (TlsHelloProbe.Answered(flight) && flight.Version == version && offered.Remove(flight.CipherSuite)) {
                    found.Add(Describe(flight));
                    continue;
                }
                if (flight.Kind == TlsServerFlightKind.Closed) {
                    closed++;
                } else if (flight.Kind == TlsServerFlightKind.ServerHello && flight.Version < version || flight.Kind == TlsServerFlightKind.Alert && flight.AlertDescription == 70) {
                    // Another version, or an alert that names the version. Both hold for the remaining suites too.
                    versionRefused = found.Count == 0;
                } else if (flight.Kind != TlsServerFlightKind.Alert || !IsRefusal(flight.AlertDescription)) {
                    complete = false;
                    // A server that does not answer will not answer the other suites either.
                    if (flight.Kind == TlsServerFlightKind.None) { start = all.Length; }
                }
                break;
            }
        }
        // Many servers close the connection instead of naming the reason. That is a refusal once the server has shown that it speaks this version.
        if (closed > 0 && found.Count == 0) { complete = false; }
        return new VersionResult(version, found.Count > 0 ? true : complete ? false : null, complete, found);

        async Task<TlsServerFlight> AskAsync(IReadOnlyList<ushort> suites) {
            byte[] Hello() => TlsClientHello.CipherSuites(serverName, version, suites);
            TlsServerFlight flight = await ExchangeAsync().ConfigureAwait(false);
            // One lost connection must not end the list early.
            return flight.Kind is TlsServerFlightKind.None or TlsServerFlightKind.Closed ? await ExchangeAsync().ConfigureAwait(false) : flight;

            async Task<TlsServerFlight> ExchangeAsync() {
                TimeSpan left = remaining();
                return left <= TimeSpan.Zero
                    ? TlsServerFlight.Unanswered(TlsServerFlightKind.None, "the time for the check ran out", helloSent: false)
                    : await TlsHelloProbe.ExchangeAsync(connect, Hello(), left < timeout ? left : timeout, token).ConfigureAwait(false);
            }
        }
    }

    /// <summary>handshake_failure, illegal_parameter and insufficient_security answer the offer. Others, such as internal_error, say nothing about it.</summary>
    private static bool IsRefusal(int? alert) => alert is 40 or 47 or 71;

    private static TlsAcceptedCipherSuite Describe(TlsServerFlight flight) {
        var (strength, reason) = TlsCipherSuites.Rate(flight.CipherSuite, flight.DhPrimeBits);
        return new TlsAcceptedCipherSuite {
            Protocol = TlsServerFlight.VersionName(flight.Version),
            Name = TlsCipherSuites.Name(flight.CipherSuite),
            Id = flight.CipherSuite,
            Strength = strength,
            Reason = reason,
            KeyExchange = flight.Group is { } group ? TlsNamedGroups.Name(group) : flight.DhPrimeBits is { } bits ? $"DH {bits} bits" : null
        };
    }
}
