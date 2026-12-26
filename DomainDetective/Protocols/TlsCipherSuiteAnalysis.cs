using System;
using System.Collections.Generic;
using System.Linq;
using System.Net.Sockets;
using System.Threading;
using System.Threading.Tasks;

namespace DomainDetective;

/// <summary>
/// Lists every cipher suite that a TLS server accepts, in each version from SSL 3.0 to TLS 1.3, and not only the one it picks for this machine.
/// </summary>
/// <remarks>
/// The check writes the TLS messages itself, so it also finds suites that the operating system refuses to use.
/// It opens one short connection for each accepted suite, at most five at a time, and completes no handshake.
/// </remarks>
public class TlsCipherSuiteAnalysis : IHasAssessments {
    /// <summary>Host and port that were checked.</summary>
    public string? Subject { get; private set; }
    /// <summary>Accepted suites, newest version first and within a version the best rated first.</summary>
    public IReadOnlyList<TlsAcceptedCipherSuite> CipherSuites { get; private set; } = Array.Empty<TlsAcceptedCipherSuite>();
    /// <summary>Versions for which the server accepted a suite.</summary>
    public IReadOnlyList<string> Protocols { get; private set; } = Array.Empty<string>();
    /// <summary>Whether the server gave a clear answer for every version. When false, it may accept more than is listed.</summary>
    public bool Complete { get; private set; }
    /// <summary>Time allowed for each connection.</summary>
    public TimeSpan Timeout { get; set; } = TimeSpan.FromSeconds(10);
    /// <summary>Time allowed for the whole check. What was found until then is kept and <see cref="Complete"/> is false.</summary>
    public TimeSpan TotalTimeout { get; set; } = TimeSpan.FromMinutes(2);
    /// <summary>Findings of the last run.</summary>
    public List<Assessment> Assessments { get; } = new();
    /// <summary>Recommendations for the findings.</summary>
    public IReadOnlyList<RecommendationAdvice> Recommendations => RecommendationEngine.From(Assessments);

    /// <summary>Lists the suites of a server that speaks TLS from the first byte, such as HTTPS, SMTPS (465), IMAPS (993) or DNS over TLS (853).</summary>
    /// <param name="host">Host name, also sent as the server name.</param>
    /// <param name="port">TLS port.</param>
    /// <param name="logger">Receives the findings.</param>
    /// <param name="cancellationToken">Cancels the check.</param>
    public async Task Analyze(string host, int port, InternalLogger logger, CancellationToken cancellationToken = default) {
        if (string.IsNullOrWhiteSpace(host)) { throw new ArgumentNullException(nameof(host)); }
        if (port is < 1 or > 65535) { throw new ArgumentOutOfRangeException(nameof(port), port, "The port must be between 1 and 65535."); }
        AssessmentCollector.StartRun(this, cancellationToken);
        string target = $"{host}:{port}";
        using var collector = AssessmentCollector.ForAnalysis(logger, this, category: "TLS", target: target);
        Subject = target;
        CipherSuites = Array.Empty<TlsAcceptedCipherSuite>();
        Protocols = Array.Empty<string>();
        Complete = false;

        var versions = await TlsCipherSuiteScan.RunAsync(async token => {
            var client = new TcpClient();
            try {
                await client.ConnectAsync(host, port).WaitWithCancellation(token).ConfigureAwait(false);
                return (client, client.GetStream());
            } catch {
                client.Dispose();
                throw;
            }
        }, host, Timeout, TotalTimeout, cancellationToken).ConfigureAwait(false);
        cancellationToken.ThrowIfCancellationRequested();

        CipherSuites = versions.SelectMany(version => version.Suites.OrderBy(suite => suite.Strength)).ToArray();
        Protocols = versions.Where(version => version.Accepted == true).Select(version => TlsServerFlight.VersionName(version.Version)).ToArray();
        Complete = versions.All(version => version.Complete);

        string[] insecure = Names(TlsCipherStrength.Insecure);
        string[] weak = Names(TlsCipherStrength.Weak);
        string[] older = Names(TlsCipherStrength.Acceptable);
        string[] old = Protocols.Where(version => version is "SSL 3.0" or "TLS 1.0" or "TLS 1.1").ToArray();
        if (old.Length > 0) {
            logger.WriteWarningCode(TlsCodes.LegacyOffered, "{0} accepts {1}", target, string.Join(", ", old));
        }
        if (insecure.Length > 0) {
            logger.WriteWarningCode(TlsCodes.InsecureCipherAccepted, "{0} accepts {1} insecure cipher suite(s): {2}", target, insecure.Length, string.Join(", ", insecure));
        }
        if (weak.Length > 0) {
            logger.WriteInformationCode(TlsCodes.NoForwardSecrecyAccepted, "{0} accepts {1} cipher suite(s) without forward secrecy: {2}", target, weak.Length, string.Join(", ", weak));
        }
        if (older.Length > 0) {
            logger.WriteInformationCode(TlsCodes.OlderCipherAccepted, "{0} accepts {1} cipher suite(s) for older clients: {2}", target, older.Length, string.Join(", ", older));
        }
        if (!Complete) {
            logger.WriteInformationCode(TlsCodes.CipherScanIncomplete, "{0} did not give a clear answer for {1}", target,
                string.Join(", ", versions.Where(version => !version.Complete).Select(version => TlsServerFlight.VersionName(version.Version))));
        } else if (CipherSuites.Count > 0 && insecure.Length == 0 && weak.Length == 0 && older.Length == 0) {
            logger.WriteInformationCode(TlsCodes.CipherScanClean, "All {0} cipher suites that {1} accepts are recommended", CipherSuites.Select(suite => suite.Id).Distinct().Count(), target);
        }

        string[] Names(TlsCipherStrength strength) => CipherSuites.Where(suite => suite.Strength == strength)
            .GroupBy(suite => suite.Name).Select(group => $"{group.Key} ({group.First().Reason})").ToArray();
    }
}
