using System.Collections.Generic;
using System.Linq;
using System.Net.Security;
using System.Security.Cryptography.X509Certificates;

namespace DomainDetective.Helpers;

/// <summary>Separates an untrusted certificate from one whose revocation status could not be checked.</summary>
internal static class CertificateTrust {
    private const X509ChainStatusFlags RevocationUnknown =
        X509ChainStatusFlags.RevocationStatusUnknown | X509ChainStatusFlags.OfflineRevocation;

    /// <summary>
    /// Returns whether the certificate is trusted. An unreachable CRL or OCSP server does not make it untrusted;
    /// a revoked certificate, a name mismatch or any other chain problem does.
    /// </summary>
    internal static bool IsTrusted(SslPolicyErrors errors, X509Chain? chain, out bool revocationUnknown) =>
        IsTrusted(errors, chain?.ChainStatus, out revocationUnknown);

    /// <summary>Whether the chain check found a revoked certificate, as opposed to an answer it could not get.</summary>
    internal static bool IsRevoked(IEnumerable<X509ChainStatus>? statuses) => statuses?.Any(static status => (status.Status & X509ChainStatusFlags.Revoked) != 0) == true;

    /// <summary>Whether a chain status says that revocation could not be checked.</summary>
    internal static bool IsRevocationUnknown(X509ChainStatusFlags status) => (status & RevocationUnknown) != 0;

    /// <summary>Whether a chain status reports a problem other than a revocation check that could not be completed.</summary>
    internal static bool HasOtherProblem(X509ChainStatusFlags status) => (status & ~RevocationUnknown) != 0;

    /// <summary>
    /// Whether the revocation status of a certificate above the leaf is open. Statuses are in chain order, leaf first.
    /// </summary>
    internal static bool IsIssuerRevocationUnknown(IEnumerable<X509ChainStatus[]> elementStatuses) =>
        elementStatuses.Skip(1).Any(static statuses => statuses.Any(static status => IsRevocationUnknown(status.Status)));

    internal static bool IsTrusted(SslPolicyErrors errors, IReadOnlyCollection<X509ChainStatus>? statuses, out bool revocationUnknown) {
        revocationUnknown = false;
        var otherProblem = false;
        foreach (var status in statuses ?? System.Array.Empty<X509ChainStatus>()) {
            revocationUnknown |= (status.Status & RevocationUnknown) != 0;
            otherProblem |= (status.Status & ~RevocationUnknown) != 0;
        }
        return errors == SslPolicyErrors.None
            || errors == SslPolicyErrors.RemoteCertificateChainErrors && revocationUnknown && !otherProblem;
    }
}
