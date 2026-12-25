using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using DomainDetective.Helpers;

namespace DomainDetective;

/// <summary>
/// Compares the certificates a server sent with the chain this machine built. The system completes a chain from its cache
/// or by downloading the missing certificate, which hides a server that does not send its intermediates.
/// </summary>
internal static class SentCertificateChain {
    /// <summary>Follows the issuers from the server certificate and names the intermediate that the server left out.</summary>
    /// <param name="sent">Certificates as the server sent them, server certificate first.</param>
    /// <param name="built">The chain this machine built, which may hold the certificates that were not sent.</param>
    /// <param name="isTrustedRoot">Whether clients already have a root with this name.</param>
    /// <returns>Subject of the missing certificate, or null when nothing is missing or it cannot be told.</returns>
    internal static string? FindMissingIntermediate(IReadOnlyList<byte[]> sent, IReadOnlyList<X509Certificate2> built,
        Func<X500DistinguishedName, bool> isTrustedRoot) {
        var certificates = new List<X509Certificate2>();
        try {
            foreach (byte[] encoded in sent) certificates.Add(CertificateLoaderCompat.LoadCertificate(encoded));
            if (certificates.Count == 0) return null;
            X509Certificate2 top = certificates[0];
            // Each step goes one issuer up, so more steps than certificates means a loop.
            for (int step = 0; step < certificates.Count; step++) {
                if (IsNamed(top, top.IssuerName)) return null;
                X509Certificate2? issuer = certificates.Skip(1).FirstOrDefault(candidate => IsNamed(candidate, top.IssuerName));
                if (issuer == null) break;
                top = issuer;
            }
            X509Certificate2? next = built.FirstOrDefault(candidate => IsNamed(candidate, top.IssuerName));
            // A root is never sent. The same root may also exist as a cross-signed intermediate.
            if (next == null || IsNamed(next, next.IssuerName) || isTrustedRoot(next.SubjectName)) return null;
            return next.Subject;
        } catch (CryptographicException) {
            return null;
        } finally {
            foreach (X509Certificate2 certificate in certificates) certificate.Dispose();
        }
    }

    private static bool IsNamed(X509Certificate2 certificate, X500DistinguishedName name) =>
        certificate.SubjectName.RawData.SequenceEqual(name.RawData);
}
