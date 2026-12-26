using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using DomainDetective.Helpers;

namespace DomainDetective {
    public partial class BimiAnalysis {
        private const string PemHeader = "-----BEGIN CERTIFICATE-----";
        private const string PemFooter = "-----END CERTIFICATE-----";
        private const string MarkCertificatePurpose = "1.3.6.1.5.5.7.3.31";

        /// <summary>The roots of the public mark certificate authorities. Operating systems do not carry them.</summary>
        private static readonly Lazy<IReadOnlyList<X509Certificate2>> _markRoots = new(static () => {
            using var stream = typeof(BimiAnalysis).Assembly.GetManifestResourceStream("DomainDetective.bimi_mark_roots.pem")!;
            using var reader = new StreamReader(stream, Encoding.ASCII);
            return ReadPem(reader.ReadToEnd());
        });

        /// <summary>The certificate comes first in the file, followed by the certificates of its issuers.</summary>
        private static IReadOnlyList<X509Certificate2> ReadCertificates(byte[] content) {
            var text = Encoding.ASCII.GetString(content);
            return text.IndexOf(PemHeader, StringComparison.Ordinal) >= 0
                ? ReadPem(text)
                : new[] { CertificateLoaderCompat.LoadCertificate(content) };
        }

        private static IReadOnlyList<X509Certificate2> ReadPem(string text) {
            var certificates = new List<X509Certificate2>();
            var position = 0;
            while ((position = text.IndexOf(PemHeader, position, StringComparison.Ordinal)) >= 0) {
                position += PemHeader.Length;
                var end = text.IndexOf(PemFooter, position, StringComparison.Ordinal);
                if (end < 0) {
                    throw new FormatException("Invalid PEM data");
                }
                certificates.Add(CertificateLoaderCompat.LoadCertificate(Convert.FromBase64String(text.Substring(position, end - position))));
                position = end;
            }
            return certificates;
        }

        private void ValidateVmc(IReadOnlyList<X509Certificate2> certificates) {
            var certificate = certificates[0];
            var problems = new List<string>();
            var now = DateTime.UtcNow;
            if (certificate.NotAfter.ToUniversalTime() < now) {
                problems.Add($"it expired on {certificate.NotAfter.ToUniversalTime():yyyy-MM-dd}");
            } else if (certificate.NotBefore.ToUniversalTime() > now) {
                problems.Add($"it is not valid before {certificate.NotBefore.ToUniversalTime():yyyy-MM-dd}");
            }

            var isMarkCertificate = certificate.Extensions.OfType<X509EnhancedKeyUsageExtension>()
                .Any(static usage => usage.EnhancedKeyUsages.Cast<Oid>().Any(static oid => oid.Value == MarkCertificatePurpose));
            if (!isMarkCertificate) {
                problems.Add("it is not a mark certificate");
            }

            if (!string.IsNullOrWhiteSpace(Subject)) {
                var names = TlsProbe.ExtractCertificateDnsNames(certificate, out _);
                if (!names.Any(name => CoversDomain(name, Subject!))) {
                    problems.Add(names.Count == 0 ? "it names no domain" : $"it was issued for {string.Join(", ", names.Take(3))}{(names.Count > 3 ? $" and {names.Count - 3} more" : string.Empty)}, not for {Subject}");
                }
            }

            ValidVmc = problems.Count == 0;
            VmcSignedByKnownRoot = LeadsToKnownRoot(certificates);
            if (!VmcSignedByKnownRoot) {
                problems.Add("it was not issued by a known mark certificate authority");
            }
            VmcContainsLogo = CertificateHasLogo(certificate);
            VmcProblems = problems;
        }

        /// <summary>A certificate names the domain, one of its parents, or the BIMI record itself, as in <c>default._bimi.example.com</c>.</summary>
        private static bool CoversDomain(string name, string domain) {
            var marker = name.IndexOf("._bimi.", StringComparison.OrdinalIgnoreCase);
            var covered = (marker >= 0 ? name.Substring(marker + "._bimi.".Length) : name).TrimEnd('.');
            var subject = domain.TrimEnd('.');
            return covered.Length > 0 && (subject.Equals(covered, StringComparison.OrdinalIgnoreCase) ||
                subject.EndsWith("." + covered, StringComparison.OrdinalIgnoreCase));
        }

        private bool LeadsToKnownRoot(IReadOnlyList<X509Certificate2> certificates) {
            var roots = _markRoots.Value.Concat(TrustedRoots).ToList();
            using var chain = new X509Chain();
            chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
            // An expired certificate has its own finding.
            chain.ChainPolicy.VerificationTime = MomentWithin(certificates[0]);
            foreach (var issuer in certificates.Skip(1)) {
                chain.ChainPolicy.ExtraStore.Add(issuer);
            }
#if NET8_0_OR_GREATER
            chain.ChainPolicy.DisableCertificateDownloads = true;
            chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
            foreach (var root in roots) {
                chain.ChainPolicy.CustomTrustStore.Add(root);
            }
            return chain.Build(certificates[0]);
#else
            chain.ChainPolicy.VerificationFlags = X509VerificationFlags.AllowUnknownCertificateAuthority;
            foreach (var root in roots) {
                chain.ChainPolicy.ExtraStore.Add(root);
            }
            if (!chain.Build(certificates[0]) || chain.ChainElements.Count == 0) {
                return false;
            }
            var top = chain.ChainElements[chain.ChainElements.Count - 1].Certificate;
            return roots.Any(root => string.Equals(root.Thumbprint, top.Thumbprint, StringComparison.OrdinalIgnoreCase));
#endif
        }

        private static DateTime MomentWithin(X509Certificate2 certificate) {
            var now = DateTime.Now;
            if (now > certificate.NotAfter) return certificate.NotAfter.AddSeconds(-1);
            return now < certificate.NotBefore ? certificate.NotBefore.AddSeconds(1) : now;
        }
    }
}
