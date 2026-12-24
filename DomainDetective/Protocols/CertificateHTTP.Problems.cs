using System;
using System.Globalization;
using System.Linq;

namespace DomainDetective;

public partial class CertificateAnalysis {
    /// <summary>Records what makes visitors see a warning or lose the connection, once the certificate's checks are done.</summary>
    /// <param name="host">Host the certificate was requested from, or null for a certificate without one.</param>
    private void RecordCertificateProblems(string? host) {
        if (Certificate == null) {
            return;
        }
        if (IsExpired) {
            AddProblem(CertificateHttpCodes.Expired, $"The certificate expired on {Certificate.NotAfter.ToUniversalTime().ToString("yyyy-MM-dd", CultureInfo.InvariantCulture)}.", host);
        }
        if (HostnameValidationPerformed && !HostnameMatch) {
            AddProblem(CertificateHttpCodes.HostnameMismatch, $"The certificate does not cover {host ?? "this host"}.", host);
        }
        bool revoked = OcspRevoked == true || CrlRevoked == true;
        if (revoked) {
            AddProblem(CertificateHttpCodes.Revoked, "The certificate has been revoked.", host);
        }
        // An expired or revoked certificate fails the chain check as well; one finding for one cause.
        if (ChainValidationPerformed && !ChainTrusted && !IsExpired && !revoked) {
            AddProblem(CertificateHttpCodes.Untrusted, IsSelfSigned ? "The certificate is self-signed, so clients do not trust it." : "The certificate chain is incomplete or not trusted.", host);
        }
    }

    private void AddProblem(string code, string message, string? host) => Assessments.Add(new Assessment {
        Severity = AssessmentSeverity.Error, Code = code, Message = message, Category = "CERT", Target = host
    });
}
