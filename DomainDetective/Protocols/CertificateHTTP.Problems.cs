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
        // The time for the analysis may have run out before this was filled in.
        SetValidity();
        if (IsExpired) {
            AddProblem(CertificateHttpCodes.Expired, $"The certificate expired on {Certificate.NotAfter.ToUniversalTime().ToString("yyyy-MM-dd", CultureInfo.InvariantCulture)}.", host);
        }
        if (HostnameValidationPerformed && !HostnameMatch) {
            AddProblem(CertificateHttpCodes.HostnameMismatch, $"The certificate does not cover {host ?? "this host"}.", host);
        }
        bool leafRevoked = OcspRevoked == true || CrlRevoked == true;
        bool revoked = leafRevoked || _chainRevoked;
        if (revoked) {
            AddProblem(CertificateHttpCodes.Revoked, leafRevoked ? "The certificate has been revoked." : "The certificate, or one that issued it, has been revoked.", host);
        }
        // An expired or revoked certificate fails the chain check as well; one finding for one cause.
        if (ChainValidationPerformed && !ChainTrusted && !IsExpired && !revoked) {
            AddProblem(CertificateHttpCodes.Untrusted, IsSelfSigned ? "The certificate is self-signed, so clients do not trust it." : "The certificate chain is incomplete or not trusted.", host);
        } else if (MissingIntermediate != null) {
            AddProblem(CertificateHttpCodes.MissingIntermediate, $"The server does not send the intermediate certificate {MissingIntermediate}. Browsers may find it on their own; many other clients cannot connect.", host, AssessmentSeverity.Warning);
        }
    }

    private void SetValidity() {
        DaysToExpire = (int)(Certificate!.NotAfter - DateTime.Now).TotalDays;
        DaysValid = (int)(Certificate.NotAfter - Certificate.NotBefore).TotalDays;
        IsExpired = Certificate.NotAfter < DateTime.Now;
    }

    private void AddProblem(string code, string message, string? host, AssessmentSeverity severity = AssessmentSeverity.Error) => Assessments.Add(new Assessment {
        Severity = severity, Code = code, Message = message, Category = "CERT", Target = host
    });
}
