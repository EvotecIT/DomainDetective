using System;
using System.Security.Cryptography.X509Certificates;
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.X509;

namespace DomainDetective.Helpers;

/// <summary>Interprets explicit stapling evidence from OpenSSL without treating an incomplete probe as a negative result.</summary>
internal static class OcspStaplingEvidence {
    internal static bool? Parse(string output, string error) {
        var text = output + "\n" + error;
        if (string.IsNullOrWhiteSpace(text)) { return null; }
        bool present = text.IndexOf("OCSP Response Status:", StringComparison.OrdinalIgnoreCase) >= 0 ||
            text.IndexOf("OCSP Response Data:", StringComparison.OrdinalIgnoreCase) >= 0;
        bool missing = text.IndexOf("OCSP response: no response sent", StringComparison.OrdinalIgnoreCase) >= 0;
        if (missing) { return false; }
        return present ? true : (bool?)null;
    }

    /// <summary>Whether the certificate names an OCSP responder. Without one there is no response a server could staple.</summary>
    internal static bool HasResponder(X509Certificate2? certificate) {
        if (certificate == null) {
            return false;
        }
        try {
            var extension = new X509CertificateParser().ReadCertificate(certificate.RawData).GetExtensionValue(X509Extensions.AuthorityInfoAccess);
            if (extension == null) {
                return false;
            }
            foreach (var access in AuthorityInformationAccess.GetInstance(Asn1Object.FromByteArray(extension.GetOctets())).GetAccessDescriptions()) {
                if (access.AccessMethod.Equals(AccessDescription.IdADOcsp) && access.AccessLocation.TagNo == GeneralName.UniformResourceIdentifier) {
                    return true;
                }
            }
            return false;
        } catch (Exception ex) when (ex is ArgumentException || ex is System.IO.IOException || ex is InvalidCastException ||
            ex is Org.BouncyCastle.Security.GeneralSecurityException) {
            return false;
        }
    }

    /// <summary>Reports a server that stapled nothing, as a warning only when its certificate can be checked over OCSP.</summary>
    internal static void ReportMissing(X509Certificate2? certificate, string host, int port, InternalLogger? logger) {
        if (HasResponder(certificate)) {
            logger?.WriteWarningCode(TlsCodes.OcspStaplingMissing, "OCSP stapling not detected on {0}:{1}", host, port);
        } else {
            logger?.WriteVerbose($"OCSP stapling does not apply on {host}:{port}: the certificate names no OCSP responder.");
        }
    }
}
