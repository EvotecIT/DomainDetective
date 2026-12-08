using System;
using System.Collections.Generic;
using System.Globalization;

namespace DomainDetective;

public partial class CertificateAnalysis {
    /// <summary>Date from which Chrome plans to distrust P-256 CA keys in chains that end in a Chrome Root Store root.</summary>
    public static readonly DateTime ChromeP256CaDistrustDateUtc = new(2027, 3, 15, 0, 0, 0, DateTimeKind.Utc);

    /// <summary>Gets the key and signature hash of every certificate in <see cref="Chain"/>, server certificate first.</summary>
    public List<CertificateChainKey> ChainKeys { get; private set; } = new();

    /// <summary>
    /// Gets whether the chain ends in a publicly trusted root: a self-signed root in the system trust store above a
    /// server certificate with embedded SCTs. <c>null</c> when the chain does not reach a self-signed root.
    /// </summary>
    public bool? ChainsToPublicRoot { get; private set; }

    /// <summary>Gets whether an intermediate or root in a publicly trusted chain has an EC P-256 key.</summary>
    public bool PublicChainHasP256CaKey { get; private set; }

    /// <summary>Gets whether a certificate below the root is signed with MD2, MD5 or SHA-1.</summary>
    public bool ChainHasWeakSignatureHash { get; private set; }

    private void PopulateChainKeys(InternalLogger? logger) {
        ChainKeys = CertificateChainKeyInspector.Describe(Chain);
        ChainsToPublicRoot = CertificateChainKeyInspector.ChainsToPublicRoot(Chain);
        PublicChainHasP256CaKey = false;
        ChainHasWeakSignatureHash = false;
        foreach (CertificateChainKey key in ChainKeys) {
            if (CertificateChainKeyInspector.IsPublicP256CaKey(key, ChainsToPublicRoot)) {
                PublicChainHasP256CaKey = true;
                logger?.WriteWarningCode(
                    TlsCodes.ChainCaKeyP256,
                    "{0} {1} uses an EC P-256 key; Chrome plans to stop trusting P-256 CA keys in Chrome Root Store chains from {2}",
                    key.Role == CertificateChainRole.Root ? "Root" : "Intermediate",
                    key.Name,
                    ChromeP256CaDistrustDateUtc.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture));
            }
            if (key.WeakSignatureHash) {
                ChainHasWeakSignatureHash = true;
                logger?.WriteWarningCode(
                    TlsCodes.ChainWeakSignatureHash,
                    "{0} {1} is signed with {2}",
                    key.Role == CertificateChainRole.Leaf ? "Server certificate" : "Intermediate",
                    key.Name,
                    key.SignatureHashName);
            }
        }
    }
}
