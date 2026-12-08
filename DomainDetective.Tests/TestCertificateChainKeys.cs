using System;
using System.Collections.Generic;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace DomainDetective.Tests {
    public class TestCertificateChainKeys {
        [Fact]
        public void Describe_P256RootWithRsaLeaf_ReportsKeysAndFlagsRootOnlyInPublicChains() {
            using var rootKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            using var root = CreateRoot("CN=Test P-256 Root", rootKey, HashAlgorithmName.SHA256);
            using var leafKey = RSA.Create(2048);
            using var leaf = CreateIssued("CN=www.example.test", leafKey, root, rootKey, HashAlgorithmName.SHA256, isCa: false);

            List<CertificateChainKey> keys = CertificateChainKeyInspector.Describe(new[] { leaf, root });

            Assert.Equal("RSA 2048", keys[0].Key.DisplayName);
            Assert.Equal(CertificateChainRole.Leaf, keys[0].Role);
            Assert.Equal("EC P-256", keys[1].Key.DisplayName);
            Assert.Equal(CertificateChainRole.Root, keys[1].Role);
            Assert.Equal("SHA-256", keys[0].SignatureHashName);
            Assert.Contains("2027-03-15", CertificateChainKeyInspector.DescribeConcern(keys[1], chainsToPublicRoot: true));
            Assert.Null(CertificateChainKeyInspector.DescribeConcern(keys[1], chainsToPublicRoot: false));
            Assert.Null(CertificateChainKeyInspector.DescribeConcern(keys[0], chainsToPublicRoot: true));
        }

        [Fact]
        public void Evaluate_ChromeP256_DecidedByCaKeysInPublicChainsOnly() {
            using var rootKey = ECDsa.Create(ECCurve.NamedCurves.nistP384);
            using var root = CreateRoot("CN=Example Public ECC Root", rootKey, HashAlgorithmName.SHA384);
            using var caKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            using var ca = CreateIssued("CN=Example Public ECC CA P-256", caKey, root, rootKey, HashAlgorithmName.SHA384, isCa: true);
            using var leafKey = RSA.Create(2048);
            using var leaf = CreateIssued("CN=www.example.test", leafKey, ca, caKey, HashAlgorithmName.SHA256, isCa: false);
            using var rsaRootKey = RSA.Create(4096);
            using var rsaRoot = CreateRoot("CN=Example Public RSA Root", rsaRootKey, HashAlgorithmName.SHA256);
            using var p256LeafKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            using var p256Leaf = CreateIssued("CN=api.example.test", p256LeafKey, rsaRoot, rsaRootKey, HashAlgorithmName.SHA256, isCa: false);
            List<CertificateChainKey> eccChain = CertificateChainKeyInspector.Describe(new[] { leaf, ca, root });
            List<CertificateChainKey> rsaChain = CertificateChainKeyInspector.Describe(new[] { p256Leaf, rsaRoot });

            Assert.Equal(ChromeP256Verdict.Affected, ChromeP256Exposure.Evaluate(eccChain, chainsToPublicRoot: true, out CertificateChainKey? cause));
            Assert.Equal("Example Public ECC CA P-256", cause!.Name);
            // A P-256 leaf under an RSA root is not affected; a private chain is out of scope; no chain says nothing.
            Assert.Equal(ChromeP256Verdict.NotAffected, ChromeP256Exposure.Evaluate(rsaChain, chainsToPublicRoot: true, out _));
            Assert.Equal(ChromeP256Verdict.NotPublic, ChromeP256Exposure.Evaluate(eccChain, chainsToPublicRoot: false, out _));
            Assert.Equal(ChromeP256Verdict.NotEvaluated, ChromeP256Exposure.Evaluate(new List<CertificateChainKey>(), chainsToPublicRoot: null, out _));
            // A chain that stops before a root leaves public trust unknown rather than private.
            Assert.Equal(ChromeP256Verdict.NotEvaluated, ChromeP256Exposure.Evaluate(eccChain, chainsToPublicRoot: null, out _));
        }

        [Fact]
        public void Describe_Sha1RolloverCaAtTopOfPartialChain_IsIntermediateAndFlagged() {
            using var oldKey = RSA.Create(2048);
            using var oldCa = CreateRoot("CN=Test Rollover CA", oldKey, HashAlgorithmName.SHA256);
            using var newKey = RSA.Create(2048);
            // Same subject and issuer, but signed by the previous key, which its authority key identifier names.
            using var rollover = CreateIssued("CN=Test Rollover CA", newKey, oldCa, oldKey, HashAlgorithmName.SHA1, isCa: true,
                new X509SubjectKeyIdentifierExtension(Repeat(0x11), false),
                new X509Extension("2.5.29.35", Concat(new byte[] { 0x30, 0x16, 0x80, 0x14 }, Repeat(0x22)), false));
            using var leafKey = RSA.Create(2048);
            using var leaf = CreateIssued("CN=www.example.test", leafKey, rollover, newKey, HashAlgorithmName.SHA256, isCa: false);

            List<CertificateChainKey> keys = CertificateChainKeyInspector.Describe(new[] { leaf, rollover });

            Assert.Equal(CertificateChainRole.Intermediate, keys[1].Role);
            Assert.True(keys[1].WeakSignatureHash);
            Assert.Null(CertificateChainKeyInspector.ChainsToPublicRoot(new[] { leaf, rollover }));
        }

        [Fact]
        public void Headline_UnevaluatedDomains_AreNotReportedAsUnaffected() {
            ChromeP256Summary noneEvaluated = ChromeP256Exposure.Summarize(new[] {
                new ChromeP256Site { Domain = "a.example", Verdict = ChromeP256Verdict.NotEvaluated },
                new ChromeP256Site { Domain = "b.example", Verdict = ChromeP256Verdict.NotEvaluated }
            });
            ChromeP256Summary oneEvaluated = ChromeP256Exposure.Summarize(new[] {
                new ChromeP256Site { Domain = "a.example", Verdict = ChromeP256Verdict.NotAffected },
                new ChromeP256Site { Domain = "b.example", Verdict = ChromeP256Verdict.NotEvaluated }
            });

            Assert.Equal("No complete chain observed for any of 2 domains, so P-256 CA exposure is unknown", noneEvaluated.Headline);
            Assert.Equal("None of 1 evaluated domain is served through a P-256 CA key", oneEvaluated.Headline);
        }

        private static byte[] Repeat(byte value) {
            var bytes = new byte[20];
            for (int i = 0; i < bytes.Length; i++) bytes[i] = value;
            return bytes;
        }

        private static byte[] Concat(byte[] first, byte[] second) {
            var bytes = new byte[first.Length + second.Length];
            Buffer.BlockCopy(first, 0, bytes, 0, first.Length);
            Buffer.BlockCopy(second, 0, bytes, first.Length, second.Length);
            return bytes;
        }

        [Fact]
        public void Describe_Rsa4096Chain_ReportsNoConcern() {
            using var rootKey = RSA.Create(4096);
            using var root = CreateRoot("CN=Test RSA Root", rootKey, HashAlgorithmName.SHA384);
            using var intermediateKey = RSA.Create(4096);
            using var intermediate = CreateIssued("CN=Test RSA Intermediate", intermediateKey, root, rootKey, HashAlgorithmName.SHA384, isCa: true);
            using var leafKey = RSA.Create(4096);
            using var leaf = CreateIssued("CN=www.example.test", leafKey, intermediate, intermediateKey, HashAlgorithmName.SHA256, isCa: false);

            List<CertificateChainKey> keys = CertificateChainKeyInspector.Describe(new[] { leaf, intermediate, root });

            Assert.All(keys, key => Assert.Equal("RSA 4096", key.Key.DisplayName));
            Assert.Equal(CertificateChainRole.Intermediate, keys[1].Role);
            Assert.Equal("SHA-384", keys[1].SignatureHashName);
            Assert.All(keys, key => Assert.Null(CertificateChainKeyInspector.DescribeConcern(key, chainsToPublicRoot: true)));
        }

        [Fact]
        public void Describe_Sha1Intermediate_FlagsIntermediateButNotRoot() {
            using var rootKey = RSA.Create(2048);
            using var root = CreateRoot("CN=Test SHA-1 Root", rootKey, HashAlgorithmName.SHA1);
            using var intermediateKey = RSA.Create(2048);
            using var intermediate = CreateIssued("CN=Test SHA-1 Intermediate", intermediateKey, root, rootKey, HashAlgorithmName.SHA1, isCa: true);
            using var leafKey = ECDsa.Create(ECCurve.NamedCurves.nistP384);
            using var leaf = CreateIssued("CN=www.example.test", leafKey, intermediate, intermediateKey, HashAlgorithmName.SHA256, isCa: false);

            List<CertificateChainKey> keys = CertificateChainKeyInspector.Describe(new[] { leaf, intermediate, root });

            Assert.Equal("EC P-384", keys[0].Key.DisplayName);
            Assert.False(keys[0].WeakSignatureHash);
            Assert.True(keys[1].WeakSignatureHash);
            Assert.Equal("SHA-1 signature", CertificateChainKeyInspector.DescribeConcern(keys[1], chainsToPublicRoot: false));
            Assert.Equal(CertificateSignatureHash.Sha1, keys[2].SignatureHash);
            Assert.False(keys[2].WeakSignatureHash);
        }

        [Fact]
        public void ChainsToPublicRoot_PrivateRootWithEmbeddedScts_IsFalse() {
            using var rootKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            using var root = CreateRoot("CN=Test Enterprise Root", rootKey, HashAlgorithmName.SHA256);
            using var leafKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            using var leaf = CreateIssued("CN=www.example.test", leafKey, root, rootKey, HashAlgorithmName.SHA256, isCa: false,
                new X509Extension("1.3.6.1.4.1.11129.2.4.2", new byte[] { 0x04, 0x02, 0x00, 0x00 }, false));

            Assert.False(CertificateChainKeyInspector.ChainsToPublicRoot(new[] { leaf, root }));
            Assert.Null(CertificateChainKeyInspector.ChainsToPublicRoot(new[] { leaf }));
        }

        private static X509Certificate2 CreateRoot(string subject, AsymmetricAlgorithm key, HashAlgorithmName hash) {
            CertificateRequest request = CreateRequest(subject, key, hash);
            request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
            if (hash == HashAlgorithmName.SHA1) {
                return request.Create(request.SubjectName, new Sha1RsaSignatureGenerator((RSA)key), DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddYears(5), new byte[] { 1 });
            }
            return request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddYears(5));
        }

        private static X509Certificate2 CreateIssued(string subject, AsymmetricAlgorithm key, X509Certificate2 issuer, AsymmetricAlgorithm issuerKey, HashAlgorithmName hash, bool isCa, params X509Extension[] extensions) {
            CertificateRequest request = CreateRequest(subject, key, hash);
            request.CertificateExtensions.Add(new X509BasicConstraintsExtension(isCa, false, 0, true));
            foreach (X509Extension extension in extensions) request.CertificateExtensions.Add(extension);
            byte[] serial = Guid.NewGuid().ToByteArray();
            X509SignatureGenerator generator = issuerKey switch {
                ECDsa ecIssuer => X509SignatureGenerator.CreateForECDsa(ecIssuer),
                RSA rsaIssuer when hash == HashAlgorithmName.SHA1 => new Sha1RsaSignatureGenerator(rsaIssuer),
                _ => X509SignatureGenerator.CreateForRSA((RSA)issuerKey, RSASignaturePadding.Pkcs1)
            };
            return request.Create(issuer.SubjectName, generator, DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddYears(1), serial);
        }

        // CertificateRequest refuses SHA-1, which the weak-signature cases need.
        private sealed class Sha1RsaSignatureGenerator : X509SignatureGenerator {
            private static readonly byte[] Sha1WithRsa = { 0x30, 0x0D, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x05, 0x05, 0x00 };
            private readonly RSA _key;

            public Sha1RsaSignatureGenerator(RSA key) => _key = key;

            public override byte[] GetSignatureAlgorithmIdentifier(HashAlgorithmName hashAlgorithm) => (byte[])Sha1WithRsa.Clone();

            public override byte[] SignData(byte[] data, HashAlgorithmName hashAlgorithm) =>
                _key.SignData(data, HashAlgorithmName.SHA1, RSASignaturePadding.Pkcs1);

            protected override PublicKey BuildPublicKey() =>
                X509SignatureGenerator.CreateForRSA(_key, RSASignaturePadding.Pkcs1).PublicKey;
        }

        private static CertificateRequest CreateRequest(string subject, AsymmetricAlgorithm key, HashAlgorithmName hash) => key switch {
            RSA rsa => new CertificateRequest(subject, rsa, hash, RSASignaturePadding.Pkcs1),
            ECDsa ecdsa => new CertificateRequest(subject, ecdsa, hash),
            _ => throw new ArgumentException("Unsupported key.", nameof(key))
        };
    }
}
