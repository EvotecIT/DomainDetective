using System.Reflection;
using DnsClientX;
using DomainDetective.Narratives;
using DomainDetective.Protocols;
using Xunit;

namespace DomainDetective.Tests {
    public class TestDnssecUnknownAlgorithm {
        [Theory]
        [InlineData(18, "18", "MLDSA44")]
        [InlineData(19, "MTLMLDSA44", "MTLMLDSA44")]
        public async Task ReportsRecognizedPostQuantumRecordsWithoutClaimingLocalValidation(int number, string dsAlgorithm, string mnemonic) {
            const string domain = "signed.example";
            var analysis = new DnsSecAnalysis {
                QueryDnsResponseOverride = (_, type, _) => Task.FromResult(new DnsResponse {
                    AuthenticData = true,
                    Answers = type switch {
                        DnsRecordType.DNSKEY => new[] {
                            Answer(DnsRecordType.DNSKEY, $"257 3 {number} AQID"),
                            Answer(DnsRecordType.RRSIG, $"DNSKEY {number} 2 300 1960000000 1800000000 12345 {domain}. AQID")
                        },
                        DnsRecordType.DS => new[] { Answer(type, $"12345 {dsAlgorithm} 2 {new string('a', 64)}") },
                        _ => Array.Empty<DnsAnswer>()
                    }
                })
            };

            await analysis.Analyze(domain, null);
            DnsSecInfo report = DnsSecConverter.Convert(analysis);
            Assert.Equal(mnemonic, Assert.Single(report.DsRecords).Algorithm);
            Assert.Equal(mnemonic, Assert.Single(report.DnsKeys).Algorithm);
            Assert.Equal(mnemonic, Assert.Single(report.Rrsigs).Algorithm);
            Assert.DoesNotContain(analysis.Assessments, assessment => assessment.Code == DnssecCodes.DsAlgorithmUnknown);
            Assert.True(report.SubjectAuthenticData);
            Assert.False(report.ChainValid);

            var narrative = DnssecNarrative.Build(analysis);
            Assert.Contains(narrative.Highlights, item => item.Contains(mnemonic, StringComparison.Ordinal));
            Assert.Contains(narrative.Details, item => item.Contains("Authenticated Data (AD)", StringComparison.Ordinal));
            Assert.DoesNotContain("DS and DNSKEY mismatch.", narrative.Highlights);

            static DnsAnswer Answer(DnsRecordType type, string data) => new() { Name = domain, Type = type, DataRaw = data, TTL = 300 };
        }

        [Fact]
        public void UnknownAlgorithmNumberIsInvalid() {
            var method = typeof(DnsSecAnalysis).GetMethod("AlgorithmNumber", BindingFlags.NonPublic | BindingFlags.Static)!;
            int value = (int)method.Invoke(null, new object[] { "99" })!;
            Assert.Equal(0, value);
            Assert.False(DNSKeyAnalysis.IsValidAlgorithmNumber(value));
        }
    }
}
