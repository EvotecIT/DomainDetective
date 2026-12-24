using DnsClientX;
using System;
using System.Collections.Generic;
using System.Threading.Tasks;

namespace DomainDetective.Tests {
    public class TestIPNeighborAnalysis {
        [Fact]
        public async Task CollectsNeighbors() {
            var analysis = new IPNeighborAnalysis {
                DnsConfiguration = new DnsConfiguration(),
                QueryDnsOverride = (name, type) => {
                    if (type == DnsRecordType.A) return Task.FromResult(new[] { new DnsAnswer { DataRaw = "1.1.1.1" } });
                    if (type == DnsRecordType.PTR) return Task.FromResult(new[] { new DnsAnswer { DataRaw = "ptr.example.com." } });
                    return Task.FromResult(System.Array.Empty<DnsAnswer>());
                },
                PassiveDnsLookupOverride = ip => Task.FromResult(new List<string> { "foo.com" }),
                RPKIValidationOverride = ip => Task.FromResult(true)
            };
            await analysis.Analyze("example.com", new InternalLogger());
            Assert.Contains(analysis.Results, r => r.IpAddress == "1.1.1.1" && r.Domains.Contains("foo.com") && r.RPKIValid);
        }

        [Theory]
        [InlineData("valid", RpkiValidationState.Valid, true)]
        [InlineData("invalid_asn", RpkiValidationState.InvalidOriginAsn, false)]
        [InlineData("unknown", RpkiValidationState.NotFound, false)]
        public async Task ReportsRpkiOutcome(string status, RpkiValidationState state, bool valid) {
            using var client = new System.Net.Http.HttpClient(new HttpStubMessageHandler((request, _) => new System.Net.Http.HttpResponseMessage {
                Content = new System.Net.Http.StringContent(request.RequestUri!.AbsolutePath.Contains("prefix-overview")
                    ? "{\"data\":{\"resource\":\"192.0.2.0/24\",\"asns\":[{\"asn\":64500}]}}"
                    : $"{{\"data\":{{\"status\":\"{status}\"}}}}")
            }));
            var analysis = new IPNeighborAnalysis {
                HttpClient = client,
                QueryDnsOverride = (_, type) => Task.FromResult(type == DnsRecordType.A
                    ? new[] { new DnsAnswer { DataRaw = "192.0.2.1" } } : System.Array.Empty<DnsAnswer>()),
                PassiveDnsLookupOverride = _ => Task.FromResult(new List<string>())
            };

            await analysis.Analyze("example.com", new InternalLogger());

            var result = Assert.Single(analysis.Results);
            Assert.Equal(state, result.RpkiState);
            Assert.Equal(valid, result.RPKIValid);
        }

        [Theory]
        [InlineData(false)]
        [InlineData(true)]
        public async Task CancellationReachesTheCaller(bool mx) {
            using var cancellation = new System.Threading.CancellationTokenSource();
            using var client = new System.Net.Http.HttpClient(new HttpStubMessageHandler((_, _) => {
                cancellation.Cancel();
                throw new System.OperationCanceledException(cancellation.Token);
            }));
            var analysis = new IPNeighborAnalysis {
                HttpClient = client,
                QueryDnsOverride = (_, type) => Task.FromResult(type switch {
                    DnsRecordType.A => new[] { new DnsAnswer { DataRaw = "192.0.2.1", Type = type } },
                    DnsRecordType.MX => new[] { new DnsAnswer { DataRaw = "10 mail.example.com", Type = type } },
                    _ => System.Array.Empty<DnsAnswer>()
                }),
                PassiveDnsLookupOverride = _ => Task.FromResult(new List<string>())
            };

            await Assert.ThrowsAnyAsync<System.OperationCanceledException>(() => mx
                ? analysis.AnalyzeMx("example.com", new InternalLogger(), cancellation.Token)
                : analysis.Analyze("example.com", new InternalLogger(), cancellation.Token));
        }

        [Fact]
        public async Task CollectsErrors() {
            var analysis = new IPNeighborAnalysis {
                DnsConfiguration = new DnsConfiguration(),
                QueryDnsOverride = (name, type) => {
                    if (type == DnsRecordType.A) return Task.FromResult(new[] { new DnsAnswer { DataRaw = "1.1.1.1" } });
                    if (type == DnsRecordType.PTR) throw new InvalidOperationException("fail");
                    return Task.FromResult(System.Array.Empty<DnsAnswer>());
                },
                PassiveDnsLookupOverride = _ => Task.FromResult(new List<string>())
            };

            await analysis.Analyze("example.com", new InternalLogger());
            Assert.NotEmpty(analysis.Errors);
        }
    }
}
