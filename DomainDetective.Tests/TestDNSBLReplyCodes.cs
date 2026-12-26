using System.Linq;
using System.Reflection;

namespace DomainDetective.Tests {
    public class TestDnsblReplyCodes {
        [Fact]
        public void HostkarmaMapping() {
            var method = typeof(DNSBLAnalysis).GetMethod("GetReplyCodeMeaning", BindingFlags.NonPublic | BindingFlags.Static)!;
            var result = (ValueTuple<bool, string>)method.Invoke(null, new object[] { "hostkarma.junkemailfilter.com", "127.0.0.2" })!;
            Assert.True(result.Item1);
            Assert.Equal("Blacklisted", result.Item2);
            var result2 = (ValueTuple<bool, string>)method.Invoke(null, new object[] { "hostkarma.junkemailfilter.com", "127.0.0.1" })!;
            Assert.False(result2.Item1);
            Assert.Equal("Whitelisted", result2.Item2);
        }

        [Theory]
        [InlineData("127.0.0.3", false)]
        [InlineData("127.0.0.4", true)]
        [InlineData("127.0.0.5", false)]
        public void HostkarmaListsOnlySourcesOfSpam(string reply, bool listed) {
            // Other tests replace the loaded reply codes, so this reads the shipped list.
            using var stream = typeof(DNSBLAnalysis).Assembly.GetManifestResourceStream("DomainDetective.dnsbl.json")!;
            var shipped = System.Text.Json.JsonSerializer.Deserialize<DnsblConfiguration>(stream, new System.Text.Json.JsonSerializerOptions { PropertyNameCaseInsensitive = true })!;
            Assert.Equal(listed, shipped.Providers.Single(static p => p.Domain == "hostkarma.junkemailfilter.com").ReplyCodes![reply].IsListed);
        }

        [Fact]
        public void AddressOutsideTheReplyRangeIsNoListing() => Assert.False(Meaning("dnsbl.example", "203.0.113.7"));

        private static bool Meaning(string zone, string reply) =>
            ((ValueTuple<bool, string>)typeof(DNSBLAnalysis).GetMethod("GetReplyCodeMeaning", BindingFlags.NonPublic | BindingFlags.Static)!.Invoke(null, new object[] { zone, reply })!).Item1;
    }
}
