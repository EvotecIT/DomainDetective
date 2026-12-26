using ConsoleMonster;
using ConsoleMonster.Capabilities;
using DnsClientX;
using DomainDetective.Network;
using DomainDetective.Reports.Console;

namespace DomainDetective.Tests;

public sealed class TestDnsBenchmarkSummary {
    private const string Current = "Current server";

    [Fact]
    public void AClearlyFasterServerWins() {
        DnsBenchmarkSummary summary = Create((Current, Around(30)), ("Near", Around(8)), ("Far", Around(60)));

        Assert.Equal(DnsBenchmarkVerdict.Clear, summary.Verdict);
        Assert.Equal(new[] { ("Near", DnsBenchmarkStanding.Fastest), (Current, DnsBenchmarkStanding.Slower), ("Far", DnsBenchmarkStanding.Slower) },
            summary.Servers.Select(server => (server.Name, server.Standing)));
        Assert.Equal((9.9, 11.6), (Math.Round(summary.Servers[0].MedianMs!.Value, 1), Math.Round(summary.Servers[0].Percentile95Ms!.Value, 1)));
        string text = Render(summary);
        Assert.Contains("Near is the fastest", text);
        Assert.Contains("Near (192.0.2.2) typically answers 22 ms sooner than the server you use now.", text);
    }

    [Fact]
    public void ADifferenceNobodyNoticesHasNoWinner() {
        // Every answer of the first server is faster, but only by 3 ms.
        DnsBenchmarkSummary summary = Create((Current, Enumerable.Repeat(13d, 20)), ("Near", Enumerable.Repeat(10d, 20)));

        Assert.Equal(DnsBenchmarkVerdict.TooClose, summary.Verdict);
        string text = Render(summary);
        Assert.Contains("Too close to call", text);
        Assert.Contains("No reason to change", text);
        Assert.DoesNotContain("is the fastest", text);
    }

    [Fact]
    public void ADifferenceThatMayBeChanceHasNoWinner() {
        double[] scattered = { 5, 90, 12, 70, 20, 60, 8, 80, 30, 55 };
        DnsBenchmarkSummary summary = Create(("A", scattered), ("B", scattered.Select(time => time + 10)));

        Assert.True(summary.Servers[1].MedianMs - summary.Servers[0].MedianMs > DnsBenchmarkSummary.NoticeableMs);
        Assert.Equal(DnsBenchmarkVerdict.TooClose, summary.Verdict);
    }

    [Fact]
    public void AFastServerThatDropsQuestionsDoesNotWin() {
        DnsBenchmarkSummary summary = Create((Current, Around(30)), ("Drops", Around(5).Select((time, index) => index < 2 ? 0 : time)), ("Dead", new double[20]));

        Assert.Equal(DnsBenchmarkVerdict.OnlyOneReliable, summary.Verdict);
        Assert.Equal(new[] { Current, "Drops", "Dead" }, summary.Servers.Select(server => server.Name));
        Assert.Equal((DnsBenchmarkStanding.Unreliable, 18, 20), (summary.Servers[1].Standing, summary.Servers[1].Answered, summary.Servers[1].Questions));
        string text = Render(summary);
        Assert.Contains("Only the server you use now is reliable", text);
        Assert.DoesNotContain("fastest", text);
        Assert.Contains("Drops 2 of 20 without a usable answer", text);
        Assert.Matches("Dead +no answer", text);
    }

    [Fact]
    public void FewAnswersAreNotCompared() {
        DnsBenchmarkSummary summary = Create((Current, Around(30).Take(5)), ("Near", Around(5).Take(5)));

        Assert.Equal(DnsBenchmarkVerdict.TooFewAnswers, summary.Verdict);
        Assert.All(summary.Servers, server => Assert.Equal(DnsBenchmarkStanding.AsFast, server.Standing));
        string text = Render(summary);
        Assert.Contains("Too few answers to compare", text);
        Assert.DoesNotContain("You could switch", text);
    }

    [Fact]
    public void ServersThatNeverAnswerHaveNoWinner() {
        DnsBenchmarkSummary summary = Create((Current, new double[20]), ("Dead", new double[20]));

        Assert.Equal(DnsBenchmarkVerdict.NoneReliable, summary.Verdict);
        Assert.Contains("No server answered reliably", Render(summary));
    }

    [Fact]
    public void AMissingNameIsAnAnswer() {
        DnsBenchmarkSummary summary = Create(DnsResponseCode.NXDomain, (Current, Around(30)));

        Assert.Equal(20, Assert.Single(summary.Servers).Answered);
        Assert.Contains("Current server typically answers in 32 ms", Render(summary));
    }

    [Fact]
    public void AFasterServerWithoutTheRecordsIsNoReplacement() {
        ResolverQueryAttemptResult[] attempts = Attempts(DnsResponseCode.NoError, (Current, Around(30))).Concat(Attempts(DnsResponseCode.NXDomain, ("Near", Around(8)))).ToArray();
        DnsBenchmarkSummary summary = Create(attempts);

        Assert.Equal(DnsBenchmarkVerdict.Clear, summary.Verdict);
        Assert.Equal(new[] { "example.com A" }, summary.Servers[0].NotFound);
        string text = Render(summary);
        Assert.Contains("returned no example.com A, which the server you use now does", text);
        Assert.DoesNotContain("You could switch", text);
    }

    /// <summary>The name exists there, but without the record that the current server has.</summary>
    [Fact]
    public void AnAnswerWithoutTheRecordDoesNotCountAsFound() {
        ResolverQueryAttemptResult[] near = Attempts(DnsResponseCode.NoError, ("Near", Around(8))).ToArray();
        foreach (ResolverQueryAttemptResult attempt in near) {
            attempt.Response!.Answers = new[] { new DnsAnswer { Name = "example.com", Type = DnsRecordType.CNAME, TTL = 60, DataRaw = "www.example.net" } };
        }

        Assert.Contains("returned no example.com A, which", Render(Create(Attempts(DnsResponseCode.NoError, (Current, Around(30))).Concat(near).ToArray())));
    }

    /// <summary>Neither server resolved the name, so it says nothing against the faster one.</summary>
    [Fact]
    public void ANameTheCurrentServerFailedToResolveIsNotHeldAgainstTheOther() {
        ResolverQueryAttemptResult[] attempts = Attempts(DnsResponseCode.NoError, (Current, Around(30)), ("Near", Around(8)))
            .Concat(Attempts(DnsResponseCode.NXDomain, "missing.example", (Current, new[] { 0d }), ("Near", new[] { 8d }))).ToArray();

        Assert.Contains("You could switch", Render(Create(attempts)));
    }

    /// <summary>One failure in twenty questions leaves a server reliable, but it did not resolve that name.</summary>
    [Fact]
    public void AFasterServerThatFailsForOneNameIsNoReplacement() {
        ResolverQueryAttemptResult[] attempts = Attempts(DnsResponseCode.NoError, (Current, Around(30)), ("Near", Around(8)))
            .Concat(Attempts(DnsResponseCode.NoError, "internal.example", (Current, new[] { 30d }), ("Near", new[] { 0d }))).ToArray();

        Assert.Contains("returned no internal.example A, which", Render(Create(attempts)));
    }

    [Fact]
    public void EqualTimesLeaveLessRoomForChance() {
        double[] mixed = Enumerable.Repeat(10d, 4).Concat(Enumerable.Repeat(20d, 6)).ToArray();

        Assert.Equal(DnsBenchmarkVerdict.Clear, Create((Current, Enumerable.Repeat(10d, 10)), ("Other", mixed)).Verdict);
    }

    [Theory]
    [InlineData("Udp", "Plain DNS  ")]
    [InlineData("Doh", "DNS over HTTPS: Near. Plain DNS: Current server.")]
    public void TheScreenTellsWhoUsedEncryption(string transport, string expected) {
        DnsBenchmarkSummary summary = Create((Current, Around(30)), ("Near", Around(8)));
        summary.Servers.Single(server => server.Name == "Near").Transport = transport;

        Assert.Contains(expected, Render(summary));
    }

    /// <summary>Twenty times within four milliseconds, in no particular order.</summary>
    private static IEnumerable<double> Around(double fastest) => Enumerable.Range(0, 20).Select(index => fastest + index * 7 % 20 * 0.2);

    private static DnsBenchmarkSummary Create(params (string Name, IEnumerable<double> Times)[] servers) => Create(DnsResponseCode.NoError, servers);

    /// <summary>A time of zero stands for a server failure.</summary>
    private static DnsBenchmarkSummary Create(DnsResponseCode status, params (string Name, IEnumerable<double> Times)[] servers) => Create(Attempts(status, servers).ToArray());

    private static IEnumerable<ResolverQueryAttemptResult> Attempts(DnsResponseCode status, params (string Name, IEnumerable<double> Times)[] servers) =>
        Attempts(status, "example.com", servers);

    private static IEnumerable<ResolverQueryAttemptResult> Attempts(DnsResponseCode status, string name, params (string Name, IEnumerable<double> Times)[] servers) =>
        servers.SelectMany((server, index) => server.Times.Select(time => new ResolverQueryAttemptResult {
            Target = server.Name, CandidateId = server.Name, Name = name, RecordType = DnsRecordType.A, Resolver = $"192.0.2.{index + 1}",
            Elapsed = TimeSpan.FromTicks((long)(time * TimeSpan.TicksPerMillisecond)), Response = new DnsResponse {
                Status = time > 0 ? status : DnsResponseCode.ServerFailure,
                Answers = time > 0 && status == DnsResponseCode.NoError ? new[] { new DnsAnswer { Name = name, Type = DnsRecordType.A, TTL = 60, DataRaw = "192.0.2.80" } } : Array.Empty<DnsAnswer>()
            }
        }));

    private static DnsBenchmarkSummary Create(ResolverQueryAttemptResult[] attempts) => DnsBenchmarkSummary.Create(attempts, Current);

    private static string Render(DnsBenchmarkSummary summary) =>
        Terminal.RenderText(DnsBenchmarkConsoleView.Build(summary), TerminalProfile.Fixed(110, 60, ColorDepth.None, GlyphTier.Ascii));
}
