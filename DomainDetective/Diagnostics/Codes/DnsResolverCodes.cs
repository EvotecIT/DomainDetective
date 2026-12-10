namespace DomainDetective;

internal static class DnsResolverCodes
{
    public const string NoResolvers = "DNSRESOLVERS.NoResolvers";
    public const string ReplyMissing = "DNSRESOLVERS.Reply.Missing";
    public const string ReplyTruncated = "DNSRESOLVERS.Reply.Truncated";
    public const string ReplyFailed = "DNSRESOLVERS.Reply.Failed";
    public const string NameMissing = "DNSRESOLVERS.Name.Missing";
    public const string NameStillResolves = "DNSRESOLVERS.Name.StillResolves";
    public const string PolicyBlocked = "DNSRESOLVERS.Policy.Blocked";
    public const string DnssecFailed = "DNSRESOLVERS.Dnssec.Failed";
    public const string DnssecNotAuthenticated = "DNSRESOLVERS.Dnssec.NotAuthenticated";
    public const string StaleAnswer = "DNSRESOLVERS.Answer.Stale";
    public const string AnswersExpected = "DNSRESOLVERS.Answers.Expected";
}
