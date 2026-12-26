namespace DomainDetective;

internal static class AutodiscoverCodes {
    public const string BudgetExhausted = "AUTODISC.Budget.Exhausted";
    public const string CheckFailed = "AUTODISC.Check.Failed";
    public const string DnsLookupFailed = "AUTODISC.DNS.LookupFailed";
    public const string BadSrvTarget = "AUTODISC.SRV.BadTarget";
    public const string BadAutoconfigTarget = "AUTODISC.Autoconfig.BadTarget";
    public const string BadAutodiscoverTarget = "AUTODISC.Autodiscover.BadTarget";
    public const string Office365FlowFailed = "AUTODISC.Office365.FlowFailed";
    public const string EndpointDiscovered = "AUTODISC.Endpoint.Discovered";
    public const string XmlValid = "AUTODISC.Xml.Valid";
    public const string JsonValid = "AUTODISC.Json.Valid";
}
