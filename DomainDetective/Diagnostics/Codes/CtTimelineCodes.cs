namespace DomainDetective;

internal static class CtTimelineCodes
{
    public const string QueryFailed = "CTTL.QueryFailed";
    public const string ParseFailed = "CTTL.ParseFailed";
    public const string NoResults = "CTTL.NoResults";
    public const string ResultsPresent = "CTTL.ResultsPresent";
    public const string ResultsCapped = "CTTL.ResultsCapped";
    public const string NoActiveCertificates = "CTTL.NoActiveCertificates";
    public const string HighIssuerDiversity = "CTTL.HighIssuerDiversity";
    public const string HighIssuanceVelocity = "CTTL.HighIssuanceVelocity";
    public const string ManualRenewal = "CTTL.ManualRenewal";
    public const string UnexpectedIssuer = "CTTL.UnexpectedIssuer";
    public const string CaaNotCompared = "CTTL.CaaNotCompared";
}

