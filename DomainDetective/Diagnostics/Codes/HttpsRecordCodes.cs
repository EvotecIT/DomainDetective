namespace DomainDetective;

internal static class HttpsRecordCodes {
    public const string QueryFailed = "HTTPSRECORDS.QueryFailed";
    public const string ProbeFailed = "HTTPSRECORDS.ProbeFailed";
    public const string NotPublished = "HTTPSRECORDS.NotPublished";
    public const string Published = "HTTPSRECORDS.Published";
    public const string Malformed = "HTTPSRECORDS.Malformed";
    public const string AliasConflict = "HTTPSRECORDS.Alias.Conflict";
    public const string TargetUnresolved = "HTTPSRECORDS.Target.Unresolved";
    public const string HintMismatch = "HTTPSRECORDS.Hint.Mismatch";
    public const string HintNotPublic = "HTTPSRECORDS.Hint.NotPublic";
    public const string EndpointRefused = "HTTPSRECORDS.Endpoint.Refused";
    public const string Http2NotNegotiated = "HTTPSRECORDS.Http2.NotNegotiated";
    public const string Http3NotAnswered = "HTTPSRECORDS.Http3.NotAnswered";
    public const string Http3Unknown = "HTTPSRECORDS.Http3.Unknown";
    public const string EchPublished = "HTTPSRECORDS.Ech.Published";
    public const string EchMalformed = "HTTPSRECORDS.Ech.Malformed";
    public const string EchUnusable = "HTTPSRECORDS.Ech.Unusable";
    public const string EchPublicNameUntrusted = "HTTPSRECORDS.Ech.PublicNameUntrusted";
}
