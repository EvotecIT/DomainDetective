namespace DomainDetective;

internal static class ReverseDnsCodes {
    public const string TruncatedNoRecords = "RDNS.Truncated.NoRecords";
    public const string MalformedPtr = "RDNS.PTR.Malformed";
    public const string ForwardMismatch = "RDNS.PTR.ForwardMismatch";
    public const string ForwardLookupFailed = "RDNS.PTR.ForwardLookupFailed";
    public const string SharedCloudManyToOne = "RDNS.PTR.SharedCloudManyToOne";
    public const string PtrRecordPresent = "RDNS.Success.PtrPresent";
    public const string PtrMatchesMx = "RDNS.Success.PtrMatchesMX";
    public const string ForwardConfirmed = "RDNS.Success.ForwardConfirmed";
}
