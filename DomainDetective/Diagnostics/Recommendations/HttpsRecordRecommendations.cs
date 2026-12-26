using System.Collections.Generic;

namespace DomainDetective.Recommendations;

internal sealed class HttpsRecordRecommendations : IRecommendationProvider {
    public void Register(IDictionary<string, RecommendationAdvice> map) {
        Add(map, HttpsRecordCodes.QueryFailed, "HTTPS records could not be looked up",
            "The name servers or the resolver did not answer, so nothing is known about the records.",
            "Run the check again. If it keeps failing, check that the name servers answer queries for type 65 (HTTPS), because some old ones drop them.",
            "Browsers wait for this lookup too, which can slow down the first visit.", RecommendationEffort.Low,
            "The lookup returns records or an empty answer.");

        Add(map, HttpsRecordCodes.ProbeFailed, "A server from an HTTPS record could not be checked",
            "The connection failed or timed out from here, so the record could not be compared with the server.",
            "Run the check again, or from another network.",
            "It is not known whether browsers can use the record.", RecommendationEffort.Low,
            "The connection succeeds.");

        Add(map, HttpsRecordCodes.NotPublished, "No HTTPS records",
            "The records are optional. They let browsers use HTTPS and HTTP/3 from the first connection and are needed for Encrypted Client Hello.",
            "Publish them if your DNS and web provider support them, for example: example.com. HTTPS 1 . alpn=\"h3,h2\".",
            "Browsers find HTTP/3 only after the first visit.", RecommendationEffort.Low,
            "The lookup for type HTTPS returns a record.");

        Add(map, HttpsRecordCodes.Malformed, "An HTTPS record cannot be used",
            "Browsers ignore a record with an invalid value or a required parameter they do not know.",
            "Correct the record in DNS. If the DNS service does not know the HTTPS type, let it generate the record or remove it.",
            "The settings in the record have no effect.", RecommendationEffort.Low,
            "The record is read without errors.");

        Add(map, HttpsRecordCodes.AliasConflict, "Conflicting alias records",
            "A record with priority 0 is an alias. Browsers follow it and ignore all other HTTPS records of the name.",
            "Keep either one alias record or the records with a priority of 1 and higher.",
            "Browsers may use other settings than intended.", RecommendationEffort.Low,
            "Only one kind of record is published.");

        Add(map, HttpsRecordCodes.TargetUnresolved, "An HTTPS record leads nowhere",
            "Browsers follow the target of the record, and it has no address.",
            "Point the record to a host that exists, or use \".\" when the name itself serves the site.",
            "Browsers can fail to open the site or lose time before they fall back.", RecommendationEffort.Low,
            "The target resolves to an A or AAAA record.");

        Add(map, HttpsRecordCodes.HintMismatch, "Address hints differ from the real addresses",
            "Browsers may connect to the ipv4hint and ipv6hint addresses before they look up the host.",
            "Update the hints when addresses change, or remove them. They are optional.",
            "Visitors can reach an old server.", RecommendationEffort.Low,
            "At least one hint is among the A or AAAA records of the target.");

        Add(map, HttpsRecordCodes.HintNotPublic, "An address hint is not public",
            "Visitors cannot reach a private or reserved address.",
            "Remove the address from the hint.",
            "Browsers lose time, and an internal address is exposed.", RecommendationEffort.Low,
            "All hints are public addresses.");

        Add(map, HttpsRecordCodes.EndpointRefused, "An HTTPS record leads to a closed port",
            "Browsers use the port and address of the record, and nothing accepts connections there.",
            "Start the service on that port or correct the record.",
            "Browsers can fail to open the site or lose time before they fall back.", RecommendationEffort.Medium,
            "The server accepts TLS connections on the port.");

        Add(map, HttpsRecordCodes.Http2NotNegotiated, "HTTP/2 is offered but not used",
            "The record says that the server speaks HTTP/2, and the server chose another protocol.",
            "Enable HTTP/2 on the server, or remove h2 from alpn.",
            "Browsers rely on the record to choose a protocol.", RecommendationEffort.Low,
            "The server negotiates h2.");

        Add(map, HttpsRecordCodes.Http3NotAnswered, "HTTP/3 is offered but not available",
            "The record says that the server speaks HTTP/3, and nothing on that UDP port accepts QUIC version 1.",
            "Enable HTTP/3 on the server and open UDP on the port, or remove h3 from alpn.",
            "Browsers try HTTP/3 first and lose time before they fall back.", RecommendationEffort.Low,
            "The server answers QUIC over UDP.");

        Add(map, HttpsRecordCodes.EchMalformed, "The ECH configuration cannot be read",
            "The value of the ech parameter is damaged or cut off.",
            "Copy the configuration list from the web server or provider again, as Base64 and on one line.",
            "Browsers may refuse the record or connect without hiding the host name.", RecommendationEffort.Low,
            "The configuration is read without errors.");

        Add(map, HttpsRecordCodes.EchUnusable, "No usable ECH configuration",
            "Browsers need version 0xfe0d with a key mechanism they know, such as X25519.",
            "Generate the keys with a current version of the web server.",
            "The host name stays visible to the network.", RecommendationEffort.Medium,
            "One configuration has version 0xfe0d and an X25519 key.");

        Add(map, HttpsRecordCodes.EchPublicNameUntrusted, "No certificate for the ECH public name",
            "When a browser has an old key, the server answers with new keys under the public name, and the browser accepts them only with a valid certificate for that name.",
            "Install a certificate for the public name on the same server, or use a public name that its certificate covers.",
            "After a key change, visitors with a cached record cannot open the site.", RecommendationEffort.Medium,
            "The server presents a valid certificate when a client asks for the public name.");
    }

    private static void Add(IDictionary<string, RecommendationAdvice> map, string code, string title, string why, string how,
        string impact, RecommendationEffort effort, string verify) {
        map[code] = new RecommendationAdvice {
            Code = code,
            Title = title,
            Why = why,
            How = how,
            Domain = RecommendationDomain.Infrastructure,
            Tags = new[] { "dns", "https", "ech" },
            Impact = impact,
            Effort = effort,
            Verify = verify
        };
    }
}
