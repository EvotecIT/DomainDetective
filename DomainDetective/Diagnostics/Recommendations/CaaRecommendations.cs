using System.Collections.Generic;

namespace DomainDetective.Recommendations;

internal sealed class CaaRecommendations : IRecommendationProvider {
    public void Register(IDictionary<string, RecommendationAdvice> map) {
        map[CaaCodes.ReservedFlagBits] = new RecommendationAdvice {
            Code = CaaCodes.ReservedFlagBits,
            Title = "CAA flags use reserved bits",
            Why = "Non-standard flags may be ignored or cause issuance problems.",
            How = "Use only the critical bit (128) when required; otherwise 0.",
            Links = new [] { "https://www.rfc-editor.org/rfc/rfc8659" },
            Domain = RecommendationDomain.Infrastructure,
            Tags = new [] { "caa", "tls" },
            Impact = "CAs may refuse issuance.",
            Effort = RecommendationEffort.Low,
            Verify = "Check numeric flag field is 0 or 128."
        };

        map[CaaCodes.UnknownCriticalTag] = new RecommendationAdvice {
            Code = CaaCodes.UnknownCriticalTag,
            Title = "Unknown critical CAA tag",
            Why = "Critical unknown tags cause CAs to refuse issuance.",
            How = "Use known tags (issue, issuewild, iodef); avoid marking unknown tags as critical.",
            Links = new [] { "https://www.rfc-editor.org/rfc/rfc8659" },
            Domain = RecommendationDomain.Infrastructure,
            Tags = new [] { "caa", "tls" },
            Impact = "Certificate issuance blocked by CAs.",
            Effort = RecommendationEffort.Low,
            Verify = "Lint CAA tags; ensure critical applies only to supported tags."
        };

        map[CaaCodes.DuplicateIssuers] = new RecommendationAdvice {
            Code = CaaCodes.DuplicateIssuers,
            Title = "Duplicate CAA issuers",
            Why = "Redundant entries add confusion without additional control.",
            How = "Consolidate duplicate 'issue'/'issuewild' entries and keep a minimal set of authorized CAs.",
            Links = new [] { "https://www.rfc-editor.org/rfc/rfc8659" },
            Domain = RecommendationDomain.Infrastructure,
            Tags = new [] { "caa" },
            Impact = "Harder policy management and potential misinterpretations.",
            Effort = RecommendationEffort.Low,
            Verify = "List unique issuers; remove duplicates."
        };

        map[CaaCodes.ValidationMethodsUnknown] = new RecommendationAdvice {
            Code = CaaCodes.ValidationMethodsUnknown,
            Title = "Correct the CAA validation methods",
            Why = "A certificate authority issues only when it can use one of the listed methods. It skips a name it does not know.",
            How = "List methods that your certificate authority supports, such as validationmethods=dns-01,http-01.",
            Links = new [] { "https://www.rfc-editor.org/rfc/rfc8657#section-4" },
            Domain = RecommendationDomain.Infrastructure,
            Tags = new [] { "caa", "tls" },
            Impact = "Renewal fails when no listed method is known.",
            Effort = RecommendationEffort.Low,
            Verify = "Query CAA and compare each method with the documentation of the certificate authority."
        };

        map[CaaCodes.AccountUriInvalid] = new RecommendationAdvice {
            Code = CaaCodes.AccountUriInvalid,
            Title = "Correct the CAA account address",
            Why = "A certificate authority issues only to the account named in accounturi. No account matches a value that is not a URI, or two values at once.",
            How = "Publish the full account URL from your ACME client once per CAA record. Use a separate record for each account.",
            Links = new [] { "https://www.rfc-editor.org/rfc/rfc8657#section-3" },
            Domain = RecommendationDomain.Infrastructure,
            Tags = new [] { "caa", "tls" },
            Impact = "The certificate authority refuses to issue or renew certificates.",
            Effort = RecommendationEffort.Low,
            Verify = "Query CAA and compare accounturi with the account URL in your ACME client."
        };

        map[CaaCodes.PersistentValidationNotChecked] = new RecommendationAdvice {
            Code = CaaCodes.PersistentValidationNotChecked,
            Title = "Standing certificate permissions were not checked",
            Why = "The TXT lookup at _validation-persist failed, so a permission there would go unnoticed.",
            How = "Run the check again. If it keeps failing, check that the name servers answer for this name.",
            Links = new [] { "https://datatracker.ietf.org/doc/draft-ietf-acme-dns-persist/" },
            Domain = RecommendationDomain.Infrastructure,
            Tags = new [] { "caa" }
        };

        map[CaaCodes.PersistentValidationUnusable] = new RecommendationAdvice {
            Code = CaaCodes.PersistentValidationUnusable,
            Title = "Renew or remove the standing certificate permission",
            Why = "Certificate authorities ignore a _validation-persist record that has ended or that they cannot read.",
            How = "Publish the record that your ACME client shows for dns-persist-01, or delete it when you no longer use this method.",
            Links = new [] { "https://datatracker.ietf.org/doc/draft-ietf-acme-dns-persist/" },
            Domain = RecommendationDomain.Infrastructure,
            Tags = new [] { "caa", "tls" },
            Impact = "Renewals that rely on the record fail.",
            Effort = RecommendationEffort.Low,
            Verify = "Query TXT at _validation-persist and renew a certificate with a test run of your ACME client."
        };

        map[CaaCodes.IodefInvalid] = new RecommendationAdvice {
            Code = CaaCodes.IodefInvalid,
            Title = "Correct the CAA report address",
            Why = "Certificate authorities send reports about refused requests only to a URL.",
            How = "Write an email address as mailto:security@example.com, or use an https: address.",
            Links = new [] { "https://www.rfc-editor.org/rfc/rfc8659#section-4.4" },
            Domain = RecommendationDomain.Infrastructure,
            Tags = new [] { "caa", "reporting" },
            Impact = "You do not hear about refused certificate requests.",
            Effort = RecommendationEffort.Low,
            Verify = "Query CAA and confirm that iodef starts with mailto: or https:."
        };

        map[CaaCodes.RecordPresent] = new RecommendationAdvice {
            Code = CaaCodes.RecordPresent,
            Title = "CAA record present",
            Why = "Restricts certificate issuance to specified authorities.",
            How = "Maintain the authorized CA list to match organizational requirements.",
            Links = new [] { "https://www.rfc-editor.org/rfc/rfc8659" },
            Domain = RecommendationDomain.Infrastructure,
            Tags = new [] { "caa", "tls" },
            Impact = "Reduces risk of unauthorized certificates.",
            Effort = RecommendationEffort.Low,
            Verify = "Query CAA records and confirm expected issuers."
        };

        map[CaaCodes.IodefPresent] = new RecommendationAdvice {
            Code = CaaCodes.IodefPresent,
            Title = "CAA reporting endpoint present",
            Why = "Enables CAs to report unauthorized certificate requests.",
            How = "Monitor the listed contact address or URL for CAA violation reports.",
            Links = new [] { "https://www.rfc-editor.org/rfc/rfc8659" },
            Domain = RecommendationDomain.Infrastructure,
            Tags = new [] { "caa", "reporting" },
            Impact = "Provides visibility into certificate issuance attempts.",
            Effort = RecommendationEffort.Low,
            Verify = "CAA record includes an iodef tag with a reachable URI."
        };
    }
}
