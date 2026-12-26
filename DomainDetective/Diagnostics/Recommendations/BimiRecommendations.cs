using System.Collections.Generic;

namespace DomainDetective.Recommendations;

internal sealed class BimiRecommendations : IRecommendationProvider {
    public void Register(IDictionary<string, RecommendationAdvice> map) {
        map[BimiCodes.MissingRecord] = new RecommendationAdvice {
            Code = BimiCodes.MissingRecord,
            Title = "Publish a BIMI record",
            Why = "Without BIMI, supported receivers will not display your brand logo.",
            How = "Add a TXT at default._bimi.example.com with v=BIMI1; l=https://.../logo.svg; optionally a=https://.../vmc.pem.",
            Links = new [] { "https://bimigroup.org/" },
            Domain = RecommendationDomain.Branding,
            Tags = new [] { "bimi", "dns" },
            Impact = "No brand indicator in inboxes.",
            Effort = RecommendationEffort.Low,
            Verify = "dig TXT default._bimi.example.com returns a v=BIMI1 record."
        };

        map[BimiCodes.VmcRejected] = new RecommendationAdvice {
            Code = BimiCodes.VmcRejected,
            Title = "Replace the BIMI certificate",
            Why = "Gmail and Apple Mail show the logo only with a current mark certificate that names the domain and comes from a mark certificate authority.",
            How = "Order or renew the mark certificate for this domain and publish it with its issuer certificates at the a= address.",
            Domain = RecommendationDomain.Branding,
            Tags = new [] { "bimi", "certificate" },
            Impact = "The logo is not shown."
        };
        map[BimiCodes.MultipleRecords] = new RecommendationAdvice {
            Code = BimiCodes.MultipleRecords,
            Title = "Publish one BIMI record",
            Why = "Receivers ignore BIMI when a selector has more than one record.",
            How = "Remove all but one TXT record that starts with v=BIMI1.",
            Domain = RecommendationDomain.Branding,
            Tags = new [] { "bimi", "dns" },
            Impact = "The logo is not shown."
        };
        map[BimiCodes.StartsInvalid] = new RecommendationAdvice {
            Code = BimiCodes.StartsInvalid,
            Title = "Fix BIMI version tag",
            Why = "BIMI records must begin with v=BIMI1 to be recognized.",
            How = "Ensure the TXT starts with v=BIMI1 and includes 'l=' (and optionally 'a=').",
            Links = new [] { "https://bimigroup.org/" },
            Domain = RecommendationDomain.Branding,
            Tags = new [] { "bimi" },
            Impact = "Record ignored by receivers.",
            Effort = RecommendationEffort.Low,
            Verify = "Record starts with v=BIMI1."
        };
        map[BimiCodes.InvalidLocation] = new RecommendationAdvice {
            Code = BimiCodes.InvalidLocation,
            Title = "Invalid BIMI location",
            Why = "Receivers cannot retrieve the BIMI indicator; brand logo will not display.",
            How = "Publish 'l=' URL pointing to a valid SVG (or SVGZ) over HTTPS.",
            Links = new [] { "https://bimigroup.org/" },
            Domain = RecommendationDomain.Branding,
            Tags = new [] { "bimi" },
            Impact = "Brand indicators are suppressed in inboxes.",
            Effort = RecommendationEffort.Low,
            Verify = "Check BIMI TXT 'l=' is https and ends with .svg/.svgz."
        };

        map[BimiCodes.LocationNotHttps] = new RecommendationAdvice {
            Code = BimiCodes.LocationNotHttps,
            Title = "BIMI indicator must be served over HTTPS",
            Why = "HTTP indicators are rejected by receivers for security reasons.",
            How = "Host the BIMI SVG at an HTTPS URL with a valid certificate.",
            Links = new [] { "https://bimigroup.org/" },
            Domain = RecommendationDomain.Branding,
            Tags = new [] { "bimi", "https" },
            Impact = "Logo will not be shown.",
            Effort = RecommendationEffort.Low,
            Verify = "Fetch indicator URL via HTTPS; confirm 200 and correct MIME."
        };

        map[BimiCodes.InvalidMimeType] = new RecommendationAdvice {
            Code = BimiCodes.InvalidMimeType,
            Title = "Invalid BIMI indicator MIME type",
            Why = "Receivers expect image/svg+xml (or gzip variant). Incorrect types are rejected.",
            How = "Serve the indicator as 'image/svg+xml' or 'image/svg+xml; charset=utf-8'.",
            Links = new [] { "https://bimigroup.org/" },
            Domain = RecommendationDomain.Branding,
            Tags = new [] { "bimi", "svg" },
            Impact = "Logo rejected by receivers.",
            Effort = RecommendationEffort.Low,
            Verify = "Inspect Content-Type of indicator response."
        };

        map[BimiCodes.SvgTooLarge] = new RecommendationAdvice {
            Code = BimiCodes.SvgTooLarge,
            Title = "BIMI SVG exceeds 32 KB",
            Why = "Large indicators are rejected by receivers.",
            How = "Optimize SVG; remove metadata/whitespace; consider simplified paths to reduce size.",
            Links = new [] { "https://datatracker.ietf.org/doc/html/draft-ietf-bimi-group-00" },
            Domain = RecommendationDomain.Branding,
            Tags = new [] { "bimi", "svg" },
            Impact = "Logo not displayed.",
            Effort = RecommendationEffort.Medium,
            Verify = "Check file size ≤ 32768 bytes."
        };

        map[BimiCodes.SvgMissingAttributes] = new RecommendationAdvice {
            Code = BimiCodes.SvgMissingAttributes,
            Title = "Give the BIMI logo a shape",
            Why = "Without a viewBox or a width and height, mail clients can't tell how to scale the logo.",
            How = "Add a square viewBox, for example 0 0 100 100.",
            Links = new [] { "https://bimigroup.org/" },
            Domain = RecommendationDomain.Branding,
            Tags = new [] { "bimi", "svg" },
            Impact = "Logo may render incorrectly or be rejected.",
            Effort = RecommendationEffort.Low,
            Verify = "Open the SVG and confirm that the viewBox is square."
        };

        map[BimiCodes.SvgWrongDimensions] = new RecommendationAdvice {
            Code = BimiCodes.SvgWrongDimensions,
            Title = "BIMI SVG should be square",
            Why = "Non-square indicators may be cropped or rejected.",
            How = "Use equal width and height and a square viewBox (e.g., 0 0 100 100).",
            Links = new [] { "https://bimigroup.org/" },
            Domain = RecommendationDomain.Branding,
            Tags = new [] { "bimi", "svg" },
            Impact = "Inconsistent rendering across clients.",
            Effort = RecommendationEffort.Low,
            Verify = "Validate width == height and viewBox square."
        };

        map[BimiCodes.SvgWrongViewBox] = new RecommendationAdvice {
            Code = BimiCodes.SvgWrongViewBox,
            Title = "BIMI SVG viewBox should be square",
            Why = "Mail clients show the logo in a square or a circle, so other shapes are cropped or shrunk.",
            How = "Use a viewBox with equal width and height, for example 0 0 100 100, and center the logo in it.",
            Links = new [] { "https://bimigroup.org/creating-bimi-svg-logo-files/" },
            Domain = RecommendationDomain.Branding,
            Tags = new [] { "bimi", "svg" },
            Impact = "The logo looks different across mail clients.",
            Effort = RecommendationEffort.Low,
            Verify = "Confirm that the last two numbers of the viewBox are equal."
        };

        map[BimiCodes.SvgProfile] = new RecommendationAdvice {
            Code = BimiCodes.SvgProfile,
            Title = "Convert the BIMI logo to SVG Tiny PS",
            Why = "Mailbox providers show only logos that follow the SVG Tiny Portable/Secure profile.",
            How = "Set version to 1.2 and baseProfile to tiny-ps, add a title, and remove scripts, animations, embedded images and external links.",
            Links = new [] { "https://bimigroup.org/creating-bimi-svg-logo-files/", "https://datatracker.ietf.org/doc/html/draft-svg-tiny-ps-abrotman" },
            Domain = RecommendationDomain.Branding,
            Tags = new [] { "bimi", "svg" },
            Impact = "The logo is not displayed.",
            Effort = RecommendationEffort.Medium,
            Verify = "Run the check again and confirm that no profile problems are listed."
        };

        map[BimiCodes.SvgValid] = new RecommendationAdvice {
            Code = BimiCodes.SvgValid,
            Title = "BIMI SVG valid",
            Why = "A compliant SVG indicator allows inboxes to display your brand logo.",
            How = "Maintain SVG within BIMI size and dimension requirements.",
            Links = new [] { "https://bimigroup.org/" },
            Domain = RecommendationDomain.Branding,
            Tags = new [] { "bimi", "svg" },
            Impact = "Logo eligible for display.",
            Effort = RecommendationEffort.Low,
            Verify = "SVG passes BIMI validation checks."
        };

        map[BimiCodes.VmcVerified] = new RecommendationAdvice {
            Code = BimiCodes.VmcVerified,
            Title = "BIMI certificate verified",
            Why = "A verified VMC proves logo ownership and is trusted by receivers.",
            How = "Keep the certificate renewed and monitor expiry dates.",
            Links = new [] { "https://bimigroup.org/" },
            Domain = RecommendationDomain.Branding,
            Tags = new [] { "bimi", "vmc" },
            Impact = "Logo can display in supporting inboxes.",
            Effort = RecommendationEffort.Medium,
            Verify = "VMC chain builds to a trusted root."
        };
    }
}
