using System;

namespace DomainDetective {
    public partial class BimiAnalysis {
        /// <summary>
        /// Resets analysis state to initial values.
        /// </summary>
        internal void ResetState() {
            BimiRecord = null;
            BimiRecordExists = false;
            StartsCorrectly = false;
            Location = null;
            Authority = null;
            LocationUsesHttps = false;
            AuthorityUsesHttps = false;
            DeclinedToPublish = false;
            InvalidLocation = false;
            SvgFetched = false;
            SvgValid = false;
            SvgInvalidReason = null;
            SvgSizeValid = false;
            DimensionsValid = false;
            ViewBoxValid = false;
            SvgAttributesPresent = false;
            SvgProfileProblems = Array.Empty<string>();
            ValidVmc = false;
            VmcSignedByKnownRoot = false;
            VmcContainsLogo = false;
            VmcCertificate = null;
            VmcProblems = Array.Empty<string>();
            FailureReason = null;
        }

        private static bool IsBimiRecord(string record) {
            var version = record.Split(';')[0].Split(new[] { '=' }, 2);
            return version.Length == 2 && version[0].Trim().Equals("v", StringComparison.OrdinalIgnoreCase)
                && version[1].Trim().Equals("BIMI1", StringComparison.OrdinalIgnoreCase);
        }

        /// <summary>
        /// Parses a BIMI record header and populates basic fields.
        /// </summary>
        /// <param name="record">The raw BIMI record text.</param>
        /// <param name="logger">Logger for warnings.</param>
        internal void ParseBimiHeader(string record, InternalLogger? logger) {
            if (record == null) {
                throw new ArgumentNullException(nameof(record));
            }

            BimiRecord = record;
            StartsCorrectly = IsBimiRecord(record);

            foreach (var part in record.Split(';')) {
                var kv = part.Split(new[] { '=' }, 2);
                if (kv.Length != 2) {
                    continue;
                }

                var key = kv[0].Trim();
                var value = kv[1].Trim();

                switch (key) {
                    case "l":
                        Location = value;
                        // An empty location is how a domain declines to publish a logo.
                        InvalidLocation = value.Length > 0 && !(value.StartsWith("https://", StringComparison.OrdinalIgnoreCase)
                            && (value.EndsWith(".svg", StringComparison.OrdinalIgnoreCase)
                                || value.EndsWith(".svgz", StringComparison.OrdinalIgnoreCase)));
                        if (InvalidLocation) {
                            logger?.WriteWarningCode(BimiCodes.InvalidLocation, "Invalid BIMI indicator location {0}", value);
                        }
                        break;
                    case "a":
                        Authority = value;
                        break;
                }
            }

            var location = Location;
            LocationUsesHttps = location == null || location.Length == 0 || location.StartsWith("https://", StringComparison.OrdinalIgnoreCase);
            var authority = Authority;
            AuthorityUsesHttps = authority == null || authority.Length == 0 || authority.StartsWith("https://", StringComparison.OrdinalIgnoreCase);
            DeclinedToPublish = (location == null || location.Length == 0) && (authority == null || authority.Length == 0);
        }
    }
}
