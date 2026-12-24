using DnsClientX;
using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;

namespace DomainDetective {
    public partial class DomainHealthCheck {
        /// <summary>
        /// Analyzes a raw SMIMEA record.
        /// </summary>
        /// <param name="smimeaRecord">SMIMEA record text.</param>
        /// <param name="cancellationToken">Token to cancel the operation.</param>
        public Task CheckSMIMEA(string smimeaRecord, CancellationToken cancellationToken = default) =>
            CompleteDirectCheckAsync(HealthCheckType.SMIMEA, () => CheckSMIMEADirectCore(smimeaRecord, cancellationToken), cancellationToken);

        private async Task CheckSMIMEADirectCore(string smimeaRecord, CancellationToken cancellationToken = default) {
            await SmimeaAnalysis.AnalyzeSMIMEARecords(new List<DnsAnswer> {
                new DnsAnswer {
                    DataRaw = smimeaRecord
                }
            }, _logger);
        }

        /// <summary>
        /// Queries SMIMEA records for an email address.
        /// </summary>
        /// <param name="emailAddress">Email address to query.</param>
        /// <param name="cancellationToken">Token to cancel the operation.</param>
        public Task VerifySMIMEA(string emailAddress, CancellationToken cancellationToken = default) =>
            CompleteDirectCheckAsync(HealthCheckType.SMIMEA, () => VerifySMIMEADirectCore(emailAddress, cancellationToken), cancellationToken, ownerDomain: emailAddress);

        private async Task VerifySMIMEADirectCore(string emailAddress, CancellationToken cancellationToken = default) {
            if (string.IsNullOrWhiteSpace(emailAddress)) {
                throw new ArgumentNullException(nameof(emailAddress));
            }

            var name = SMIMEAAnalysis.GetQueryName(emailAddress);
            SmimeaAnalysis = new SMIMEAAnalysis();
            SmimeaAnalysis.Subject = emailAddress;
            var records = await DnsConfiguration.QueryPolicyDNS(name, DnsRecordType.SMIMEA, cancellationToken: cancellationToken);
            if (records.Any()) {
                await SmimeaAnalysis.AnalyzeSMIMEARecords(records, _logger);
            } else {
                _logger.WriteWarningCode(SmimeaCodes.NoRecords, "No SMIMEA records found.");
            }
        }
    }
}
