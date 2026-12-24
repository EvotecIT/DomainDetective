using System.Threading;
using System.Threading.Tasks;

namespace DomainDetective.CLI {
    /// <summary>
    /// Settings for <see cref="TestSmimeaCommand"/>.
    /// </summary>
    internal sealed class TestSmimeaSettings {
        /// <summary>Email address to test.</summary>
        public string Email { get; set; } = string.Empty;
    }

    /// <summary>
    /// Validates S/MIMEA records for a mailbox.
    /// </summary>
    internal sealed class TestSmimeaCommand {
        /// <inheritdoc/>
        public async Task<int> ExecuteAsync(TestSmimeaSettings settings, CancellationToken cancellationToken) {
            var hc = new DomainHealthCheck();
            var email = settings.Email;
            var at = email.IndexOf('@');
            if (at > 0) {
                var local = email[..at];
                var domain = email[(at + 1)..];
                email = $"{local}@{CliHelpers.ToAscii(domain)}";
            }
            await hc.VerifySMIMEA(email, cancellationToken);
            SecurityReportView.WriteCheck(DomainDetective.Views.Converters.Convert(hc.SmimeaAnalysis), settings.Email);
            return 0;
        }
    }
}
