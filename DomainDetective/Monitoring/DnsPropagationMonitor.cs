using DnsClientX;
using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;

namespace DomainDetective.Monitoring {
    /// <summary>Monitors DNS propagation discrepancies over time.</summary>
    /// <para>Part of the DomainDetective project.</para>
    /// <remarks>
    /// Regular queries against a set of public resolvers track how quickly
    /// records spread and highlight inconsistent answers. One notification is sent
    /// when the answers start to differ and one when they agree again.
    /// </remarks>
    public class DnsPropagationMonitor {
        /// <summary>Domain to query.</summary>
        public string Domain { get; set; } = string.Empty;

        /// <summary>Record type to check.</summary>
        public DnsRecordType RecordType { get; set; } = DnsRecordType.A;

        /// <summary>Interval between checks.</summary>
        public TimeSpan Interval { get; set; } = TimeSpan.FromMinutes(30);

        /// <summary>Notification sender.</summary>
        public INotificationSender? Notifier { get; set; }

        /// <summary>Configure a webhook notification.</summary>
        public void UseWebhook(string url) {
            Notifier = NotificationSenderFactory.CreateWebhook(url);
        }

        /// <summary>Configure an email notification.</summary>
        public void UseEmail(string smtpHost, int port, bool useSsl, string from, string to, string? username = null, string? password = null) {
            Notifier = NotificationSenderFactory.CreateEmail(smtpHost, port, useSsl, from, to, username, password);
        }

        /// <summary>Configure a custom notification handler.</summary>
        public void UseCustom(Func<string, CancellationToken, Task> handler) {
            Notifier = NotificationSenderFactory.CreateCustom(handler);
        }

        /// <summary>Override query for testing.</summary>
        public Func<IEnumerable<PublicDnsEntry>, CancellationToken, Task<List<DnsPropagationResult>>>? QueryOverride { private get; set; }

        /// <summary>Country filter for builtin servers.</summary>
        public CountryId? Country { get; set; }

        /// <summary>Location filter for builtin servers.</summary>
        public LocationId? Location { get; set; }

        /// <summary>Additional user supplied servers.</summary>
        public ConcurrentBag<PublicDnsEntry> CustomServers { get; } = new();

        /// <summary>Maximum concurrent DNS queries (0 uses <see cref="DnsPropagationAnalysis.DefaultMaxParallelism"/>).</summary>
        public int MaxParallelism { get; set; }

        private readonly DnsPropagationAnalysis _analysis = new();
        private bool _automaticServers;
        private bool _automaticServersFiltered;
        private readonly PeriodicAnalysisLoop _periodic = new();
        private readonly SemaphoreSlim _runLock = new(1, 1);
        private readonly Dictionary<string, string> _lastAnswers = new(StringComparer.Ordinal);
        private (string Domain, DnsRecordType Type) _question;
        private bool _discrepancyReported;

        /// <summary>Indicates whether monitoring is active.</summary>
        public bool IsRunning => _periodic.IsRunning;

        /// <summary>Failure of the most recent background run, or null when it succeeded.</summary>
        public Exception? LastError => _periodic.LastError;

        /// <summary>Called when a background run fails. The monitor continues with the next run.</summary>
        public Action<Exception>? OnError {
            get => _periodic.OnError;
            set => _periodic.OnError = value;
        }

        /// <summary>Adds a custom DNS server.</summary>
        /// <param name="entry">Server entry.</param>
        public void AddServer(PublicDnsEntry entry) {
            if (entry != null) {
                CustomServers.Add(entry);
            }
        }

        /// <summary>Starts the monitor. A monitor that is already running starts again.</summary>
        public void Start() => _periodic.Start(Interval, RunAsync, () => _discrepancyReported = false);

        /// <summary>Requests cancellation of the running check without waiting for it. A notification handler can call it.</summary>
        public void Stop() => _periodic.RequestStop();

        /// <summary>Cancels the running check and waits for it to end. Call outside notification handlers.</summary>
        public Task StopAsync() => _periodic.StopAsync();

        /// <summary>Loads DNS servers from JSON file.</summary>
        /// <param name="filePath">Path to server list. If null or empty the default set of well-known resolvers is loaded, or the whole builtin list when <see cref="Country"/> or <see cref="Location"/> is set.</param>
        public void LoadServers(string? filePath) {
            if (filePath == null || string.IsNullOrWhiteSpace(filePath)) {
                _automaticServers = true;
                LoadAutomaticServers();
            } else {
                _automaticServers = false;
                _analysis.LoadServers(filePath, clearExisting: true);
            }
        }

        /// <summary>Loads DNS servers from the embedded list.</summary>
        public void LoadBuiltinServers() {
            _automaticServers = false;
            _analysis.LoadBuiltinServers();
        }

        // The filters can change after the servers were loaded, and the default set covers only a few countries.
        private void LoadAutomaticServers() {
            bool filtered = Country.HasValue || Location.HasValue;
            if (filtered) {
                _analysis.LoadBuiltinServers();
            } else {
                _analysis.LoadDefaultServers();
            }
            _automaticServersFiltered = filtered;
        }

        /// <summary>Runs a single propagation check.</summary>
        public async Task RunAsync(CancellationToken ct = default) {
            await _runLock.WaitAsync(ct).ConfigureAwait(false);
            try {
                await CheckAsync(ct).ConfigureAwait(false);
            } finally {
                _runLock.Release();
            }
        }

        private async Task CheckAsync(CancellationToken ct) {
            if (_automaticServers && _automaticServersFiltered != (Country.HasValue || Location.HasValue)) {
                LoadAutomaticServers();
            }
            IEnumerable<PublicDnsEntry> servers = _analysis.FilterServers(Country, Location);
            servers = servers.Concat(CustomServers.Where(s => s.Enabled));
            var serverList = servers.ToList();
            var question = (Domain, RecordType);
            if (_question != question) {
                // What was seen and reported belongs to the previous question.
                _question = question;
                _lastAnswers.Clear();
                _discrepancyReported = false;
            }
            var results = QueryOverride != null
                ? await QueryOverride(serverList, ct).ConfigureAwait(false)
                : await _analysis.QueryAsync(question.Domain, question.RecordType, serverList, ct, null, MaxParallelism).ConfigureAwait(false);
            ct.ThrowIfCancellationRequested();
            // "No such record" is an answer too: while a new record spreads, some servers have it and others do not.
            var answers = results.Where(result => result.Answered)
                .Select(result => (Server: result.Server.IPAddress.ToString(), Records: DnsPropagationAnalysis.AnswerKey(result.Records ?? Array.Empty<string>()))).ToList();
            int different = answers.Select(answer => answer.Records).Distinct(StringComparer.Ordinal).Count();
            bool discrepancy = different > 1;
            // A server that stopped answering counts with its last answer: silence does not show that it agrees now.
            var asked = new HashSet<string>(results.Select(result => result.Server.IPAddress.ToString()), StringComparer.Ordinal);
            foreach (string removed in _lastAnswers.Keys.Where(server => !asked.Contains(server)).ToArray()) {
                _lastAnswers.Remove(removed);
            }
            foreach (var (server, records) in answers) {
                _lastAnswers[server] = records;
            }
            bool consistent = different == 1 && _lastAnswers.Count > 1
                && _lastAnswers.Values.Distinct(StringComparer.Ordinal).Count() == 1;
            if (Notifier is not { } notifier || !(_discrepancyReported ? consistent : discrepancy)) {
                return;
            }
            await notifier.SendAsync(discrepancy
                ? $"Propagation discrepancy for {question.Domain} ({question.RecordType})"
                : $"Propagation consistent again for {question.Domain} ({question.RecordType})", ct).ConfigureAwait(false);
            // Set only after the message was sent, so a failed notification is sent again.
            _discrepancyReported = discrepancy;
        }
    }
}
