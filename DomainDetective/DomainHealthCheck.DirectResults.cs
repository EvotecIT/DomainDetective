using System;
using System.Collections.Generic;
using System.Linq;
using System.Runtime.CompilerServices;
using System.Threading;
using System.Threading.Tasks;

namespace DomainDetective;

public partial class DomainHealthCheck {
    private readonly AsyncLocal<bool> _ownsVerification = new();
    private readonly ConditionalWeakTable<Task, Task> _retainedDirectChecks = new();

    // Public per-check calls can retry a failed full-run owner. Their successful
    // result must replace that owner's failure without clearing another check.
    private Task CompleteDirectCheckAsync(HealthCheckType check, Func<Task> operation,
        CancellationToken cancellationToken = default, string? ownerDomain = null, IEnumerable<string>? ownerDomains = null) {
        if (_ownsVerification.Value) { return operation(); }
        if (VerificationDomain == null && _verificationAdmission.CurrentCount != 0) {
            PrepareDirectRetry(check);
            Task pending;
            using (AssessmentCollector.BeginRun()) { pending = operation(); }
            // Callers that share an in-flight operation must keep sharing one task instance.
            return pending.IsCompleted ? RetainQueryFailureAsync(check, pending, ownerDomain)
                : _retainedDirectChecks.GetValue(pending, task => RetainQueryFailureAsync(check, task, ownerDomain));
        }
        var owners = ownerDomains?.ToArray();
        return CompleteAsync();

        async Task CompleteAsync() {
            await _verificationAdmission.WaitAsync(cancellationToken).ConfigureAwait(false);
            _ownsVerification.Value = true;
            try {
                using var run = AssessmentCollector.BeginRun();
                var version = PrepareDirectRetry(check);
                var existence = ObserveVerificationDomain();
                try {
                    await operation().ConfigureAwait(false);
                } catch (DnsQueryFailureException exception) {
                    ReplaceWithQueryFailure(check, version, ownerDomain, owners, exception);
                    throw;
                } finally {
                    ApplyExistence(version, existence);
                }
                CompleteDirectResult(check, version, ownerDomain, owners);
            } finally {
                DnsConfiguration.SubjectExistence = null;
                _ownsVerification.Value = false;
                _verificationAdmission.Release();
            }
        }
    }

    private Task<T> CompleteDirectCheckAsync<T>(HealthCheckType check, Func<Task<T>> operation,
        CancellationToken cancellationToken = default, string? ownerDomain = null, IEnumerable<string>? ownerDomains = null) {
        if (_ownsVerification.Value) { return operation(); }
        if (VerificationDomain == null && _verificationAdmission.CurrentCount != 0) {
            PrepareDirectRetry(check);
            using (AssessmentCollector.BeginRun()) { return operation(); }
        }
        var owners = ownerDomains?.ToArray();
        return CompleteAsync();

        async Task<T> CompleteAsync() {
            await _verificationAdmission.WaitAsync(cancellationToken).ConfigureAwait(false);
            _ownsVerification.Value = true;
            try {
                using var run = AssessmentCollector.BeginRun();
                var version = PrepareDirectRetry(check);
                var existence = ObserveVerificationDomain();
                T result;
                try {
                    result = await operation().ConfigureAwait(false);
                } finally {
                    ApplyExistence(version, existence);
                }
                CompleteDirectResult(check, version, ownerDomain, owners);
                return result;
            } finally {
                DnsConfiguration.SubjectExistence = null;
                _ownsVerification.Value = false;
                _verificationAdmission.Release();
            }
        }
    }

    // Without a Verify run there is no stored result to repair, but a caller that handles the
    // exception and converts this instance must still be able to tell a failed lookup from absence.
    // Only an answer replaces the earlier failure; a cancelled retry leaves it in place.
    private async Task RetainQueryFailureAsync(HealthCheckType check, Task operation, string? domain) {
        try {
            await operation.ConfigureAwait(false);
            ReplaceRetainedFailure(check, null);
        } catch (DnsQueryFailureException exception) {
            ReplaceRetainedFailure(check, new Assessment {
                Severity = AssessmentSeverity.Error,
                Code = "Verification.Check.Failed",
                Category = check.ToString(),
                Source = nameof(Verify),
                Target = domain,
                Message = $"{check}: {exception.Message}"
            });
            throw;
        }
    }

    private void ReplaceRetainedFailure(HealthCheckType check, Assessment? failure) {
        lock (_executionLock) {
            // A Verify run that started in the meantime owns the stored results.
            if (VerificationDomain != null) { return; }
            // Overloads that forward to each other pass here once per call.
            RemoveCheckFailure(check);
            if (failure == null) { return; }
            _checkFailures[check] = failure;
            Assessments.Add(failure);
        }
    }

    private long PrepareDirectRetry(HealthCheckType check) {
        lock (_executionLock) {
            // A previous run's failed prerequisites cannot answer a fresh retry.
            if (_checkFailures.ContainsKey(check)) { ResetSharedExecutionState(); }
            if (_spfTask?.IsFaulted == true || _spfTask?.IsCanceled == true) { _spfTask = null; }
            if (_mxRecordsTask?.IsFaulted == true || _mxRecordsTask?.IsCanceled == true) { _mxRecordsTask = null; }
            if (_mxHostsTask?.IsFaulted == true || _mxHostsTask?.IsCanceled == true) { _mxHostsTask = null; }
            if (_reverseDnsTask?.IsFaulted == true || _reverseDnsTask?.IsCanceled == true) { _reverseDnsTask = null; }
            if (_daneTask?.IsFaulted == true || _daneTask?.IsCanceled == true) { _daneTask = null; _daneKey = null; }
            if (_smtpTlsTasks != null) {
                foreach (var key in _smtpTlsTasks.Where(pair => pair.Value.IsFaulted || pair.Value.IsCanceled).Select(pair => pair.Key).ToArray()) {
                    _smtpTlsTasks.Remove(key);
                }
            }
            return _executionStateVersion;
        }
    }

    // A direct check may find that the domain has been registered, or removed, since the run.
    private NameExistence? ObserveVerificationDomain() =>
        DnsConfiguration.SubjectExistence = VerificationDomain == null ? null : new NameExistence(VerificationDomain);

    // One conclusive answer about the domain stands, even when a later lookup of the same check failed.
    private void ApplyExistence(long version, NameExistence? existence) {
        lock (_executionLock) {
            if (existence?.Exists is bool exists && OwnsStoredResult(version, null, null)) { DomainExists = exists; }
        }
    }

    private void CompleteDirectResult(HealthCheckType check, long version, string? ownerDomain, string[]? ownerDomains) {
        lock (_executionLock) {
            if (!OwnsStoredResult(version, ownerDomain, ownerDomains)) { return; }
            RemoveCheckFailure(check);
            _completedVerificationChecks.TryAdd(check, 0);
        }
    }

    // The earlier evidence no longer describes the domain once a newer lookup for it failed.
    private void ReplaceWithQueryFailure(HealthCheckType check, long version, string? ownerDomain, string[]? ownerDomains,
        DnsQueryFailureException exception) {
        lock (_executionLock) {
            if (ownerDomain == null && ownerDomains == null || !OwnsStoredResult(version, ownerDomain, ownerDomains)) { return; }
            RemoveCheckFailure(check);
            RecordCheckFailure(check, VerificationDomain!, exception);
            _completedVerificationChecks.TryRemove(check, out _);
        }
    }

    private bool OwnsStoredResult(long version, string? ownerDomain, string[]? ownerDomains) {
        if (VerificationDomain == null || _executionStateVersion != version || _runOperations != null) { return false; }
        if (ownerDomain != null && !IsVerificationOwner(ownerDomain)) { return false; }
        // A mixed or empty target set cannot repair the current domain's
        // failed owner. Raw-record APIs deliberately have no target set.
        return ownerDomains == null || ownerDomains.Length > 0 && ownerDomains.All(IsVerificationOwner);
    }

    private void RemoveCheckFailure(HealthCheckType check) {
        _checkFailures.Remove(check);
        _checkFailureExceptions.Remove(check);
        Assessments.RemoveAll(value => value.Source == nameof(Verify) && value.Category == check.ToString()
            && (value.Code == "Verification.Check.Failed" || value.Code == "Verification.Check.Canceled"));
    }

    private bool IsVerificationOwner(string ownerDomain) {
        // URL- and host-based entry points may include a scheme or explicit port.
        // A direct result for another host cannot satisfy the stored run owner.
        if (!TryOwnerUri(ownerDomain, out var incoming) || !TryOwnerUri(VerificationDomain!, out var stored)) { return false; }
        try {
            if (!string.Equals(NormalizeDomain(incoming!.IdnHost.TrimEnd('.')), NormalizeDomain(stored!.IdnHost.TrimEnd('.')), StringComparison.OrdinalIgnoreCase)) { return false; }
            return incoming.Port == stored.Port || incoming.Port < 0 && stored.Port is 80 or 443 || stored.Port < 0 && incoming.Port is 80 or 443;
        } catch (ArgumentException) { return false; }
    }

    private static bool TryOwnerUri(string value, out Uri? uri) {
        int scheme = value.IndexOf("://", StringComparison.Ordinal);
        // tcp has no implicit port, preserving explicit :80 and :443 too.
        string authority = scheme >= 0 ? value.Substring(scheme + 3) : EndpointHostNormalizer.FormatForUriAuthority(value);
        return Uri.TryCreate("tcp://" + authority, UriKind.Absolute, out uri);
    }
}
