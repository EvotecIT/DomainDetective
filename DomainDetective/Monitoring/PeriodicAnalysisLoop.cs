using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Linq;
using System.Runtime.ExceptionServices;
using System.Threading;
using System.Threading.Tasks;

namespace DomainDetective.Monitoring;

/// <summary>Runs an analysis at once and then at every interval, until it is stopped. A failed run is recorded and does not end the loop.</summary>
internal sealed class PeriodicAnalysisLoop {
    private static readonly TimeSpan MaxTaskDelay = TimeSpan.FromMilliseconds(int.MaxValue - 1);
    private readonly object _sync = new();
    private Run? _current;
    private Task _stopping = Task.CompletedTask;
    private Exception? _lastError;

    internal bool IsRunning => Volatile.Read(ref _current) != null;

    /// <summary>Failure of the most recent run, or null when it succeeded.</summary>
    internal Exception? LastError => Volatile.Read(ref _lastError);

    internal Action<Exception>? OnError { get; set; }

    /// <summary>
    /// Starts the loop without waiting. The first run begins once a previous run has ended.
    /// With <paramref name="restart"/> off, a loop that is already running continues.
    /// </summary>
    internal void Start(TimeSpan interval, Func<CancellationToken, Task> analyze, Action? prepare = null, bool restart = true) {
        if (interval < TimeSpan.FromMilliseconds(1)) {
            throw new ArgumentOutOfRangeException(nameof(interval), interval, "The interval must be at least one millisecond.");
        }
        while (true) {
            if (restart) {
                RequestStop();
            }
            lock (_sync) {
                if (_current != null) {
                    if (restart) {
                        continue;
                    }
                    return;
                }
                var cancellation = new CancellationTokenSource();
                CancellationToken token = cancellation.Token;
                Task previous = _stopping;
                _current = new Run(cancellation, Task.Run(() => RunAsync(previous, interval, analyze, prepare, token)));
                return;
            }
        }
    }

    /// <summary>Cancels the current run without waiting for it, so that a callback of that run can call it.</summary>
    internal void RequestStop() =>
        _ = StopAsync().ContinueWith(static stopped => { _ = stopped.Exception; }, CancellationToken.None,
            TaskContinuationOptions.OnlyOnFaulted | TaskContinuationOptions.ExecuteSynchronously, TaskScheduler.Default);

    /// <summary>Cancels the current run and waits until it has ended.</summary>
    internal Task StopAsync() {
        Run run;
        Task stopping;
        var canceled = new TaskCompletionSource<Exception?>(TaskCreationOptions.RunContinuationsAsynchronously);
        lock (_sync) {
            if (_current == null) {
                return _stopping;
            }
            run = _current;
            _current = null;
            stopping = _stopping = DrainAsync(run, canceled.Task);
        }

        Exception? failure = null;
        try {
            run.Cancellation.Cancel();
        } catch (Exception error) {
            failure = error;
        }
        canceled.SetResult(failure);
        return stopping;
    }

    private async Task DrainAsync(Run run, Task<Exception?> canceled) {
        Exception? failure = await canceled.ConfigureAwait(false);
        try {
            await run.Loop.ConfigureAwait(false);
        } finally {
            run.Cancellation.Dispose();
        }
        if (failure != null) {
            var error = new AggregateException("A cancellation callback failed.", failure);
            Report(error);
            throw error;
        }
    }

    private async Task RunAsync(Task previous, TimeSpan interval, Func<CancellationToken, Task> analyze, Action? prepare, CancellationToken token) {
        try {
            await previous.ConfigureAwait(false);
        } catch (AggregateException) {
            // Whoever stopped the previous run was told.
        }

        try {
            // The previous run has ended, so nothing else uses the state that is prepared here.
            prepare?.Invoke();
            token.ThrowIfCancellationRequested();
            var clock = Stopwatch.StartNew();
            while (true) {
                Exception? failure = null;
                try {
                    await analyze(token).ConfigureAwait(false);
                } catch (Exception error) {
                    failure = error;
                }
                token.ThrowIfCancellationRequested();
                Report(failure);
                // Runs stay on the schedule of the first one. A run that takes longer skips the times it missed.
                await DelayAsync(TimeSpan.FromTicks(interval.Ticks - clock.Elapsed.Ticks % interval.Ticks), token).ConfigureAwait(false);
            }
        } catch (OperationCanceledException) when (token.IsCancellationRequested) {
            // The loop was stopped.
        } catch (Exception error) {
            Report(error);
        }
    }

    private static async Task DelayAsync(TimeSpan remaining, CancellationToken token) {
        while (remaining > TimeSpan.Zero) {
            TimeSpan delay = remaining > MaxTaskDelay ? MaxTaskDelay : remaining;
            await Task.Delay(delay, token).ConfigureAwait(false);
            remaining -= delay;
        }
    }

    private void Report(Exception? error) {
        Volatile.Write(ref _lastError, error);
        if (error == null) {
            return;
        }
        try {
            OnError?.Invoke(error);
        } catch {
            // A failing error handler must not end the monitor.
        }
    }

    /// <summary>Throws the only failure as it is, or all of them together.</summary>
    internal static void ThrowIfAny(IReadOnlyCollection<Exception> failures) {
        if (failures.Count == 1) {
            ExceptionDispatchInfo.Capture(failures.First()).Throw();
        }
        if (failures.Count > 1) {
            throw new AggregateException(failures);
        }
    }

    private sealed class Run {
        internal Run(CancellationTokenSource cancellation, Task loop) {
            Cancellation = cancellation;
            Loop = loop;
        }
        internal CancellationTokenSource Cancellation { get; }
        internal Task Loop { get; }
    }
}
