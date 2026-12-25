using System;
using System.Collections.Concurrent;
using System.Threading;
using System.Threading.Tasks;

namespace DomainDetective.Helpers;

/// <summary>
/// Owns semantically identical network observations for one verification lifetime.
/// Keys include the consumer policy and cancellation lifetime; independent calls
/// and subsequent scans never inherit an earlier run's results or failures.
/// </summary>
internal sealed class ScanObservations : IDisposable {
    private static readonly AsyncLocal<ScanObservations?> Slot = new();
    private readonly ScanObservations? _previous;
    private readonly ConcurrentDictionary<(Type, object), Lazy<object>> _operations = new();
    private readonly SharedAsyncOperations _networkOperations = new();
    private readonly ConcurrentDictionary<(Type, object), object> _completedNetwork = new();

    internal Task<T> ShareNetworkAsync<T>(object key, Func<CancellationToken, Task<T>> operation, CancellationToken caller) {
        caller.ThrowIfCancellationRequested();
        var typedKey = (typeof(T), key);
        if (_completedNetwork.TryGetValue(typedKey, out var completed)) { return Task.FromResult((T)completed); }
        return _networkOperations.RunAsync(key, async token => {
            if (_completedNetwork.TryGetValue(typedKey, out var prior)) { return (T)prior; }
            var result = await operation(token).ConfigureAwait(false);
            if (result != null) { _completedNetwork.TryAdd(typedKey, result); }
            return result;
        }, caller);
    }

    internal static ScanObservations? Current => Slot.Value;
    internal SemaphoreSlim? DirectDnsAdmission { get; }

    internal ScanObservations(int? directDnsParallelism = null) {
        // Each direct-probe consumer already owns a bounded window. An explicit
        // caller cap coordinates those windows; the default retains their prior
        // combined capacity instead of adding another competing queue.
        DirectDnsAdmission = directDnsParallelism is > 0 ? new SemaphoreSlim(directDnsParallelism.Value) : null;
        _previous = Slot.Value;
        Slot.Value = this;
    }

    private ScanObservations(ScanObservations parent) {
        DirectDnsAdmission = parent.DirectDnsAdmission;
        _previous = parent;
        Slot.Value = this;
    }

    /// <summary>
    /// Starts a scope that asks the network again instead of repeating earlier answers of this scan. The limit on direct
    /// queries still applies. Returns null when no scan is active, because nothing is shared then.
    /// </summary>
    internal static ScanObservations? AskAgain() => Slot.Value is { } current ? new ScanObservations(current) : null;

    internal Task<T> ShareAsync<T>(object key, Func<Task<T>> operation) =>
        (Task<T>)_operations.GetOrAdd((typeof(T), key), _ =>
            new Lazy<object>(() => operation(), LazyThreadSafetyMode.ExecutionAndPublication)).Value;

    public void Dispose() => Slot.Value = _previous;
}
