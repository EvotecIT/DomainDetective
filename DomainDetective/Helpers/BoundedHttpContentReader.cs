using DnsClientX;
using System;
using System.IO;
using System.Net.Http;
using System.Threading;
using System.Threading.Tasks;

namespace DomainDetective.Helpers;

/// <summary>Reads complete evidence within a strict byte bound and releases its stream on cancellation.</summary>
internal static class BoundedHttpContentReader {
    /// <summary>Reads a body received after its headers as text. The timeout covers the body, which <see cref="HttpClient.Timeout"/> does not.</summary>
    internal static async Task<string> ReadTextAsync(HttpContent content, int maxBytes, TimeSpan timeout, CancellationToken cancellationToken) {
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        if (timeout != Timeout.InfiniteTimeSpan) {
            deadline.CancelAfter(timeout);
        }
        try {
            byte[] bytes = await ReadAsync(content, maxBytes, deadline.Token).ConfigureAwait(false);
            return await DecodeAsync(bytes, content).ConfigureAwait(false);
        } catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested) {
            throw new HttpRequestException("The response body timed out.");
        }
    }

    /// <summary>Decodes a body with the charset or byte order mark of its response.</summary>
    internal static async Task<string> DecodeAsync(byte[] bytes, HttpContent source) {
        using var buffered = new ByteArrayContent(bytes);
        buffered.Headers.ContentType = source.Headers.ContentType;
        return await buffered.ReadAsStringAsync().ConfigureAwait(false);
    }

    internal static async Task<byte[]> ReadAsync(HttpContent content, int maxBytes, CancellationToken cancellationToken) {
        cancellationToken.ThrowIfCancellationRequested();
        if (content.Headers.ContentLength is long length && length > maxBytes) throw new HttpRequestException("Evidence exceeds the response byte limit.");
        using Stream stream = await content.ReadAsStreamAsync().WaitWithCancellation(cancellationToken).ConfigureAwait(false);
        using var output = new MemoryStream();
        var buffer = new byte[(int)Math.Min(81920L, (long)maxBytes + 1)];
        while (true) {
            Task<int> reading = stream.ReadAsync(buffer, 0, buffer.Length, cancellationToken);
            int read;
            try {
                read = await reading.WaitWithCancellation(cancellationToken).ConfigureAwait(false);
            } catch (OperationCanceledException) {
                _ = reading.ContinueWith(static task => { _ = task.Exception; }, CancellationToken.None,
                    TaskContinuationOptions.OnlyOnFaulted | TaskContinuationOptions.ExecuteSynchronously, TaskScheduler.Default);
                throw;
            }
            if (read == 0) return output.ToArray();
            if (output.Length + read > maxBytes) throw new HttpRequestException("Evidence exceeds the response byte limit.");
            output.Write(buffer, 0, read);
        }
    }
}
