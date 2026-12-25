using System.Buffers.Binary;
using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Text;
using DnsClientX;

namespace TerminalFrames;

/// <summary>Answers DNS questions over UDP on this computer from the example zone, for commands that insist on a real server.</summary>
internal sealed class ExampleDnsServer : IDisposable {
    /// <summary>The port in the commands the page shows.</summary>
    private const int Port = 5300;

    private readonly Dictionary<string, DnsAnswer[]> _zone;
    private readonly UdpClient _socket = new(new IPEndPoint(IPAddress.Loopback, Port));
    private readonly CancellationTokenSource _stop = new();
    private readonly Task _loop;

    internal ExampleDnsServer(string zoneFile) {
        _zone = ExampleData.ReadZone(zoneFile);
        _loop = Task.Run(AnswerAsync);
    }

    public void Dispose() {
        _stop.Cancel();
        _loop.GetAwaiter().GetResult();
        _socket.Dispose();
        _stop.Dispose();
    }

    private async Task AnswerAsync() {
        while (!_stop.IsCancellationRequested) {
            try {
                UdpReceiveResult question = await _socket.ReceiveAsync(_stop.Token).ConfigureAwait(false);
                await _socket.SendAsync(Reply(question.Buffer), question.RemoteEndPoint, _stop.Token).ConfigureAwait(false);
            } catch (OperationCanceledException) {
                return;
            }
        }
    }

    private byte[] Reply(byte[] question) {
        int end = 12;
        var labels = new List<string>();
        while (question[end] != 0) {
            labels.Add(Encoding.ASCII.GetString(question, end + 1, question[end]));
            end += question[end] + 1;
        }
        var type = (DnsRecordType)BinaryPrimitives.ReadUInt16BigEndian(question.AsSpan(end + 1));
        end += 5;
        DnsAnswer[] answers = ExampleData.Find(_zone, string.Join('.', labels), type);

        var reply = new List<byte>(question[..end]);
        // Response, authoritative, recursion desired and available; one question and the answers.
        byte[] header = { 0x85, 0x80, 0, 1, 0, (byte)answers.Length, 0, 0, 0, 0 };
        for (int i = 0; i < header.Length; i++) {
            reply[i + 2] = header[i];
        }
        foreach (DnsAnswer answer in answers) {
            byte[] data = Data(type, answer.DataRaw);
            reply.AddRange(new byte[] { 0xC0, 12 });
            Add16(reply, (int)type);
            Add16(reply, 1);
            Add32(reply, (uint)answer.TTL);
            Add16(reply, data.Length);
            reply.AddRange(data);
        }
        return reply.ToArray();
    }

    private static byte[] Data(DnsRecordType type, string value) {
        var data = new List<byte>();
        string[] parts = value.Split(' ');
        switch (type) {
            case DnsRecordType.A or DnsRecordType.AAAA:
                return IPAddress.Parse(value).GetAddressBytes();
            case DnsRecordType.NS:
                AddName(data, value);
                break;
            case DnsRecordType.MX:
                Add16(data, int.Parse(parts[0], CultureInfo.InvariantCulture));
                AddName(data, parts[1]);
                break;
            case DnsRecordType.SOA:
                AddName(data, parts[0]);
                AddName(data, parts[1]);
                foreach (string number in parts[2..]) {
                    Add32(data, uint.Parse(number, CultureInfo.InvariantCulture));
                }
                break;
            case DnsRecordType.TXT:
                foreach (char[] chunk in value.Chunk(255)) {
                    AddText(data, new string(chunk));
                }
                break;
            case DnsRecordType.CAA:
                data.Add(byte.Parse(parts[0], CultureInfo.InvariantCulture));
                AddText(data, parts[1]);
                data.AddRange(Encoding.ASCII.GetBytes(parts[2].Trim('"')));
                break;
            default:
                throw new NotSupportedException($"The example server cannot write {type} records.");
        }
        return data.ToArray();
    }

    private static void AddName(List<byte> target, string name) {
        foreach (string label in name.TrimEnd('.').Split('.')) {
            AddText(target, label);
        }
        target.Add(0);
    }

    private static void AddText(List<byte> target, string text) {
        target.Add((byte)text.Length);
        target.AddRange(Encoding.ASCII.GetBytes(text));
    }

    private static void Add16(List<byte> target, int value) {
        target.Add((byte)(value >> 8));
        target.Add((byte)value);
    }

    private static void Add32(List<byte> target, uint value) {
        Add16(target, (int)(value >> 16));
        Add16(target, (int)(value & 0xFFFF));
    }
}
