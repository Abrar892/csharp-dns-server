using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using DnsServer.Dns;

namespace DnsServer.Client;

/// <summary>
/// Minimal DNS client used by the `query` command: one UDP query, one retry,
/// transparent fallback to TCP when the server sets the TC bit.
/// </summary>
public sealed class DnsClient
{
    private static readonly Random Random = new();

    public IPEndPoint Server { get; }
    public TimeSpan Timeout { get; init; } = TimeSpan.FromSeconds(5);

    public DnsClient(IPEndPoint server) => Server = server;

    public async Task<DnsMessage> QueryAsync(DomainName name, RecordType type, CancellationToken ct = default)
    {
        var id = (ushort)Random.Next(0, 65536);
        var query = DnsMessage.Query(id, name, type);
        var bytes = query.Encode();

        using var udp = new UdpClient();
        for (var attempt = 0; attempt < 2; attempt++)
        {
            await udp.SendAsync(bytes, Server);
            using var timeout = new CancellationTokenSource(Timeout);
            using var linked = CancellationTokenSource.CreateLinkedTokenSource(ct, timeout.Token);
            try
            {
                var result = await udp.ReceiveAsync(linked.Token);
                var response = DnsMessage.Decode(result.Buffer);
                if (response.Id != id) continue; // stray reply for another query
                if (response.Truncated) return await QueryTcpAsync(query, ct);
                return response;
            }
            catch (OperationCanceledException) when (timeout.IsCancellationRequested)
            {
                // No reply in time — retry once, then give up below.
            }
        }
        throw new TimeoutException($"No reply from {Server} after 2 attempts.");
    }

    private async Task<DnsMessage> QueryTcpAsync(DnsMessage query, CancellationToken ct)
    {
        using var client = new TcpClient();
        await client.ConnectAsync(Server, ct);
        using var stream = client.GetStream();
        var bytes = query.Encode();
        var framed = new byte[2 + bytes.Length];
        BinaryPrimitives.WriteUInt16BigEndian(framed.AsSpan(0, 2), (ushort)bytes.Length);
        bytes.CopyTo(framed, 2);
        await stream.WriteAsync(framed, ct);

        var lengthBytes = new byte[2];
        await ReadExactAsync(stream, lengthBytes, ct);
        var length = BinaryPrimitives.ReadUInt16BigEndian(lengthBytes);
        var responseBytes = new byte[length];
        await ReadExactAsync(stream, responseBytes, ct);
        return DnsMessage.Decode(responseBytes);
    }

    private static async Task ReadExactAsync(NetworkStream stream, byte[] buffer, CancellationToken ct)
    {
        var read = 0;
        while (read < buffer.Length)
        {
            var n = await stream.ReadAsync(buffer.AsMemory(read), ct);
            if (n == 0) throw new IOException("Server closed the TCP connection mid-reply.");
            read += n;
        }
    }
}
