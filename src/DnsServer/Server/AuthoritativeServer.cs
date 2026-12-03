using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using DnsServer.Dns;
using DnsServer.Zones;

namespace DnsServer.Server;

/// <summary>Runtime counters, printed on shutdown and exposed to the CLI.</summary>
public sealed class ServerMetrics
{
    private long _queries;
    private long _udp;
    private long _tcp;
    private long _nxdomain;
    private long _refused;
    private long _errors;
    private readonly Dictionary<RecordType, long> _byType = new();

    public DateTimeOffset StartedAt { get; } = DateTimeOffset.UtcNow;
    public long Queries => Interlocked.Read(ref _queries);
    public long Udp => Interlocked.Read(ref _udp);
    public long Tcp => Interlocked.Read(ref _tcp);
    public long NxDomain => Interlocked.Read(ref _nxdomain);
    public long Refused => Interlocked.Read(ref _refused);
    public long Errors => Interlocked.Read(ref _errors);

    public void Record(DnsMessage request, DnsMessage response, bool overTcp)
    {
        Interlocked.Increment(ref _queries);
        if (overTcp) Interlocked.Increment(ref _tcp); else Interlocked.Increment(ref _udp);
        if (response.Rcode == Rcode.NameError) Interlocked.Increment(ref _nxdomain);
        if (response.Rcode == Rcode.Refused) Interlocked.Increment(ref _refused);
        if (request.Questions.Count > 0)
            lock (_byType)
                _byType[request.Questions[0].Type] = _byType.GetValueOrDefault(request.Questions[0].Type) + 1;
    }

    public void RecordError() => Interlocked.Increment(ref _errors);

    public IReadOnlyDictionary<RecordType, long> ByType
    {
        get { lock (_byType) return new Dictionary<RecordType, long>(_byType); }
    }

    public override string ToString()
    {
        var uptime = DateTimeOffset.UtcNow - StartedAt;
        var types = string.Join(", ", ByType.OrderByDescending(kv => kv.Value).Select(kv => $"{kv.Key}={kv.Value}"));
        return $"uptime {uptime:hh\\:mm\\:ss} · queries {Queries} (UDP {Udp}, TCP {Tcp}) · " +
               $"NXDOMAIN {NxDomain} · REFUSED {Refused} · errors {Errors}" +
               (types.Length > 0 ? $" · by type: {types}" : "");
    }
}

/// <summary>
/// Authoritative-only DNS server. It answers from the zones it was loaded with
/// and never recurses: a query outside every loaded zone gets REFUSED, and a
/// query inside a zone but for a missing name gets NXDOMAIN with the SOA in the
/// authority section. UDP and TCP are served concurrently; oversized UDP replies
/// set the TC bit so the client retries over TCP (RFC 1035 §4.2.2).
/// </summary>
public sealed class AuthoritativeServer : IDisposable
{
    private const int MaxUdpWithoutEdns = 512;

    private readonly IReadOnlyList<Zone> _zones;
    private readonly IPEndPoint _endpoint;
    private readonly bool _verbose;
    private readonly UdpClient _udp;
    private readonly TcpListener _tcp;
    private readonly CancellationTokenSource _cts = new();
    private readonly List<Task> _workers = new();

    public ServerMetrics Metrics { get; } = new();

    public AuthoritativeServer(IReadOnlyList<Zone> zones, IPAddress bind, int port, bool verbose = false)
    {
        _zones = zones;
        _verbose = verbose;
        _udp = new UdpClient(new IPEndPoint(bind, port));
        // Bind TCP to the same port UDP got (matters when port was 0 / ephemeral).
        var actualPort = ((IPEndPoint)_udp.Client.LocalEndPoint!).Port;
        _endpoint = new IPEndPoint(bind, actualPort);
        _tcp = new TcpListener(_endpoint);
    }

    public IReadOnlyList<Zone> Zones => _zones;
    public int Port => ((IPEndPoint)_udp.Client.LocalEndPoint!).Port;

    public async Task RunAsync()
    {
        _tcp.Start();
        Log($"Listening on {_endpoint} (UDP + TCP) for {string.Join(", ", _zones.Select(z => z.Origin))}");
        _workers.Add(UdpLoopAsync());
        _workers.Add(TcpLoopAsync());
        await Task.WhenAll(_workers);
    }

    public void Stop() => _cts.Cancel();

    // --------------------------------------------------------------------- UDP

    private async Task UdpLoopAsync()
    {
        while (!_cts.IsCancellationRequested)
        {
            UdpReceiveResult received;
            try
            {
                received = await _udp.ReceiveAsync(_cts.Token);
            }
            catch (OperationCanceledException) { break; }
            catch (ObjectDisposedException) { break; }
            // Handle each datagram without blocking the receive loop.
            _ = Task.Run(() => HandleDatagramAsync(received.Buffer, received.RemoteEndPoint));
        }
    }

    private async Task HandleDatagramAsync(byte[] datagram, IPEndPoint remote)
    {
        DnsMessage? request = null;
        try
        {
            request = DnsMessage.Decode(datagram);
            var response = Answer(request);
            var bytes = response.Encode();
            if (bytes.Length > MaxUdpWithoutEdns && request.EdnsUdpSize == 0)
            {
                // No EDNS: truncate and set TC so the client retries over TCP.
                response = Truncate(response);
                bytes = response.Encode();
            }
            else if (bytes.Length > Math.Max(MaxUdpWithoutEdns, (int)request.EdnsUdpSize) && request.EdnsUdpSize > 0)
            {
                response = Truncate(response);
                bytes = response.Encode();
            }
            await _udp.SendAsync(bytes, remote);
            Metrics.Record(request, response, overTcp: false);
            if (_verbose) Log($"{remote} UDP {Describe(request)} -> {response.Rcode} ({bytes.Length} bytes)");
        }
        catch (Exception ex) when (ex is InvalidDataException or IndexOutOfRangeException or ArgumentException)
        {
            Metrics.RecordError();
            if (_verbose) Log($"{remote} UDP malformed query ({ex.Message})");
            // A malformed query gets no reply — there is no safe response to send.
        }
        catch (Exception ex)
        {
            Metrics.RecordError();
            Log($"{remote} UDP error: {ex.Message}");
        }
    }

    // --------------------------------------------------------------------- TCP

    private async Task TcpLoopAsync()
    {
        while (!_cts.IsCancellationRequested)
        {
            TcpClient client;
            try
            {
                client = await _tcp.AcceptTcpClientAsync(_cts.Token);
            }
            catch (OperationCanceledException) { break; }
            catch (ObjectDisposedException) { break; }
            _ = Task.Run(() => HandleTcpClientAsync(client));
        }
    }

    private async Task HandleTcpClientAsync(TcpClient client)
    {
        using var _ = client;
        var remote = (IPEndPoint)client.Client.RemoteEndPoint!;
        try
        {
            using var stream = client.GetStream();
            var lengthBytes = new byte[2];
            while (!_cts.IsCancellationRequested)
            {
                if (!await ReadExactAsync(stream, lengthBytes)) return;
                var length = BinaryPrimitives.ReadUInt16BigEndian(lengthBytes);
                var query = new byte[length];
                if (!await ReadExactAsync(stream, query)) return;
                var request = DnsMessage.Decode(query);
                var response = Answer(request);
                var bytes = response.Encode();
                var framed = new byte[2 + bytes.Length];
                BinaryPrimitives.WriteUInt16BigEndian(framed.AsSpan(0, 2), (ushort)bytes.Length);
                bytes.CopyTo(framed, 2);
                await stream.WriteAsync(framed, _cts.Token);
                Metrics.Record(request, response, overTcp: true);
                if (_verbose) Log($"{remote} TCP {Describe(request)} -> {response.Rcode} ({bytes.Length} bytes)");
            }
        }
        catch (Exception ex) when (ex is InvalidDataException or IOException)
        {
            Metrics.RecordError();
            if (_verbose) Log($"{remote} TCP error: {ex.Message}");
        }
        catch (Exception ex)
        {
            // Never let one bad connection fault the accept loop's worker task.
            Metrics.RecordError();
            Log($"{remote} TCP unexpected error: {ex.GetType().Name}: {ex.Message}");
        }
    }

    private async Task<bool> ReadExactAsync(NetworkStream stream, byte[] buffer)
    {
        var read = 0;
        while (read < buffer.Length)
        {
            var n = await stream.ReadAsync(buffer.AsMemory(read), _cts.Token);
            if (n == 0) return false; // client closed the connection
            read += n;
        }
        return true;
    }

    // ------------------------------------------------------------- query logic

    /// <summary>Builds the authoritative answer for one decoded query message.</summary>
    public DnsMessage Answer(DnsMessage request)
    {
        var response = new DnsMessage
        {
            Id = request.Id,
            IsResponse = true,
            Opcode = request.Opcode,
            Authoritative = true,
            RecursionDesired = request.RecursionDesired,
            RecursionAvailable = false, // authoritative-only: we never recurse
        };

        if (request.Opcode != 0)
        {
            response.Rcode = Rcode.NotImplemented;
            return response;
        }
        if (request.Questions.Count == 0)
        {
            response.Rcode = Rcode.FormatError;
            return response;
        }

        var question = request.Questions[0];
        response.Questions.Add(question);

        if (question.Class != RecordClass.IN)
        {
            response.Rcode = Rcode.NotImplemented;
            return response;
        }

        var zone = _zones.FirstOrDefault(z => z.Serves(question.Name));
        if (zone is null)
        {
            response.Rcode = Rcode.Refused; // not authoritative for this name
            return response;
        }

        var result = zone.Lookup(question.Name, question.Type);
        response.Rcode = result.Rcode;
        response.Answers.AddRange(result.Answers);
        // NXDOMAIN, NODATA and SERVFAIL all carry the zone SOA in the authority
        // section so the client knows how long to cache the negative answer.
        if (result.Soa is not null && (result.Rcode != Rcode.NoError || result.Answers.Count == 0))
            response.Authority.Add(result.Soa);
        return response;
    }

    /// <summary>Header + question only, with the TC bit set (RFC 1035 §4.2.2).</summary>
    private static DnsMessage Truncate(DnsMessage response)
    {
        var truncated = new DnsMessage
        {
            Id = response.Id,
            IsResponse = true,
            Opcode = response.Opcode,
            Authoritative = true,
            Truncated = true,
            RecursionDesired = response.RecursionDesired,
            Rcode = response.Rcode,
        };
        truncated.Questions.AddRange(response.Questions);
        return truncated;
    }

    private static string Describe(DnsMessage request) =>
        request.Questions.Count > 0
            ? $"{request.Questions[0].Name} {request.Questions[0].Type}"
            : "(no question)";

    private void Log(string message) => Console.WriteLine($"[{DateTimeOffset.UtcNow:HH:mm:ss}] {message}");

    public void Dispose()
    {
        _cts.Cancel();
        _udp.Dispose();
        _tcp.Stop();
        _cts.Dispose();
    }
}
