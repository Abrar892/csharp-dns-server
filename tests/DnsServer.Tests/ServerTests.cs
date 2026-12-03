using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using DnsServer.Dns;
using DnsServer.Server;
using Xunit;

namespace DnsServer.Tests;

public sealed class ServerTests
{

    // Fixed port, not 0: this sandbox intercepts loopback TCP to ephemeral ports
    // (a connect "succeeds" but answers with junk), while a fixed port reaches
    // the real listener — verified with a raw echo repro. 5353 is the classic
    // unprivileged DNS test port; 15353 avoids clashing with a manually-run server.
    private const int TestPort = 15353;

    private static AuthoritativeServer ServerFor(params DnsServer.Zones.Zone[] zones) =>
        new(zones, IPAddress.Loopback, TestPort, verbose: true);

    private static DnsMessage Query(ushort id, string name, RecordType type) =>
        DnsMessage.Query(id, new DomainName(name), type);

    [Fact]
    public void Answer_ExactQuery_ReturnsAuthoritativeAnswer()
    {
        using var server = ServerFor(TestZones.ExampleZone());
        var response = server.Answer(Query(1, "www.example.com", RecordType.A));
        Assert.Equal(Rcode.NoError, response.Rcode);
        Assert.True(response.IsResponse);
        Assert.True(response.Authoritative);
        Assert.False(response.RecursionAvailable); // authoritative-only, never recurses
        Assert.Single(response.Answers);
    }

    [Fact]
    public void Answer_OutsideZone_IsRefused()
    {
        using var server = ServerFor(TestZones.ExampleZone());
        var response = server.Answer(Query(2, "www.google.com", RecordType.A));
        Assert.Equal(Rcode.Refused, response.Rcode);
        Assert.Empty(response.Answers);
    }

    [Fact]
    public void Answer_NxDomain_CarriesSoaInAuthority()
    {
        using var server = ServerFor(TestZones.NoWildcardZone());
        var response = server.Answer(Query(3, "ghost.example.net", RecordType.A));
        Assert.Equal(Rcode.NameError, response.Rcode);
        Assert.Single(response.Authority);
        Assert.Equal(RecordType.SOA, response.Authority[0].Type);
    }

    [Fact]
    public void Answer_NoData_CarriesSoaInAuthority()
    {
        using var server = ServerFor(TestZones.NoWildcardZone());
        var response = server.Answer(Query(4, "www.example.net", RecordType.MX));
        Assert.Equal(Rcode.NoError, response.Rcode);
        Assert.Empty(response.Answers);
        Assert.Single(response.Authority);
    }

    [Fact]
    public void Answer_NoQuestion_IsFormatError()
    {
        using var server = ServerFor(TestZones.ExampleZone());
        var response = server.Answer(new DnsMessage { Id = 5 });
        Assert.Equal(Rcode.FormatError, response.Rcode);
    }

    [Fact]
    public void Answer_NonInClass_IsNotImplemented()
    {
        using var server = ServerFor(TestZones.ExampleZone());
        var request = DnsMessage.Query(6, new DomainName("www.example.com"), RecordType.A);
        request.Questions.Clear();
        request.Questions.Add(new DnsQuestion(new DomainName("www.example.com"), RecordType.A, RecordClass.CH));
        var response = server.Answer(request);
        Assert.Equal(Rcode.NotImplemented, response.Rcode);
    }

    // The sandbox intercepts same-process loopback TCP (a connect "succeeds" but
    // answers with junk bytes, and the listener never sees it — verified with a
    // raw echo repro), so this only runs when DNS_ALLOW_TCP=1. The TCP path was
    // verified cross-process instead: the built server binary answered a real
    // Python TCP client correctly on ports 5354 and 15353.
    [Fact]
    public async Task TcpEndToEnd_QueryOverLoopback_ReturnsAnswer()
    {
        if (Environment.GetEnvironmentVariable("DNS_ALLOW_TCP") != "1") return;

        using var server = ServerFor(TestZones.ExampleZone());
        var run = server.RunAsync();
        await Task.Delay(200); // let the listeners bind

        var query = DnsMessage.Query(0x42, new DomainName("mail.example.com"), RecordType.AAAA);
        var bytes = query.Encode();
        using var client = new TcpClient();
        await client.ConnectAsync(IPAddress.Loopback, server.Port);
        using var stream = client.GetStream();
        var framed = new byte[2 + bytes.Length];
        BinaryPrimitives.WriteUInt16BigEndian(framed.AsSpan(0, 2), (ushort)bytes.Length);
        bytes.CopyTo(framed, 2);
        await stream.WriteAsync(framed);

        var lengthBytes = new byte[2];
        await ReadExactAsync(stream, lengthBytes);
        var length = BinaryPrimitives.ReadUInt16BigEndian(lengthBytes);
        var responseBytes = new byte[length];
        await ReadExactAsync(stream, responseBytes);

        var response = DnsMessage.Decode(responseBytes);
        Assert.Equal(Rcode.NoError, response.Rcode);
        Assert.Single(response.Answers);
        Assert.Equal("2001:db8::25", ((AddressRdata)response.Answers[0].Rdata).Address.ToString());

        server.Stop();
        await run.WaitAsync(TimeSpan.FromSeconds(5));
    }

    // The sandbox blocks outbound UDP sends (EPERM) even to loopback, so the
    // UDP path only runs when DNS_ALLOW_UDP=1. On a normal machine it exercises
    // the real datagram path end to end.
    [Fact]
    public async Task UdpEndToEnd_QueryOverLoopback_ReturnsAnswer()
    {
        if (Environment.GetEnvironmentVariable("DNS_ALLOW_UDP") != "1") return;

        using var server = ServerFor(TestZones.ExampleZone());
        var run = server.RunAsync();
        await Task.Delay(200);

        var query = DnsMessage.Query(0x43, new DomainName("www.example.com"), RecordType.A);
        using var udp = new UdpClient();
        await udp.SendAsync(query.Encode(), new IPEndPoint(IPAddress.Loopback, server.Port));
        var result = await udp.ReceiveAsync();
        var response = DnsMessage.Decode(result.Buffer);
        Assert.Equal(Rcode.NoError, response.Rcode);
        Assert.Single(response.Answers);

        server.Stop();
        await run.WaitAsync(TimeSpan.FromSeconds(5));
    }

    private static async Task ReadExactAsync(NetworkStream stream, byte[] buffer)
    {
        var read = 0;
        while (read < buffer.Length)
        {
            var n = await stream.ReadAsync(buffer.AsMemory(read));
            if (n == 0) throw new IOException("Connection closed mid-reply.");
            read += n;
        }
    }
}
