using System.Net;
using DnsServer.Dns;
using Xunit;

namespace DnsServer.Tests;

public sealed class CodecTests
{
    private static DnsMessage SampleResponse()
    {
        var msg = new DnsMessage
        {
            Id = 0x1234,
            IsResponse = true,
            Authoritative = true,
            RecursionDesired = true,
            Rcode = Rcode.NoError,
        };
        msg.Questions.Add(new DnsQuestion(new DomainName("www.example.com"), RecordType.A));
        msg.Answers.Add(new ResourceRecord
        {
            Name = new DomainName("www.example.com"), Type = RecordType.A, Ttl = 3600,
            Rdata = new AddressRdata(IPAddress.Parse("192.0.2.80")),
        });
        msg.Answers.Add(new ResourceRecord
        {
            Name = new DomainName("www.example.com"), Type = RecordType.AAAA, Ttl = 3600,
            Rdata = new AddressRdata(IPAddress.Parse("2001:db8::80")),
        });
        msg.Answers.Add(new ResourceRecord
        {
            Name = new DomainName("api.example.com"), Type = RecordType.CNAME, Ttl = 3600,
            Rdata = new NameRdata(new DomainName("www.example.com")),
        });
        msg.Answers.Add(new ResourceRecord
        {
            Name = new DomainName("example.com"), Type = RecordType.MX, Ttl = 3600,
            Rdata = new MxRdata(10, new DomainName("mail.example.com")),
        });
        msg.Answers.Add(new ResourceRecord
        {
            Name = new DomainName("example.com"), Type = RecordType.TXT, Ttl = 3600,
            Rdata = new TxtRdata(new[] { "v=spf1 mx -all" }),
        });
        msg.Authority.Add(new ResourceRecord
        {
            Name = new DomainName("example.com"), Type = RecordType.SOA, Ttl = 3600,
            Rdata = new SoaRdata(new DomainName("ns1.example.com"), new DomainName("hostmaster.example.com"),
                2026120301, 7200, 3600, 1209600, 3600),
        });
        msg.Answers.Add(new ResourceRecord
        {
            Name = new DomainName("_sip._tcp.example.com"), Type = RecordType.SRV, Ttl = 3600,
            Rdata = new SrvRdata(10, 60, 5060, new DomainName("sip.example.com")),
        });
        return msg;
    }

    [Fact]
    public void RoundTrip_PreservesEverySectionAndRecord()
    {
        var original = SampleResponse();
        var decoded = DnsMessage.Decode(original.Encode());

        Assert.Equal(original.Id, decoded.Id);
        Assert.True(decoded.IsResponse);
        Assert.True(decoded.Authoritative);
        Assert.Equal(Rcode.NoError, decoded.Rcode);
        Assert.Single(decoded.Questions);
        Assert.Equal("www.example.com", decoded.Questions[0].Name.Text);
        Assert.Equal(RecordType.A, decoded.Questions[0].Type);
        Assert.Equal(6, decoded.Answers.Count);
        Assert.Single(decoded.Authority);

        var a = decoded.Answers[0];
        Assert.Equal(RecordType.A, a.Type);
        Assert.Equal("192.0.2.80", ((AddressRdata)a.Rdata).Address.ToString());
        Assert.Equal(3600u, a.Ttl);

        var aaaa = decoded.Answers[1];
        Assert.Equal("2001:db8::80", ((AddressRdata)aaaa.Rdata).Address.ToString());

        var cname = decoded.Answers[2];
        Assert.Equal("www.example.com", ((NameRdata)cname.Rdata).Name.Text);

        var mx = (MxRdata)decoded.Answers[3].Rdata;
        Assert.Equal((ushort)10, mx.Preference);
        Assert.Equal("mail.example.com", mx.Exchange.Text);

        var txt = (TxtRdata)decoded.Answers[4].Rdata;
        Assert.Equal(new[] { "v=spf1 mx -all" }, txt.Strings);

        var soa = (SoaRdata)decoded.Authority[0].Rdata;
        Assert.Equal(2026120301u, soa.Serial);
        Assert.Equal(3600u, soa.Minimum);

        var srv = (SrvRdata)decoded.Answers[5].Rdata;
        Assert.Equal((ushort)5060, srv.Port);
        Assert.Equal("sip.example.com", srv.Target.Text);
    }

    [Fact]
    public void RoundTrip_QueryMessage_KeepsFlags()
    {
        var query = DnsMessage.Query(0xBEEF, new DomainName("example.com"), RecordType.MX);
        var decoded = DnsMessage.Decode(query.Encode());
        Assert.Equal((ushort)0xBEEF, decoded.Id);
        Assert.False(decoded.IsResponse);
        Assert.True(decoded.RecursionDesired);
        Assert.Equal(RecordType.MX, decoded.Questions[0].Type);
    }

    [Fact]
    public void Decode_RejectsShortMessage()
    {
        Assert.Throws<InvalidDataException>(() => DnsMessage.Decode(new byte[] { 1, 2, 3 }));
    }

    [Fact]
    public void Decode_RejectsCompressionPointerLoop()
    {
        // Header (id 1, 1 question) + question pointing at itself via 0xC00C.
        var bytes = new byte[]
        {
            0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0,
            0xC0, 0x0C, 0, 1, 0, 1,
        };
        Assert.Throws<InvalidDataException>(() => DnsMessage.Decode(bytes));
    }

    [Fact]
    public void Decode_RejectsOutOfBoundsPointer()
    {
        var bytes = new byte[]
        {
            0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0,
            0xC0, 0xFF, 0, 1, 0, 1,
        };
        Assert.Throws<InvalidDataException>(() => DnsMessage.Decode(bytes));
    }

    [Fact]
    public void DomainName_IsSubdomainOf_HandlesRootAndCase()
    {
        Assert.True(new DomainName("WWW.Example.COM").IsSubdomainOf(new DomainName("example.com")));
        Assert.True(new DomainName("example.com").IsSubdomainOf(new DomainName("example.com")));
        Assert.False(new DomainName("notexample.com").IsSubdomainOf(new DomainName("example.com")));
        Assert.False(new DomainName("example.com").IsSubdomainOf(new DomainName("www.example.com")));
        Assert.True(new DomainName("anything.example").IsSubdomainOf(DomainName.Root));
        Assert.Equal("example.com", new DomainName("EXAMPLE.COM.").Text);
    }
}
