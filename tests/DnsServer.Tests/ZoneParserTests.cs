using DnsServer.Dns;
using DnsServer.Zones;
using Xunit;

namespace DnsServer.Tests;

public sealed class ZoneParserTests
{
    [Fact]
    public void Parse_ExampleZone_CountsAndOrigin()
    {
        var zone = TestZones.ExampleZone();
        Assert.Equal("example.com", zone.Origin.Text);
        Assert.Equal(12, zone.RecordCount);
        Assert.Equal(6, zone.NameCount);
        Assert.Equal(2026120301u, ((SoaRdata)zone.Soa.Rdata).Serial);
    }

    [Fact]
    public void Parse_ResolvesRelativeNamesAgainstOrigin()
    {
        var parsed = ZoneFileParser.Parse(TestZones.Example);
        var ns1 = parsed.Records.Single(r => r.Name.Text == "ns1.example.com" && r.Type == RecordType.A);
        Assert.Equal("192.0.2.53", ((AddressRdata)ns1.Rdata).Address.ToString());
    }

    [Fact]
    public void Parse_OmittedOwnerInheritsPreviousName()
    {
        var parsed = ZoneFileParser.Parse(TestZones.Example);
        var mail = parsed.Records.Where(r => r.Name.Text == "mail.example.com").ToList();
        Assert.Equal(2, mail.Count); // A + AAAA share the owner line
        Assert.Contains(mail, r => r.Type == RecordType.AAAA);
    }

    [Fact]
    public void Parse_SoaMultilineParens_AndCommentsStripped()
    {
        var parsed = ZoneFileParser.Parse(TestZones.Example);
        var soa = (SoaRdata)parsed.Soa!.Rdata;
        Assert.Equal("ns1.example.com", soa.MName.Text);
        Assert.Equal("hostmaster.example.com", soa.RName.Text);
        Assert.Equal(7200u, soa.Refresh);
        Assert.Equal(3600u, soa.Minimum);
    }

    [Fact]
    public void Parse_MissingSoa_Throws()
    {
        const string text = "$ORIGIN example.org.\nwww IN A 192.0.2.1\n";
        Assert.Throws<ZoneParseException>(() => ZoneFileParser.Parse(text));
    }

    [Fact]
    public void Parse_UnknownType_ThrowsWithLineNumber()
    {
        const string text = """
            $ORIGIN example.org.
            @ IN SOA ns1.example.org. h.example.org. ( 1 2 3 4 5 )
            www IN FROBNICATE 1.2.3.4
            """;
        var ex = Assert.Throws<ZoneParseException>(() => ZoneFileParser.Parse(text));
        Assert.Equal(3, ex.LineNumber);
    }

    [Fact]
    public void Parse_AtSignMeansOrigin_AndDefaultTtlApplies()
    {
        var parsed = ZoneFileParser.Parse(TestZones.NoWildcard);
        Assert.Equal(300u, parsed.Records[0].Ttl);
        Assert.Equal("example.net", parsed.Origin.Text);
    }
}
