using DnsServer.Dns;
using Xunit;

namespace DnsServer.Tests;

public sealed class ZoneLookupTests
{
    [Fact]
    public void Lookup_ExactA_ReturnsAddress()
    {
        var result = TestZones.ExampleZone().Lookup(new DomainName("www.example.com"), RecordType.A);
        Assert.Equal(Rcode.NoError, result.Rcode);
        Assert.Single(result.Answers);
        Assert.Equal("192.0.2.80", ((AddressRdata)result.Answers[0].Rdata).Address.ToString());
    }

    [Fact]
    public void Lookup_Cname_ChasesTargetAndReturnsBoth()
    {
        var result = TestZones.ExampleZone().Lookup(new DomainName("api.example.com"), RecordType.A);
        Assert.Equal(Rcode.NoError, result.Rcode);
        Assert.Equal(2, result.Answers.Count);
        Assert.Equal(RecordType.CNAME, result.Answers[0].Type);
        Assert.Equal(RecordType.A, result.Answers[1].Type);
        Assert.Equal("192.0.2.80", ((AddressRdata)result.Answers[1].Rdata).Address.ToString());
    }

    [Fact]
    public void Lookup_CnameItself_ReturnsOnlyCname()
    {
        var result = TestZones.ExampleZone().Lookup(new DomainName("api.example.com"), RecordType.CNAME);
        Assert.Single(result.Answers);
        Assert.Equal(RecordType.CNAME, result.Answers[0].Type);
    }

    [Fact]
    public void Lookup_Wildcard_SynthesisesAnswerUnderQueriedName()
    {
        var result = TestZones.ExampleZone().Lookup(new DomainName("anything.example.com"), RecordType.A);
        Assert.Equal(Rcode.NoError, result.Rcode);
        Assert.True(result.FromWildcard);
        Assert.Single(result.Answers);
        Assert.Equal("anything.example.com", result.Answers[0].Name.Text);
        Assert.Equal("192.0.2.99", ((AddressRdata)result.Answers[0].Rdata).Address.ToString());
    }

    [Fact]
    public void Lookup_NxDomain_WhenNameAbsentAndNoWildcard()
    {
        var result = TestZones.NoWildcardZone().Lookup(new DomainName("ghost.example.net"), RecordType.A);
        Assert.Equal(Rcode.NameError, result.Rcode);
        Assert.Empty(result.Answers);
        Assert.NotNull(result.Soa);
    }

    [Fact]
    public void Lookup_NoData_WhenNameExistsButTypeDoesNot()
    {
        var result = TestZones.NoWildcardZone().Lookup(new DomainName("www.example.net"), RecordType.MX);
        Assert.Equal(Rcode.NoError, result.Rcode);
        Assert.Empty(result.Answers);
        Assert.NotNull(result.Soa);
    }

    [Fact]
    public void Lookup_Any_ReturnsAllTypesAtName()
    {
        var result = TestZones.ExampleZone().Lookup(new DomainName("mail.example.com"), RecordType.ANY);
        Assert.Equal(2, result.Answers.Count);
        Assert.Contains(result.Answers, r => r.Type == RecordType.A);
        Assert.Contains(result.Answers, r => r.Type == RecordType.AAAA);
    }

    [Fact]
    public void Lookup_CaseInsensitive()
    {
        var result = TestZones.ExampleZone().Lookup(new DomainName("WWW.EXAMPLE.COM"), RecordType.A);
        Assert.Equal(Rcode.NoError, result.Rcode);
        Assert.Single(result.Answers);
    }
}
