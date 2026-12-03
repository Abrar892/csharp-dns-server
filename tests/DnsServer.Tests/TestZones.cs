using DnsServer.Zones;

namespace DnsServer.Tests;

/// <summary>Shared zone fixtures. The example zone mirrors examples/example.com.zone.</summary>
internal static class TestZones
{
    public const string Example = """
        $ORIGIN example.com.
        $TTL 3600

        @       IN SOA  ns1.example.com. hostmaster.example.com. (
                        2026120301 7200 3600 1209600 3600 )

                IN NS   ns1.example.com.
                IN NS   ns2.example.com.
                IN MX   10 mail.example.com.
                IN TXT  "v=spf1 mx -all"

        ns1     IN A    192.0.2.53
        mail    IN A    192.0.2.25
                IN AAAA 2001:db8::25
        www     IN A    192.0.2.80
                IN AAAA 2001:db8::80
        api     IN CNAME www.example.com.
        *       IN A    192.0.2.99
        """;

    /// <summary>Same shape but no wildcard, so NXDOMAIN can be exercised.</summary>
    public const string NoWildcard = """
        $ORIGIN example.net.
        $TTL 300
        @ IN SOA ns1.example.net. host.example.net. ( 1 7200 3600 1209600 300 )
          IN NS ns1.example.net.
        ns1 IN A 192.0.2.53
        www IN A 192.0.2.80
        """;

    public static Zone ExampleZone() => new(ZoneFileParser.Parse(Example));
    public static Zone NoWildcardZone() => new(ZoneFileParser.Parse(NoWildcard));
}
