namespace DnsServer.Dns;

/// <summary>DNS record types (RFC 1035, RFC 3596, RFC 2782). Only the types this
/// server can store and serve are listed; unknown types are carried as opaque data.</summary>
public enum RecordType : ushort
{
    A = 1,
    NS = 2,
    CNAME = 5,
    SOA = 6,
    PTR = 12,
    MX = 15,
    TXT = 16,
    AAAA = 28,
    SRV = 33,
    OPT = 41,
    ANY = 255,
}

/// <summary>DNS classes. IN is the only class this server answers for.</summary>
public enum RecordClass : ushort
{
    IN = 1,
    CH = 3,
    HS = 4,
    ANY = 255,
}

/// <summary>Response codes from the DNS header (RFC 1035 §4.1.1).</summary>
public enum Rcode : ushort
{
    NoError = 0,
    FormatError = 1,
    ServerFailure = 2,
    NameError = 3, // NXDOMAIN
    NotImplemented = 4,
    Refused = 5,
}
