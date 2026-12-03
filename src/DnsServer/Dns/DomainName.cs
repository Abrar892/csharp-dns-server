using System.Buffers.Binary;

namespace DnsServer.Dns;

/// <summary>
/// A fully-qualified domain name, stored lower-cased without a trailing dot
/// ("www.example.com"). Comparison is case-insensitive, as DNS requires.
/// </summary>
public sealed class DomainName : IEquatable<DomainName>
{
    public static readonly DomainName Root = new("");

    /// <summary>Labels from left to right, e.g. ["www", "example", "com"].</summary>
    public IReadOnlyList<string> Labels { get; }

    /// <summary>Wire-friendly dotted form, e.g. "www.example.com" ("" for the root).</summary>
    public string Text { get; }

    public DomainName(string text)
    {
        Text = Normalize(text);
        Labels = Text.Length == 0 ? Array.Empty<string>() : Text.Split('.');
    }

    private DomainName(IReadOnlyList<string> labels)
    {
        Labels = labels;
        Text = string.Join(".", labels);
    }

    public static string Normalize(string text)
    {
        text = (text ?? "").Trim().ToLowerInvariant();
        if (text.EndsWith('.')) text = text[..^1];
        return text;
    }

    /// <summary>True when this name is equal to, or a subdomain of, <paramref name="other"/>.</summary>
    public bool IsSubdomainOf(DomainName other)
    {
        if (other.Labels.Count == 0) return true; // everything is under the root
        if (Labels.Count < other.Labels.Count) return false;
        for (var i = 1; i <= other.Labels.Count; i++)
            if (!string.Equals(Labels[^i], other.Labels[^i], StringComparison.Ordinal)) return false;
        return true;
    }

    /// <summary>Appends <paramref name="origin"/> when this name is relative (no trailing dot was given).</summary>
    public DomainName MakeAbsolute(DomainName origin) =>
        Labels.Count == 0 ? origin : IsSubdomainOf(origin) ? this : new DomainName(Labels.Concat(origin.Labels).ToArray());

    public override string ToString() => Text.Length == 0 ? "." : Text + ".";

    public bool Equals(DomainName? other) => other is not null && string.Equals(Text, other.Text, StringComparison.Ordinal);
    public override bool Equals(object? obj) => obj is DomainName d && Equals(d);
    public override int GetHashCode() => StringComparer.Ordinal.GetHashCode(Text);
}

/// <summary>
/// A single resource record. Rdata is kept in a parsed, typed form so the zone
/// store and the server never have to re-parse wire bytes.
/// </summary>
public sealed class ResourceRecord
{
    public DomainName Name { get; init; } = DomainName.Root;
    public RecordType Type { get; init; }
    public RecordClass Class { get; init; } = RecordClass.IN;
    public uint Ttl { get; init; }
    public Rdata Rdata { get; init; } = new UnknownRdata(Array.Empty<byte>());

    public override string ToString() => $"{Name} {Ttl} {Class} {Type} {Rdata}";
}

/// <summary>Typed RDATA payload. One subclass per record type the server understands.</summary>
public abstract record Rdata;
public sealed record AddressRdata(System.Net.IPAddress Address) : Rdata
{
    public override string ToString() => Address.ToString();
}
public sealed record NameRdata(DomainName Name) : Rdata
{
    public override string ToString() => Name.ToString();
}
public sealed record MxRdata(ushort Preference, DomainName Exchange) : Rdata
{
    public override string ToString() => $"{Preference} {Exchange}";
}
public sealed record SoaRdata(DomainName MName, DomainName RName, uint Serial, uint Refresh, uint Retry, uint Expire, uint Minimum) : Rdata
{
    public override string ToString() => $"{MName} {RName} {Serial} {Refresh} {Retry} {Expire} {Minimum}";
}
public sealed record TxtRdata(IReadOnlyList<string> Strings) : Rdata
{
    public override string ToString() => string.Join(" ", Strings.Select(s => $"\"{s}\""));
}
public sealed record SrvRdata(ushort Priority, ushort Weight, ushort Port, DomainName Target) : Rdata
{
    public override string ToString() => $"{Priority} {Weight} {Port} {Target}";
}
public sealed record UnknownRdata(byte[] Bytes) : Rdata
{
    public override string ToString() => Convert.ToHexString(Bytes).ToLowerInvariant();
}

/// <summary>A DNS question section entry (RFC 1035 §4.1.2).</summary>
public sealed record DnsQuestion(DomainName Name, RecordType Type, RecordClass Class = RecordClass.IN);
