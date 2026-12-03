using System.Net;
using System.Text;
using DnsServer.Dns;

namespace DnsServer.Zones;

/// <summary>One parsed zone file: its origin, SOA, and every record it contains.</summary>
public sealed class ParsedZone
{
    public DomainName Origin { get; init; } = DomainName.Root;
    public ResourceRecord? Soa { get; init; }
    public IReadOnlyList<ResourceRecord> Records { get; init; } = Array.Empty<ResourceRecord>();
}

/// <summary>
/// Parser for DNS master files (RFC 1035 §5). Supports $ORIGIN, $TTL, omitted
/// owner names, omitted TTL/class, multi-line parenthesised RDATA (SOA), and
/// ';' comments. Errors carry line numbers so a bad zone file is diagnosable.
/// </summary>
public static class ZoneFileParser
{
    private static readonly HashSet<string> KnownTypes = new(StringComparer.OrdinalIgnoreCase)
        { "A", "AAAA", "NS", "CNAME", "PTR", "MX", "SOA", "TXT", "SRV" };

    private static readonly Dictionary<string, RecordClass> Classes = new(StringComparer.OrdinalIgnoreCase)
        { ["IN"] = RecordClass.IN, ["CH"] = RecordClass.CH, ["HS"] = RecordClass.HS };

    public static ParsedZone Parse(string text, DomainName? defaultOrigin = null)
    {
        var origin = defaultOrigin ?? DomainName.Root;
        uint defaultTtl = 3600;
        var records = new List<ResourceRecord>();
        var previousName = origin;
        var lineNo = 0;

        foreach (var logical in LogicalLines(text))
        {
            lineNo = logical.LineNumber;
            var line = logical.Text;
            if (line.StartsWith('$'))
            {
                var parts = Split(line);
                if (parts.Count >= 2 && parts[0].Equals("$ORIGIN", StringComparison.OrdinalIgnoreCase))
                {
                    origin = new DomainName(parts[1]);
                    previousName = origin;
                }
                else if (parts.Count >= 2 && parts[0].Equals("$TTL", StringComparison.OrdinalIgnoreCase))
                {
                    defaultTtl = ParseTtl(parts[1], lineNo);
                }
                else
                {
                    throw new ZoneParseException(lineNo, $"Unknown directive '{parts[0]}'.");
                }
                continue;
            }

            var tokens = Split(line);
            if (tokens.Count == 0) continue;

            var i = 0;
            DomainName name;
            if (IsTypeToken(tokens[0]) || IsClassToken(tokens[0]) || IsTtlToken(tokens[0]))
            {
                name = previousName; // owner omitted — same as previous record
            }
            else
            {
                name = ResolveName(tokens[0], origin);
                i++;
            }

            uint? ttl = null;
            var cls = RecordClass.IN;
            while (i < tokens.Count)
            {
                if (IsTtlToken(tokens[i])) { ttl = ParseTtl(tokens[i], lineNo); i++; }
                else if (IsClassToken(tokens[i])) { cls = Classes[tokens[i]]; i++; }
                else break;
            }

            if (i >= tokens.Count) throw new ZoneParseException(lineNo, "Record has no type.");
            var typeText = tokens[i++].ToUpperInvariant();
            if (!KnownTypes.Contains(typeText)) throw new ZoneParseException(lineNo, $"Unsupported record type '{typeText}'.");
            var type = Enum.Parse<RecordType>(typeText);

            var rdataTokens = tokens.Skip(i).ToList();
            var rdata = ParseRdata(type, rdataTokens, origin, lineNo);
            var recordTtl = ttl ?? defaultTtl;
            if (type == RecordType.SOA && rdata is SoaRdata soaRdata) defaultTtl = soaRdata.Minimum;

            records.Add(new ResourceRecord { Name = name, Type = type, Class = cls, Ttl = recordTtl, Rdata = rdata });
            previousName = name;
        }

        var soa = records.FirstOrDefault(r => r.Type == RecordType.SOA && r.Name.Equals(origin));
        if (soa is null) throw new ZoneParseException(0, $"Zone '{origin}' has no SOA record at its apex.");
        return new ParsedZone { Origin = origin, Soa = soa, Records = records };
    }

    // ------------------------------------------------------------ line handling

    private sealed record LogicalLine(int LineNumber, string Text);

    /// <summary>Joins parenthesised multi-line records and strips ';' comments.</summary>
    private static IEnumerable<LogicalLine> LogicalLines(string text)
    {
        var lines = text.Split('\n');
        var buffer = new StringBuilder();
        var startLine = 0;
        var depth = 0;
        for (var n = 0; n < lines.Length; n++)
        {
            var raw = lines[n].TrimEnd('\r');
            var uncommented = StripComment(raw);
            if (buffer.Length == 0) startLine = n + 1;
            buffer.Append(' ').Append(uncommented);
            depth += uncommented.Count(c => c == '(') - uncommented.Count(c => c == ')');
            if (depth <= 0)
            {
                depth = 0;
                var joined = buffer.ToString().Replace("(", " ").Replace(")", " ").Trim();
                if (joined.Length > 0) yield return new LogicalLine(startLine, joined);
                buffer.Clear();
            }
        }
        if (buffer.Length > 0) yield return new LogicalLine(startLine, buffer.ToString().Trim());
    }

    private static string StripComment(string line)
    {
        var inQuotes = false;
        for (var i = 0; i < line.Length; i++)
        {
            if (line[i] == '"') inQuotes = !inQuotes;
            if (line[i] == ';' && !inQuotes) return line[..i];
        }
        return line;
    }

    // -------------------------------------------------------------- tokenising

    /// <summary>Splits on whitespace, keeping double-quoted strings as one token (quotes removed).</summary>
    private static List<string> Split(string line)
    {
        var tokens = new List<string>();
        var current = new StringBuilder();
        var inQuotes = false;
        foreach (var c in line)
        {
            if (c == '"') { inQuotes = !inQuotes; continue; }
            if (!inQuotes && char.IsWhiteSpace(c))
            {
                if (current.Length > 0) { tokens.Add(current.ToString()); current.Clear(); }
            }
            else current.Append(c);
        }
        if (current.Length > 0) tokens.Add(current.ToString());
        return tokens;
    }

    private static bool IsTypeToken(string t) => KnownTypes.Contains(t);
    private static bool IsClassToken(string t) => Classes.ContainsKey(t);
    private static bool IsTtlToken(string t) => uint.TryParse(t, out _);

    private static uint ParseTtl(string token, int lineNo)
    {
        if (!uint.TryParse(token, out var ttl)) throw new ZoneParseException(lineNo, $"'{token}' is not a valid TTL.");
        return ttl;
    }

    private static DomainName ResolveName(string token, DomainName origin)
    {
        if (token == "@") return origin;
        if (token.EndsWith('.')) return new DomainName(token);
        return new DomainName(token).MakeAbsolute(origin);
    }

    // ------------------------------------------------------------------- RDATA

    private static Rdata ParseRdata(RecordType type, List<string> tokens, DomainName origin, int lineNo)
    {
        string Need(int index, string what)
        {
            if (index >= tokens.Count) throw new ZoneParseException(lineNo, $"Missing {what} in {type} record.");
            return tokens[index];
        }
        return type switch
        {
            RecordType.A => new AddressRdata(IPAddress.Parse(Need(0, "IPv4 address"))),
            RecordType.AAAA => new AddressRdata(IPAddress.Parse(Need(0, "IPv6 address"))),
            RecordType.NS => new NameRdata(ResolveName(Need(0, "nameserver"), origin)),
            RecordType.CNAME => new NameRdata(ResolveName(Need(0, "target"), origin)),
            RecordType.PTR => new NameRdata(ResolveName(Need(0, "target"), origin)),
            RecordType.MX => new MxRdata(ushort.Parse(Need(0, "preference")), ResolveName(Need(1, "exchange"), origin)),
            RecordType.SOA => new SoaRdata(
                ResolveName(Need(0, "MNAME"), origin),
                ResolveName(Need(1, "RNAME"), origin),
                uint.Parse(Need(2, "serial")), uint.Parse(Need(3, "refresh")),
                uint.Parse(Need(4, "retry")), uint.Parse(Need(5, "expire")), uint.Parse(Need(6, "minimum"))),
            RecordType.TXT => new TxtRdata(tokens),
            RecordType.SRV => new SrvRdata(
                ushort.Parse(Need(0, "priority")), ushort.Parse(Need(1, "weight")),
                ushort.Parse(Need(2, "port")), ResolveName(Need(3, "target"), origin)),
            _ => throw new ZoneParseException(lineNo, $"No zone-file parser for {type}."),
        };
    }
}

public sealed class ZoneParseException : Exception
{
    public int LineNumber { get; }
    public ZoneParseException(int line, string message) : base(line > 0 ? $"Line {line}: {message}" : message)
        => LineNumber = line;
}
