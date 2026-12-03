using DnsServer.Dns;

namespace DnsServer.Zones;

/// <summary>Outcome of a lookup in an authoritative zone.</summary>
public sealed class LookupResult
{
    public required Rcode Rcode { get; init; }
    public required IReadOnlyList<ResourceRecord> Answers { get; init; }
    /// <summary>SOA record of the zone, for the authority section of NXDOMAIN/NODATA replies.</summary>
    public ResourceRecord? Soa { get; init; }
    /// <summary>True when a wildcard record supplied the answer.</summary>
    public bool FromWildcard { get; init; }
}

/// <summary>
/// In-memory authoritative zone: a flat name → records index plus the lookup
/// rules of RFC 1034 §4.3.2 (exact match, CNAME chaining, wildcard synthesis,
/// NODATA vs NXDOMAIN). Case-insensitive throughout; lookups are read-only and
/// safe for concurrent queries.
/// </summary>
public sealed class Zone
{
    private const int MaxCnameHops = 8;

    public DomainName Origin { get; }
    public ResourceRecord Soa { get; }
    private readonly Dictionary<string, List<ResourceRecord>> _byName = new(StringComparer.Ordinal);

    public Zone(ParsedZone parsed)
    {
        Origin = parsed.Origin;
        Soa = parsed.Soa!;
        foreach (var record in parsed.Records)
        {
            if (!_byName.TryGetValue(record.Name.Text, out var list))
                _byName[record.Name.Text] = list = new List<ResourceRecord>();
            list.Add(record);
        }
    }

    public int RecordCount => _byName.Values.Sum(l => l.Count);
    public int NameCount => _byName.Count;

    public bool Serves(DomainName name) => name.IsSubdomainOf(Origin);

    public LookupResult Lookup(DomainName qname, RecordType qtype)
    {
        var answers = new List<ResourceRecord>();
        var current = qname;
        var fromWildcard = false;

        for (var hop = 0; hop <= MaxCnameHops; hop++)
        {
            // Exact name?
            if (_byName.TryGetValue(current.Text, out var records))
            {
                var cname = records.FirstOrDefault(r => r.Type == RecordType.CNAME);
                var wanted = records.Where(r => r.Type == qtype || qtype == RecordType.ANY).ToList();
                if (wanted.Count > 0)
                {
                    answers.AddRange(wanted);
                    return new LookupResult { Rcode = Rcode.NoError, Answers = answers, FromWildcard = fromWildcard };
                }
                if (cname is not null)
                {
                    // CNAME, but not the type asked for: answer the CNAME and chase its target.
                    answers.Add(cname);
                    current = ((NameRdata)cname.Rdata).Name;
                    continue;
                }
                // Name exists, type does not: NODATA (NOERROR, empty answer, SOA in authority).
                return new LookupResult { Rcode = Rcode.NoError, Answers = answers, Soa = Soa };
            }

            // No exact name: try the closest enclosing wildcard, e.g. *.example.com.
            var wildcard = ClosestWildcard(current);
            if (wildcard is not null)
            {
                var wanted = wildcard.Where(r => r.Type == qtype || qtype == RecordType.ANY).ToList();
                if (wanted.Count > 0)
                {
                    // Synthesised answers keep the queried name as owner, per RFC 1034.
                    answers.AddRange(wanted.Select(r => new ResourceRecord
                    {
                        Name = qname, Type = r.Type, Class = r.Class, Ttl = r.Ttl, Rdata = r.Rdata,
                    }));
                    return new LookupResult { Rcode = Rcode.NoError, Answers = answers, FromWildcard = true };
                }
                return new LookupResult { Rcode = Rcode.NoError, Answers = answers, Soa = Soa };
            }

            // Nothing at all: NXDOMAIN.
            return new LookupResult { Rcode = Rcode.NameError, Answers = answers, Soa = Soa };
        }

        // CNAME loop (or a chain longer than 8): SERVFAIL rather than looping forever.
        return new LookupResult { Rcode = Rcode.ServerFailure, Answers = answers, Soa = Soa };
    }

    /// <summary>
    /// Finds the wildcard record for the closest enclosing ancestor of
    /// <paramref name="name"/>, if one exists (RFC 1034 §4.3.3).
    /// </summary>
    private List<ResourceRecord>? ClosestWildcard(DomainName name)
    {
        for (var skip = 1; skip < name.Labels.Count; skip++)
        {
            var ancestor = string.Join(".", name.Labels.Skip(skip));
            var wildcard = "*." + ancestor;
            if (_byName.TryGetValue(wildcard, out var records)) return records;
        }
        return null;
    }
}
