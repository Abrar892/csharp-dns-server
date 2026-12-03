using System.Buffers.Binary;
using System.Net;
using System.Text;

namespace DnsServer.Dns;

/// <summary>
/// A DNS message (RFC 1035 §4.1). Encode writes names with compression pointers;
/// Decode follows them with a hop limit so a malicious pointer loop cannot hang us.
/// </summary>
public sealed class DnsMessage
{
    public ushort Id { get; set; }
    public bool IsResponse { get; set; }
    public byte Opcode { get; set; }
    public bool Authoritative { get; set; }
    public bool Truncated { get; set; }
    public bool RecursionDesired { get; set; }
    public bool RecursionAvailable { get; set; }
    public Rcode Rcode { get; set; }
    public List<DnsQuestion> Questions { get; } = new();
    public List<ResourceRecord> Answers { get; } = new();
    public List<ResourceRecord> Authority { get; } = new();
    public List<ResourceRecord> Additional { get; } = new();

    /// <summary>EDNS0 UDP payload size advertised by the requester (0 = no OPT record).</summary>
    public ushort EdnsUdpSize { get; set; }

    public static DnsMessage Query(ushort id, DomainName name, RecordType type, bool recursionDesired = true) =>
        new()
        {
            Id = id,
            RecursionDesired = recursionDesired,
            Questions = { new DnsQuestion(name, type) },
        };

    // ------------------------------------------------------------------ encode

    public byte[] Encode()
    {
        using var stream = new MemoryStream();
        using var writer = new BinaryWriter(stream);
        var nameOffsets = new Dictionary<string, int>(StringComparer.Ordinal);

        ushort flags = 0;
        if (IsResponse) flags |= 0x8000;
        flags |= (ushort)((Opcode & 0xF) << 11);
        if (Authoritative) flags |= 0x0400;
        if (Truncated) flags |= 0x0200;
        if (RecursionDesired) flags |= 0x0100;
        if (RecursionAvailable) flags |= 0x0080;
        flags |= (ushort)Rcode;

        WriteUInt16(writer, Id);
        WriteUInt16(writer, flags);
        WriteUInt16(writer, (ushort)Questions.Count);
        WriteUInt16(writer, (ushort)Answers.Count);
        WriteUInt16(writer, (ushort)Authority.Count);
        WriteUInt16(writer, (ushort)Additional.Count);

        foreach (var q in Questions)
        {
            WriteName(writer, nameOffsets, q.Name);
            WriteUInt16(writer, (ushort)q.Type);
            WriteUInt16(writer, (ushort)q.Class);
        }
        foreach (var r in Answers) WriteRecord(writer, nameOffsets, r);
        foreach (var r in Authority) WriteRecord(writer, nameOffsets, r);
        foreach (var r in Additional) WriteRecord(writer, nameOffsets, r);
        return stream.ToArray();
    }

    private static void WriteRecord(BinaryWriter writer, Dictionary<string, int> offsets, ResourceRecord record)
    {
        WriteName(writer, offsets, record.Name);
        WriteUInt16(writer, (ushort)record.Type);
        WriteUInt16(writer, (ushort)record.Class);
        WriteUInt32(writer, record.Ttl);
        var rdata = EncodeRdata(record.Rdata, record.Type, writer, offsets);
        WriteUInt16(writer, (ushort)rdata.Length);
        writer.Write(rdata);
    }

    private static byte[] EncodeRdata(Rdata rdata, RecordType type, BinaryWriter writer, Dictionary<string, int> offsets)
    {
        // RDATA is encoded into a scratch buffer; its bytes land in the message
        // after the 2-byte RDLENGTH field, so names inside it sit 2 bytes past
        // the outer writer's current position.
        var rdataBase = (int)writer.BaseStream.Position + 2;
        using var stream = new MemoryStream();
        using var w = new BinaryWriter(stream);
        switch (rdata)
        {
            case AddressRdata a:
                w.Write(a.Address.GetAddressBytes());
                break;
            case NameRdata n:
                WriteName(w, offsets, n.Name, rdataBase + (int)stream.Position);
                break;
            case MxRdata mx:
                WriteUInt16(w, mx.Preference);
                WriteName(w, offsets, mx.Exchange, rdataBase + (int)stream.Position);
                break;
            case SoaRdata soa:
                WriteName(w, offsets, soa.MName, rdataBase + (int)stream.Position);
                WriteName(w, offsets, soa.RName, rdataBase + (int)stream.Position);
                WriteUInt32(w, soa.Serial);
                WriteUInt32(w, soa.Refresh);
                WriteUInt32(w, soa.Retry);
                WriteUInt32(w, soa.Expire);
                WriteUInt32(w, soa.Minimum);
                break;
            case TxtRdata txt:
                foreach (var s in txt.Strings)
                {
                    var bytes = Encoding.UTF8.GetBytes(s);
                    if (bytes.Length > 255) throw new InvalidDataException("TXT string exceeds 255 bytes.");
                    w.Write((byte)bytes.Length);
                    w.Write(bytes);
                }
                break;
            case SrvRdata srv:
                WriteUInt16(w, srv.Priority);
                WriteUInt16(w, srv.Weight);
                WriteUInt16(w, srv.Port);
                WriteName(w, offsets, srv.Target, rdataBase + (int)stream.Position);
                break;
            case UnknownRdata u:
                w.Write(u.Bytes);
                break;
            default:
                throw new InvalidDataException($"No encoder for RDATA {rdata.GetType().Name} (type {type}).");
        }
        return stream.ToArray();
    }

    /// <summary>
    /// Writes a domain name, reusing a compression pointer when a suffix of it was
    /// already written. <paramref name="absolutePosition"/> is the offset the name
    /// will occupy in the final message (needed for RDATA, which is encoded into a
    /// scratch buffer before its length is known).
    /// </summary>
    private static void WriteName(BinaryWriter writer, Dictionary<string, int> offsets, DomainName name, int? absolutePosition = null)
    {
        var labels = name.Labels;
        var pos = absolutePosition ?? (int)writer.BaseStream.Position;
        for (var i = 0; i < labels.Count; i++)
        {
            var suffix = string.Join(".", labels.Skip(i));
            if (offsets.TryGetValue(suffix, out var pointer))
            {
                WriteUInt16(writer, (ushort)(0xC000 | pointer));
                return;
            }
            offsets[suffix] = pos;
            var bytes = Encoding.ASCII.GetBytes(labels[i]);
            if (bytes.Length > 63) throw new InvalidDataException($"Label '{labels[i]}' exceeds 63 bytes.");
            writer.Write((byte)bytes.Length);
            writer.Write(bytes);
            pos += 1 + bytes.Length;
        }
        writer.Write((byte)0);
        if (labels.Count == 0) offsets[""] = absolutePosition ?? (int)writer.BaseStream.Position - 1;
    }

    // ------------------------------------------------------------------ decode

    public static DnsMessage Decode(ReadOnlySpan<byte> data)
    {
        if (data.Length < 12) throw new InvalidDataException("DNS message shorter than the 12-byte header.");
        var reader = new Reader(data);
        var msg = new DnsMessage { Id = reader.UInt16() };
        var flags = reader.UInt16();
        msg.IsResponse = (flags & 0x8000) != 0;
        msg.Opcode = (byte)((flags >> 11) & 0xF);
        msg.Authoritative = (flags & 0x0400) != 0;
        msg.Truncated = (flags & 0x0200) != 0;
        msg.RecursionDesired = (flags & 0x0100) != 0;
        msg.RecursionAvailable = (flags & 0x0080) != 0;
        msg.Rcode = (Rcode)(flags & 0xF);

        var qd = reader.UInt16();
        var an = reader.UInt16();
        var ns = reader.UInt16();
        var ar = reader.UInt16();

        for (var i = 0; i < qd; i++)
        {
            var name = reader.Name();
            msg.Questions.Add(new DnsQuestion(name, (RecordType)reader.UInt16(), (RecordClass)reader.UInt16()));
        }
        for (var i = 0; i < an; i++) msg.Answers.Add(reader.Record());
        for (var i = 0; i < ns; i++) msg.Authority.Add(reader.Record());
        for (var i = 0; i < ar; i++)
        {
            var record = reader.Record();
            if (record.Type == RecordType.OPT) msg.EdnsUdpSize = record.Class == 0 ? (ushort)512 : (ushort)record.Class;
            else msg.Additional.Add(record);
        }
        return msg;
    }

    // ------------------------------------------------------------ wire helpers

    private static void WriteUInt16(BinaryWriter w, ushort v)
    {
        Span<byte> b = stackalloc byte[2];
        BinaryPrimitives.WriteUInt16BigEndian(b, v);
        w.Write(b);
    }

    private static void WriteUInt32(BinaryWriter w, uint v)
    {
        Span<byte> b = stackalloc byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(b, v);
        w.Write(b);
    }

    /// <summary>Sequential reader over a DNS message, with bounds checks on every read.</summary>
    private sealed class Reader
    {
        private readonly ReadOnlyMemory<byte> _data;
        private int _pos;

        public Reader(ReadOnlySpan<byte> data)
        {
            _data = data.ToArray();
            _pos = 0;
        }

        public ushort UInt16()
        {
            var v = BinaryPrimitives.ReadUInt16BigEndian(_data.Span.Slice(_pos, 2));
            _pos += 2;
            return v;
        }

        public uint UInt32()
        {
            var v = BinaryPrimitives.ReadUInt32BigEndian(_data.Span.Slice(_pos, 4));
            _pos += 4;
            return v;
        }

        public byte[] Take(int count)
        {
            if (_pos + count > _data.Length) throw new InvalidDataException("Truncated DNS message.");
            var slice = _data.Span.Slice(_pos, count).ToArray();
            _pos += count;
            return slice;
        }

        public DomainName Name()
        {
            var labels = new List<string>();
            var jumped = false;
            var next = _pos;
            var hops = 0;
            while (true)
            {
                if (_pos >= _data.Length) throw new InvalidDataException("Truncated domain name.");
                var len = _data.Span[_pos];
                if (len == 0)
                {
                    _pos++;
                    if (!jumped) next = _pos;
                    break;
                }
                if ((len & 0xC0) == 0xC0)
                {
                    if (_pos + 1 >= _data.Length) throw new InvalidDataException("Truncated compression pointer.");
                    var pointer = ((len & 0x3F) << 8) | _data.Span[_pos + 1];
                    if (pointer >= _data.Length) throw new InvalidDataException("Compression pointer out of bounds.");
                    if (!jumped) { next = _pos + 2; jumped = true; }
                    _pos = pointer;
                    if (++hops > 10) throw new InvalidDataException("Too many compression pointer hops.");
                    continue;
                }
                if ((len & 0xC0) != 0) throw new InvalidDataException("Invalid label length byte.");
                _pos++;
                if (_pos + len > _data.Length) throw new InvalidDataException("Truncated label.");
                labels.Add(Encoding.ASCII.GetString(_data.Span.Slice(_pos, len)));
                _pos += len;
            }
            _pos = next;
            return new DomainName(string.Join(".", labels));
        }

        public ResourceRecord Record()
        {
            var name = Name();
            var type = (RecordType)UInt16();
            var cls = (RecordClass)UInt16();
            var ttl = UInt32();
            var rdLength = UInt16();
            var start = _pos;
            var rdata = ReadRdata(type, rdLength);
            _pos = start + rdLength; // skip anything the type reader did not consume
            return new ResourceRecord { Name = name, Type = type, Class = cls, Ttl = ttl, Rdata = rdata };
        }

        private Rdata ReadRdata(RecordType type, int length)
        {
            switch (type)
            {
                case RecordType.A:
                    if (length != 4) throw new InvalidDataException("A record RDATA must be 4 bytes.");
                    return new AddressRdata(new IPAddress(Take(4)));
                case RecordType.AAAA:
                    if (length != 16) throw new InvalidDataException("AAAA record RDATA must be 16 bytes.");
                    return new AddressRdata(new IPAddress(Take(16)));
                case RecordType.NS:
                case RecordType.CNAME:
                case RecordType.PTR:
                    return new NameRdata(Name());
                case RecordType.MX:
                    var pref = UInt16();
                    return new MxRdata(pref, Name());
                case RecordType.SOA:
                    var mname = Name();
                    var rname = Name();
                    return new SoaRdata(mname, rname, UInt32(), UInt32(), UInt32(), UInt32(), UInt32());
                case RecordType.TXT:
                {
                    var strings = new List<string>();
                    var end = _pos + length;
                    while (_pos < end)
                    {
                        var len = _data.Span[_pos++];
                        if (_pos + len > end) throw new InvalidDataException("TXT string overruns RDATA.");
                        strings.Add(Encoding.UTF8.GetString(_data.Span.Slice(_pos, len)));
                        _pos += len;
                    }
                    return new TxtRdata(strings);
                }
                case RecordType.SRV:
                    var pri = UInt16();
                    var weight = UInt16();
                    var port = UInt16();
                    return new SrvRdata(pri, weight, port, Name());
                default:
                    return new UnknownRdata(Take(length));
            }
        }
    }
}
