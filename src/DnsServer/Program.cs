using System.Net;
using System.Net.Sockets;
using DnsServer.Client;
using DnsServer.Dns;
using DnsServer.Server;
using DnsServer.Zones;

namespace DnsServer;

// CLI surface:
//   dns-server serve  --zone <file> [--port N] [--bind IP] [--verbose]
//   dns-server query  <name> [TYPE] [--server IP] [--port N]
//   dns-server check  <zone-file>
//   dns-server --help | --version
internal static class Program
{
    private const string Version = "1.0.0";

    private static async Task<int> Main(string[] args)
    {
        if (args.Length == 0 || args[0] is "--help" or "-h" or "help")
        {
            PrintHelp();
            return 0;
        }
        if (args[0] is "--version" or "-v")
        {
            Console.WriteLine($"dns-server {Version}");
            return 0;
        }

        try
        {
            return args[0] switch
            {
                "serve" => await ServeAsync(args[1..]),
                "query" => await QueryAsync(args[1..]),
                "check" => Check(args[1..]),
                _ => UnknownCommand(args[0]),
            };
        }
        catch (ZoneParseException ex)
        {
            Console.Error.WriteLine($"Zone error: {ex.Message}");
            return 2;
        }
        catch (Exception ex) when (ex is IOException or SocketException or TimeoutException)
        {
            Console.Error.WriteLine($"Error: {ex.Message}");
            return 1;
        }
    }

    // ------------------------------------------------------------------ serve

    private static async Task<int> ServeAsync(string[] args)
    {
        var zonePath = Option(args, "--zone") ?? throw new ArgumentException("serve requires --zone <file>.");
        var port = int.TryParse(Option(args, "--port"), out var p) ? p : 5353;
        var bind = IPAddress.Parse(Option(args, "--bind") ?? IPAddress.Any.ToString());
        var verbose = HasFlag(args, "--verbose");

        var parsed = ZoneFileParser.Parse(await File.ReadAllTextAsync(zonePath));
        var zone = new Zone(parsed);
        Console.WriteLine($"Loaded zone {zone.Origin} ({zone.RecordCount} records, {zone.NameCount} names) from {zonePath}");

        using var server = new AuthoritativeServer(new[] { zone }, bind, port, verbose);
        Console.CancelKeyPress += (_, e) => { e.Cancel = true; server.Stop(); };

        try
        {
            await server.RunAsync();
        }
        catch (OperationCanceledException)
        {
            // Normal shutdown via Ctrl+C.
        }
        Console.WriteLine($"Stopped. {server.Metrics}");
        return 0;
    }

    // ------------------------------------------------------------------ query

    private static async Task<int> QueryAsync(string[] args)
    {
        var positional = args.Where(a => !a.StartsWith("--")).ToArray();
        if (positional.Length == 0) throw new ArgumentException("query requires a <name>.");
        var name = new DomainName(positional[0]);
        var type = positional.Length > 1 && Enum.TryParse<RecordType>(positional[1], ignoreCase: true, out var t)
            ? t : RecordType.A;

        var serverIp = Option(args, "--server") ?? "127.0.0.1";
        var port = int.TryParse(Option(args, "--port"), out var p) ? p : 5353;
        var client = new DnsClient(new IPEndPoint(IPAddress.Parse(serverIp), port));
        var response = await client.QueryAsync(name, type);

        Console.WriteLine($"; <<>> dns-server {Version} <<>> {name} {type}");
        Console.WriteLine($";; Got answer: {response.Rcode}, AA={response.Authoritative}, answers={response.Answers.Count}");
        foreach (var record in response.Answers) Console.WriteLine(record);
        foreach (var record in response.Authority) Console.WriteLine($"; authority: {record}");
        return response.Rcode == Rcode.NoError ? 0 : 1;
    }

    // ------------------------------------------------------------------ check

    private static int Check(string[] args)
    {
        var path = args.FirstOrDefault(a => !a.StartsWith("--"))
            ?? throw new ArgumentException("check requires a <zone-file>.");
        var parsed = ZoneFileParser.Parse(File.ReadAllText(path));
        var zone = new Zone(parsed);
        var byType = parsed.Records.GroupBy(r => r.Type).OrderBy(g => g.Key.ToString());
        Console.WriteLine($"OK: {path}");
        Console.WriteLine($"  origin: {zone.Origin}  names: {zone.NameCount}  records: {zone.RecordCount}");
        foreach (var group in byType) Console.WriteLine($"  {group.Key,-6} {group.Count()}");
        return 0;
    }

    // ------------------------------------------------------------------ helpers

    private static int UnknownCommand(string command)
    {
        Console.Error.WriteLine($"Unknown command '{command}'.");
        PrintHelp();
        return 2;
    }

    private static string? Option(string[] args, string name)
    {
        for (var i = 0; i < args.Length - 1; i++)
            if (args[i] == name) return args[i + 1];
        return null;
    }

    private static bool HasFlag(string[] args, string name) => args.Contains(name);

    private static void PrintHelp() => Console.WriteLine("""
        dns-server — a zero-dependency authoritative DNS server.

        USAGE
          dns-server serve --zone <file> [--port N] [--bind IP] [--verbose]
              Serve a zone file over UDP and TCP. Default port 5353, bind 0.0.0.0.
              Ctrl+C stops the server and prints query metrics.
          dns-server query <name> [TYPE] [--server IP] [--port N]
              Ask a DNS server (default 127.0.0.1:5353) and print the answer.
          dns-server check <zone-file>
              Parse and validate a zone file, print record counts. Exit 2 on error.
          dns-server --help | --version

        EXAMPLES
          dns-server check examples/example.com.zone
          dns-server serve --zone examples/example.com.zone --port 5353
          dns-server query www.example.com A --port 5353
          dns-server query nonexistent.example.com A --port 5353   # NXDOMAIN
        """);
}
