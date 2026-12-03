// Test runner for environments where `dotnet test` (vstest) cannot run.
// Discovers every [Fact] method in the DnsServer.Tests assembly via reflection,
// instantiates its class, invokes it, and reports pass/fail. The same tests run
// under `dotnet test` on a normal machine.
using System.Reflection;
using Xunit;

var testAssembly = typeof(DnsServer.Tests.CodecTests).Assembly;
var passed = 0;
var failed = 0;
var failures = new List<string>();

foreach (var type in testAssembly.GetTypes().Where(t => t.IsClass && !t.IsAbstract))
{
    var facts = type.GetMethods(BindingFlags.Public | BindingFlags.Instance)
        .Where(m => m.GetCustomAttribute<FactAttribute>() is not null)
        .OrderBy(m => m.Name)
        .ToList();
    if (facts.Count == 0) continue;

    foreach (var fact in facts)
    {
        var name = $"{type.Name}.{fact.Name}";
        try
        {
            var instance = Activator.CreateInstance(type)!;
            var result = fact.Invoke(instance, null);
            if (result is Task task) await task;
            if (instance is IDisposable disposable) disposable.Dispose();
            passed++;
            Console.WriteLine($"  PASS {name}");
        }
        catch (TargetInvocationException ex)
        {
            failed++;
            failures.Add($"{name}: {ex.InnerException?.Message ?? ex.Message}");
            Console.WriteLine($"  FAIL {name}: {ex.InnerException?.Message ?? ex.Message}");
        }
        catch (Exception ex)
        {
            failed++;
            failures.Add($"{name}: {ex.Message}");
            Console.WriteLine($"  FAIL {name}: {ex.Message}");
        }
    }
}

Console.WriteLine();
Console.WriteLine($"{passed} passed, {failed} failed.");
return failed == 0 ? 0 : 1;
