using VectorOne.Antivirus;
using VectorOne.Processes;
using VectorOne.Response;

namespace VectorOne;

public class Program
{
    public static int Main(string[] args)
    {
        var builder = Host.CreateApplicationBuilder(args);
        builder.Services.AddSingleton<QuarantineService>();
        builder.Services.AddSingleton<ICommandRunner, CommandRunner>();
        builder.Services.AddSingleton<HostIsolationService>();
        builder.Services.AddSingleton<ProcessMonitor>();
        builder.Services.AddHostedService(services => services.GetRequiredService<ProcessMonitor>());
        builder.Services.AddHostedService<DefenderMonitor>();
        builder.Services.AddHostedService<Worker>();

        using var host = builder.Build();

        // Local recovery for an isolated endpoint whose Brain is gone.
        if (args.Contains("--release-isolation"))
        {
            var result = host.Services.GetRequiredService<HostIsolationService>().Release();
            Console.WriteLine(result.Details);
            return result.Status == "failed" ? 1 : 0;
        }

        host.Run();
        return 0;
    }
}
