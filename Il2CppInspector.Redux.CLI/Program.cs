using Il2CppInspector.Redux.CLI;
using Il2CppInspector.Redux.CLI.Commands;
using Il2CppInspector.Redux.FrontendCore;
using Microsoft.AspNetCore.SignalR;
using Spectre.Console;
using Spectre.Console.Cli;

var builder = WebApplication.CreateSlimBuilder();

if (Environment.GetEnvironmentVariable("ASPNETCORE_URLS") == null)
{
    builder.WebHost.UseUrls("http://127.0.0.1:0");
}

builder.Services.ConfigureHttpJsonOptions(options =>
{
    options.SerializerOptions.TypeInfoResolverChain.Insert(0, FrontendCoreJsonSerializerContext.Default);
});

builder.Services.Configure<JsonHubProtocolOptions>(options =>
{
    options.PayloadSerializerOptions.TypeInfoResolverChain.Insert(0, FrontendCoreJsonSerializerContext.Default);
});

builder.Services.AddFrontendCore();
builder.Logging.ClearProviders();

await using var app = builder.Build();

var isShuttingDownNormally = 0;

static void ExitOnInterrupt()
{
    try
    {
        AnsiConsole.Console.Cursor.Show(true);
    }
    catch
    {
        // Ignore when stdout is redirected or terminal is unavailable
    }

    Environment.Exit(130);
}

app.Lifetime.ApplicationStopping.Register(() =>
{
    if (Volatile.Read(ref isShuttingDownNormally) == 0)
        ExitOnInterrupt();
});

Console.CancelKeyPress += (_, _) =>
{
    if (Volatile.Read(ref isShuttingDownNormally) == 0)
        ExitOnInterrupt();
};

app.UseCors();

app.MapFrontendCore();

await app.StartAsync();

var serverUrl = app.Urls.First();
var port = new Uri(serverUrl).Port;

var commandServiceProvider = new ServiceCollection();
commandServiceProvider.AddSingleton(new PortProvider(port));

var commandTypeRegistrar = new ServiceTypeRegistrar(commandServiceProvider);
var consoleApp = new CommandApp<InteractiveCommand>(commandTypeRegistrar);

consoleApp.Configure(config =>
{
    config.AddCommand<ProcessCommand>("process")
        .WithDescription("Processes the provided input data into one or more output formats.");
});

int exitCode;
try
{
    exitCode = await consoleApp.RunAsync(args);
}
finally
{
    Volatile.Write(ref isShuttingDownNormally, 1);
}

await app.StopAsync();
return exitCode;