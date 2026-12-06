using System.Threading.Channels;
using Il2CppInspector.Redux.FrontendCore;
using Microsoft.AspNetCore.SignalR.Client;
using Spectre.Console;

namespace Il2CppInspector.Redux.CLI;

public class CliClient : IDisposable
{
    public bool ImportCompleted { get; private set; }

    private int _activeLoadingSessions;
    private Task? _loadingSpinnerTask;

    private readonly HubConnection _connection;
    private readonly List<IDisposable> _commandListeners = [];

    private Channel<string>? _logMessageChannel;

    public CliClient(HubConnection connection)
    {
        _connection = connection;

        _commandListeners.Add(_connection.On<string>(nameof(UiClient.ShowLogMessage), ShowLogMessage));
        _commandListeners.Add(_connection.On(nameof(UiClient.BeginLoading), BeginLoading));
        _commandListeners.Add(_connection.On(nameof(UiClient.FinishLoading), FinishLoading));
        _commandListeners.Add(_connection.On<string>(nameof(UiClient.ShowInfoToast), ShowInfoToast));
        _commandListeners.Add(_connection.On<string>(nameof(UiClient.ShowSuccessToast), ShowSuccessToast));
        _commandListeners.Add(_connection.On<string>(nameof(UiClient.ShowErrorToast), ShowErrorToast));
        _commandListeners.Add(_connection.On(nameof(UiClient.OnImportCompleted), OnImportCompleted));
    }

    public async ValueTask OnUiLaunched(CancellationToken cancellationToken = default)
    {
        await _connection.InvokeAsync(nameof(Il2CppHub.OnUiLaunched), cancellationToken);
    }

    public async ValueTask SubmitInputFiles(List<string> inputFiles, CancellationToken cancellationToken = default)
    {
        await _connection.InvokeAsync(nameof(Il2CppHub.SubmitInputFiles), inputFiles, cancellationToken);
    }

    public async ValueTask QueueExport(string exportTypeId, string outputDirectory, Dictionary<string, string> settings, 
        CancellationToken cancellationToken = default)
    {
        await _connection.InvokeAsync(nameof(Il2CppHub.QueueExport), exportTypeId, outputDirectory, settings, cancellationToken);
    }

    public async ValueTask StartExport(CancellationToken cancellationToken = default)
    {
        await _connection.InvokeAsync(nameof(Il2CppHub.StartExport), cancellationToken);
    }

    public async ValueTask<List<string>> GetPotentialUnityVersions(CancellationToken cancellationToken = default)
        => await _connection.InvokeAsync<List<string>>(nameof(Il2CppHub.GetPotentialUnityVersions), cancellationToken);

    public async ValueTask ExportIl2CppFiles(string outputDirectory, CancellationToken cancellationToken = default)
    {
        await _connection.InvokeAsync(nameof(Il2CppHub.ExportIl2CppFiles), outputDirectory, cancellationToken);
    }

    public async ValueTask<string> GetInspectorVersion(CancellationToken cancellationToken = default) 
        => await _connection.InvokeAsync<string>(nameof(Il2CppHub.GetInspectorVersion), cancellationToken);

    public async ValueTask SetSettings(InspectorSettings settings, CancellationToken cancellationToken = default)
    {
        await _connection.InvokeAsync(nameof(Il2CppHub.SetSettings), settings, cancellationToken);
    }

    public async ValueTask WaitForLoadingToFinishAsync(CancellationToken cancellationToken = default)
    {
        while (Volatile.Read(ref _activeLoadingSessions) > 0)
            await Task.Delay(10, cancellationToken);

        var spinnerTask = Interlocked.Exchange(ref _loadingSpinnerTask, null);
        if (spinnerTask != null)
            await spinnerTask.WaitAsync(cancellationToken);
    }

    private void ShowLogMessage(string message)
    {
        var channel = Volatile.Read(ref _logMessageChannel);
        if (channel != null && channel.Writer.TryWrite(message))
            return;

        AnsiConsole.MarkupLineInterpolated($"[white bold]{message}[/]");
    }

    private void BeginLoading()
    {
        Interlocked.Increment(ref _activeLoadingSessions);

        var channel = Channel.CreateUnbounded<string>(new UnboundedChannelOptions
        {
            SingleReader = true,
            SingleWriter = false,
            AllowSynchronousContinuations = true
        });

        Volatile.Write(ref _logMessageChannel, channel);

        var spinnerTask = AnsiConsole.Status()
            .Spinner(Spinner.Known.Triangle)
            .StartAsync("Loading", async ctx =>
            {
                await foreach (var newLogMessage in channel.Reader.ReadAllAsync())
                {
                    ctx.Status(newLogMessage);
                }
            });

        Volatile.Write(ref _loadingSpinnerTask, spinnerTask);
    }

    private void FinishLoading()
    {
        Interlocked.Exchange(ref _logMessageChannel, null)?.Writer.TryComplete();
        Interlocked.Decrement(ref _activeLoadingSessions);
    }

    private static void ShowInfoToast(string message)
    {
        AnsiConsole.MarkupLineInterpolated($"[bold white]INFO: {message}[/]");
    }

    private static void ShowSuccessToast(string message)
    {
        AnsiConsole.MarkupLineInterpolated($"[bold][green]SUCCESS: [/] [white]{message}[/][/]");
    }

    private static void ShowErrorToast(string message)
    {
        AnsiConsole.MarkupLineInterpolated($"[bold][red]ERROR: [/] [white]{message}[/][/]");
    }

    private void OnImportCompleted()
    {
        ImportCompleted = true;
    }


    public void Dispose()
    {
        GC.SuppressFinalize(this);

        Interlocked.Exchange(ref _logMessageChannel, null)?.Writer.TryComplete();

        foreach (var listener in _commandListeners)
            listener.Dispose();
    }
}