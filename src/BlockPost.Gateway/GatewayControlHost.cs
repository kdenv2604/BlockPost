using System.IO.Pipes;
using System.Net.Sockets;
using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using BlockPost.Administration;
using Microsoft.AspNetCore.Server.Kestrel.Core;

internal static class GatewayControlHost
{
    public static WebApplicationBuilder CreateBuilder(string path) => OperatingSystem.IsWindows()
        ? CreateWindowsBuilder(path)
        : LocalAdministrationHost.CreateBuilder(path);

    [SupportedOSPlatform("windows")]
    private static WebApplicationBuilder CreateWindowsBuilder(string path)
    {
        string pipe = PipeName(path);
        var builder = WebApplication.CreateSlimBuilder(new WebApplicationOptions { EnvironmentName = Environments.Production });
        builder.WebHost.PreferHostingUrls(false);
        builder.WebHost.UseNamedPipes(options =>
        {
            options.CurrentUserOnly = false;
            options.PipeSecurity = LocalManagementAccess();
        });
        builder.WebHost.ConfigureKestrel(options =>
        {
            options.Configure(new ConfigurationBuilder().Build(), reloadOnChange: false);
            options.AddServerHeader = false;
            options.ListenNamedPipe(pipe, listener => listener.Protocols = HttpProtocols.Http1);
        });
        return builder;
    }

    public static HttpClient CreateClient(string path)
    {
        bool windows = OperatingSystem.IsWindows();
        string endpoint = windows ? PipeName(path) : path;
        return new HttpClient(new SocketsHttpHandler
        {
            UseProxy = false,
            AllowAutoRedirect = false,
            ConnectCallback = (_, cancellation) => OperatingSystem.IsWindows()
                ? ConnectPipeAsync(endpoint, cancellation)
                : ConnectUnixAsync(endpoint, cancellation)
        })
        {
            BaseAddress = new Uri("http://localhost/"),
            Timeout = TimeSpan.FromSeconds(10)
        };
    }

    [SupportedOSPlatform("windows")]
    private static PipeSecurity LocalManagementAccess()
    {
        using var identity = WindowsIdentity.GetCurrent();
        var owner = identity.User ?? throw new InvalidOperationException("The Gateway service needs a local user SID.");
        var administrators = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
        var network = new SecurityIdentifier(WellKnownSidType.NetworkSid, null);
        var security = new PipeSecurity();
        // A remote logon is denied even when it carries an administrator group SID.
        security.AddAccessRule(new PipeAccessRule(network, PipeAccessRights.FullControl, AccessControlType.Deny));
        security.AddAccessRule(new PipeAccessRule(owner, PipeAccessRights.FullControl, AccessControlType.Allow));
        security.AddAccessRule(new PipeAccessRule(administrators, PipeAccessRights.ReadWrite, AccessControlType.Allow));
        return security;
    }

    private static string PipeName(string path)
    {
        if (!Path.IsPathFullyQualified(path) || Path.EndsInDirectorySeparator(path))
            throw new ArgumentException("The Gateway control path must be absolute.", nameof(path));
        byte[] name = Encoding.UTF8.GetBytes(Path.GetFullPath(path).ToUpperInvariant());
        return "blockpost-control-" + Convert.ToHexString(SHA256.HashData(name));
    }

    [SupportedOSPlatform("windows")]
    private static async ValueTask<Stream> ConnectPipeAsync(string pipe, CancellationToken cancellation)
    {
        var stream = new NamedPipeClientStream(".", pipe, PipeAccessRights.ReadWrite, PipeOptions.Asynchronous,
            TokenImpersonationLevel.Identification, HandleInheritability.None);
        try
        {
            await stream.ConnectAsync(cancellation);
            return stream;
        }
        catch
        {
            stream.Dispose();
            throw;
        }
    }

    private static async ValueTask<Stream> ConnectUnixAsync(string path, CancellationToken cancellation)
    {
        var socket = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
        try
        {
            await socket.ConnectAsync(new UnixDomainSocketEndPoint(path), cancellation);
            return new NetworkStream(socket, ownsSocket: true);
        }
        catch
        {
            socket.Dispose();
            throw;
        }
    }
}
