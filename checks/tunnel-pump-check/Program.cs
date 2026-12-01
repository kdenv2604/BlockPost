using System.Net;
using System.Net.Sockets;
using System.Net.WebSockets;
using System.Security.Cryptography;
using BlockPost.Exchange;

using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(12));
var (user, clientStream) = await ConnectPair(deadline.Token);
var (clientWire, serverWire) = await ConnectPair(deadline.Token);
var (serverStream, backend) = await ConnectPair(deadline.Token);
using var userHandle = user;
using var clientStreamHandle = clientStream;
using var clientWireHandle = clientWire;
using var serverWireHandle = serverWire;
using var serverStreamHandle = serverStream;
using var backendHandle = backend;
using var clientWs = WebSocket.CreateFromStream(clientWire.GetStream(), false, null, Timeout.InfiniteTimeSpan);
using var serverWs = WebSocket.CreateFromStream(serverWire.GetStream(), true, null, Timeout.InfiniteTimeSpan);
var session = TunnelProtocol.CreateSessionId();
byte[] toServer = RandomNumberGenerator.GetBytes(32);
byte[] toClient = RandomNumberGenerator.GetBytes(32);
using var clientSend = new TunnelFrameCodec(toServer, session, true);
using var clientReceive = new TunnelFrameCodec(toClient, session, false);
using var serverSend = new TunnelFrameCodec(toClient, session, false);
using var serverReceive = new TunnelFrameCodec(toServer, session, true);
CryptographicOperations.ZeroMemory(toServer);
CryptographicOperations.ZeroMemory(toClient);

var clientPump = TunnelPump.RunAsync(clientWs, clientStream, clientSend, clientReceive, deadline.Token);
var serverPump = TunnelPump.RunAsync(serverWs, serverStream, serverSend, serverReceive, deadline.Token);

byte[] request = RandomNumberGenerator.GetBytes(48 * 1024 + 13);
byte[] reply = RandomNumberGenerator.GetBytes(72 * 1024 + 29);
var clientSide = ExchangeAsClient();
var backendSide = ExchangeAsBackend();
await Task.WhenAll(clientSide, backendSide, clientPump, serverPump).WaitAsync(deadline.Token);
Console.WriteLine("PASS: encrypted WebSocket duplex, multi-frame binary data, TCP FIN, reply after FIN, shutdown.");

async Task ExchangeAsClient()
{
    var stream = user.GetStream();
    await stream.WriteAsync(request, deadline.Token);
    user.Client.Shutdown(SocketShutdown.Send);
    await ReadExactAndEof(stream, reply);
}

async Task ExchangeAsBackend()
{
    var stream = backend.GetStream();
    await ReadExactAndEof(stream, request);
    await stream.WriteAsync(reply, deadline.Token);
    backend.Client.Shutdown(SocketShutdown.Send);
}

async Task ReadExactAndEof(NetworkStream stream, byte[] expected)
{
    byte[] buffer = new byte[expected.Length];
    await stream.ReadExactlyAsync(buffer, deadline.Token);
    if (!buffer.AsSpan().SequenceEqual(expected) || await stream.ReadAsync(new byte[1], deadline.Token) != 0)
        throw new InvalidDataException("Содержимое или граница TCP-потока отличаются.");
}

static async Task<(TcpClient Client, TcpClient Server)> ConnectPair(CancellationToken token)
{
    using var listener = new TcpListener(IPAddress.Loopback, 0);
    listener.Start();
    var address = (IPEndPoint)listener.LocalEndpoint;
    var client = new TcpClient();
    try
    {
        await client.ConnectAsync(address.Address, address.Port, token);
        return (client, await listener.AcceptTcpClientAsync(token));
    }
    catch
    {
        client.Dispose();
        throw;
    }
}
