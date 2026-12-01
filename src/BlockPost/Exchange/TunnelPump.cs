using System.Net.Sockets;
using System.Net.WebSockets;
using System.Security.Cryptography;
using System.Text;

namespace BlockPost.Exchange;

public static class TunnelPump
{
    public static Task SendHandshakeAsync(WebSocket socket, string message, CancellationToken token) =>
        socket.SendAsync(Encoding.ASCII.GetBytes(message).AsMemory(), WebSocketMessageType.Text, true, token).AsTask();

    public static async Task<string> ReadHandshakeAsync(WebSocket socket, int maximumBytes, CancellationToken token)
    {
        byte[] message = await ReceiveAsync(socket, WebSocketMessageType.Text, maximumBytes, token);
        if (message.Length == 0 || !Ascii.IsValid(message))
            throw new InvalidDataException("Требуется ASCII-конверт открытия туннеля.");
        return Encoding.ASCII.GetString(message);
    }

    public static async Task RunAsync(WebSocket socket, TcpClient tcp,
        TunnelFrameCodec send, TunnelFrameCodec receive, CancellationToken token)
    {
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(token);
        NetworkStream stream = tcp.GetStream();
        var outbound = SendAsync(socket, stream, send, stop.Token);
        var inbound = ReadAsync(socket, tcp, stream, receive, stop.Token);
        var first = await Task.WhenAny(outbound, inbound);
        if (!first.IsCompletedSuccessfully)
        {
            await stop.CancelAsync();
            socket.Abort();
        }
        await Task.WhenAll(outbound, inbound);
        if (socket.State is WebSocketState.Open or WebSocketState.CloseReceived)
            await socket.CloseOutputAsync(WebSocketCloseStatus.NormalClosure, null, token);
    }

    private static async Task SendAsync(WebSocket socket, NetworkStream stream, TunnelFrameCodec codec, CancellationToken token)
    {
        byte[] buffer = new byte[TunnelFrameCodec.MaximumPayloadBytes];
        try
        {
            for (;;)
            {
                int count = await stream.ReadAsync(buffer.AsMemory(), token);
                byte[] frame = codec.Seal(buffer.AsSpan(0, count), final: count == 0);
                await socket.SendAsync(frame.AsMemory(), WebSocketMessageType.Binary, true, token);
                if (count == 0)
                    return;
            }
        }
        finally { CryptographicOperations.ZeroMemory(buffer); }
    }

    private static async Task ReadAsync(WebSocket socket, TcpClient tcp, NetworkStream stream,
        TunnelFrameCodec codec, CancellationToken token)
    {
        for (;;)
        {
            byte[] message = await ReceiveAsync(socket, WebSocketMessageType.Binary, TunnelFrameCodec.MaximumFrameBytes, token);
            var frame = codec.Open(message);
            try
            {
                if (frame.Payload.Length != 0)
                    await stream.WriteAsync(frame.Payload.AsMemory(), token);
                if (frame.Final)
                {
                    // FIN относится только к одному направлению. Ответы в обратную
                    // сторону ещё могут продолжаться после полузакрытия TCP.
                    tcp.Client.Shutdown(SocketShutdown.Send);
                    return;
                }
            }
            finally { CryptographicOperations.ZeroMemory(frame.Payload); }
        }
    }

    private static async Task<byte[]> ReceiveAsync(WebSocket socket, WebSocketMessageType expected, int maximum,
        CancellationToken token)
    {
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(maximum);
        byte[] buffer = new byte[maximum];
        int length = 0;
        for (int fragments = 0; fragments < 256; fragments++)
        {
            var message = await socket.ReceiveAsync(buffer.AsMemory(length), token);
            if (message.MessageType != expected)
                throw new InvalidDataException("Получен неожиданный тип сообщения туннеля.");
            length += message.Count;
            if (message.EndOfMessage)
                return buffer.AsSpan(0, length).ToArray();
            if (length == maximum)
                break;
        }
        throw new InvalidDataException("Сообщение туннеля превышает допустимый размер.");
    }
}
