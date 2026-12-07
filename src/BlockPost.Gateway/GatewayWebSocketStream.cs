using System.Net.WebSockets;

internal sealed class GatewayWebSocketStream(WebSocket socket) : Stream
{
    private const int ChunkBytes = 16 * 1024;
    private const int MaximumEmptyChunks = 16;

    public override bool CanRead => true;
    public override bool CanSeek => false;
    public override bool CanWrite => true;
    public override long Length => throw new NotSupportedException();
    public override long Position
    {
        get => throw new NotSupportedException();
        set => throw new NotSupportedException();
    }

    public override void Flush() { }
    public override Task FlushAsync(CancellationToken cancellationToken) =>
        cancellationToken.IsCancellationRequested ? Task.FromCanceled(cancellationToken) : Task.CompletedTask;

    public override int Read(byte[] buffer, int offset, int count) =>
        ReadAsync(buffer.AsMemory(offset, count)).AsTask().GetAwaiter().GetResult();

    public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
        ReadAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();

    public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (buffer.IsEmpty)
            return 0;
        for (int attempt = 0; attempt < MaximumEmptyChunks; attempt++)
        {
            var frame = await socket.ReceiveAsync(buffer, cancellationToken);
            // Только TLS close_notify завершает чтение. Внешнее закрытие до него считается обрывом.
            if (frame.MessageType != WebSocketMessageType.Binary)
                throw new IOException("Получено недопустимое сообщение транспортного туннеля TLS.");
            if (frame.Count != 0)
                return frame.Count;
        }
        throw new IOException("Получено слишком много пустых сообщений транспортного туннеля TLS.");
    }

    public override void Write(byte[] buffer, int offset, int count) =>
        WriteAsync(buffer.AsMemory(offset, count)).AsTask().GetAwaiter().GetResult();

    public override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
        WriteAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();

    public override async ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        while (!buffer.IsEmpty)
        {
            int count = Math.Min(ChunkBytes, buffer.Length);
            await socket.SendAsync(buffer[..count], WebSocketMessageType.Binary, true, cancellationToken);
            buffer = buffer[count..];
        }
    }

    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
    public override void SetLength(long value) => throw new NotSupportedException();
}
