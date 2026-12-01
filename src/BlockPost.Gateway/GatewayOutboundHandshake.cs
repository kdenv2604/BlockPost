using System.Net.Sockets;
using System.Net.WebSockets;
using System.Security.Cryptography;
using BlockPost.Exchange;
using BlockPost.Security;

internal static class GatewayOutboundHandshake
{
    // The transport owner opens and disposes both connections. Only the handshake uses its deadline.
    public static async Task RunAsync(WebSocket wire, TcpClient local, TunnelProtocol protocol,
        IExchangeKeyStore keys, byte[] trustedSigningSpki, byte[] trustedEncryptionSpki, string route,
        long maximumLifetimeSeconds, int maxHandshakeBytes, Func<CancellationToken, Task> accepted,
        CancellationToken handshakeToken, CancellationToken stopping)
    {
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(maximumLifetimeSeconds);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(maxHandshakeBytes);
        ArgumentNullException.ThrowIfNull(accepted);

        TunnelFrameCodec? send = null;
        TunnelFrameCodec? receive = null;
        try
        {
            using (var handshake = CancellationTokenSource.CreateLinkedTokenSource(handshakeToken, stopping))
            {
                handshake.Token.ThrowIfCancellationRequested();
                var open = TunnelProtocol.CreateOpenContent(route);
                try
                {
                    using var peerSigner = CompactJose.ImportSignatureKey(trustedSigningSpki);
                    string peerSigningKeyId = CompactJose.GetKeyId(trustedSigningSpki);
                    string requestId = TunnelProtocol.CreateRequestId();
                    string openJws;
                    using (var localKeys = keys.Load())
                    using (var peerRecipient = CompactJose.ImportRecipientKey(trustedEncryptionSpki))
                    {
                        long issuedAt = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
                        openJws = protocol.SealOpen(open, TunnelProtocol.GatewayRole, requestId, issuedAt,
                            checked(issuedAt + maximumLifetimeSeconds), localKeys.SigningKey,
                            CompactJose.GetKeyId(localKeys.ExportSigningSpki()), peerRecipient,
                            CompactJose.GetKeyId(trustedEncryptionSpki));
                    }

                    await TunnelPump.SendHandshakeAsync(wire, openJws, handshake.Token);
                    string acceptJws = await TunnelPump.ReadHandshakeAsync(wire, maxHandshakeBytes, handshake.Token);
                    var session = protocol.OpenAccept(acceptJws, route, requestId, openJws, open.ReplyKey,
                        peerSigner, peerSigningKeyId);
                    send = new TunnelFrameCodec(open.ClientToServerKey, session.SessionId, clientToServer: true);
                    receive = new TunnelFrameCodec(open.ServerToClientKey, session.SessionId, clientToServer: false);
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(open.ClientToServerKey);
                    CryptographicOperations.ZeroMemory(open.ServerToClientKey);
                    CryptographicOperations.ZeroMemory(open.ReplyKey);
                }

                handshake.Token.ThrowIfCancellationRequested();
                await accepted(handshake.Token);
            }

            await TunnelPump.RunAsync(wire, local, send, receive, stopping);
        }
        finally
        {
            receive?.Dispose();
            send?.Dispose();
        }
    }
}
