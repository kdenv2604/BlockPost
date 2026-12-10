using System.Security.Cryptography;
using System.Text;
using BlockPost.Exchange;

internal sealed class GatewayPeerReport(GatewayLearningStore learning)
{
    private const int Version = 4;
    private const string FingerprintPrefix = "SHA384:";
    internal const int MaximumReportBytes = 16 * 1024 * 1024;
    private const int MaximumReportPeers = 16384;

    private sealed record Binding(string Direction, string Endpoint, string Route);
    private sealed record Observation(Binding Binding, string Fingerprint);
    private sealed record FingerprintReport(int Version, string LocalIncomingFingerprint,
        string LocalOutgoingFingerprint, Observation[] Peers);
    private sealed record ComparedPeer(Observation Expected, string Status);

    public string Report(string incomingIdentity, string outgoingIdentity)
    {
        byte[] report = CompactJose.Serialize(ReadReport(incomingIdentity, outgoingIdentity));
        if (report.Length > MaximumReportBytes)
            throw new InvalidDataException("Отчёт об отпечатках превышает допустимый размер.");
        return Encoding.UTF8.GetString(report);
    }

    public string Compare(string incomingIdentity, string outgoingIdentity, string otherJson)
    {
        ArgumentNullException.ThrowIfNull(otherJson);
        if (otherJson.Length > MaximumReportBytes || Encoding.UTF8.GetByteCount(otherJson) > MaximumReportBytes)
            throw new InvalidDataException("Отчёт об отпечатках превышает допустимый размер.");

        var other = CompactJose.Deserialize<FingerprintReport>(Encoding.UTF8.GetBytes(otherJson));
        if (other.Version != Version || !IsFingerprint(other.LocalIncomingFingerprint) ||
            !IsFingerprint(other.LocalOutgoingFingerprint) ||
            other.LocalIncomingFingerprint == other.LocalOutgoingFingerprint ||
            other.Peers is not { Length: <= MaximumReportPeers })
            throw new InvalidDataException("Недопустимый формат отчёта об отпечатках.");

        var remoteBindings = new HashSet<Binding>();
        foreach (var observation in other.Peers)
        {
            if (observation is null || observation.Binding is null || !IsFingerprint(observation.Fingerprint))
                throw new InvalidDataException("Отчёт содержит недопустимый отпечаток.");
            ValidateBinding(observation.Binding);
            if (!remoteBindings.Add(observation.Binding))
                throw new InvalidDataException("В отчёте повторяется привязка маршрута.");
        }

        var local = ReadReport(incomingIdentity, outgoingIdentity);
        if (local.LocalIncomingFingerprint == other.LocalIncomingFingerprint ||
            local.LocalIncomingFingerprint == other.LocalOutgoingFingerprint ||
            local.LocalOutgoingFingerprint == other.LocalIncomingFingerprint ||
            local.LocalOutgoingFingerprint == other.LocalOutgoingFingerprint)
            throw new InvalidDataException("Для сверки нужен отчёт другого шлюза с отдельными ключами.");

        // Входящий маршрут видит исходящий ключ партнёра. Его ответное
        // исходящее наблюдение должно содержать наш входящий ключ.
        var reciprocal = other.Peers.Where(peer => peer.Fingerprint ==
            (peer.Binding.Direction == "incoming" ? local.LocalOutgoingFingerprint : local.LocalIncomingFingerprint))
            .Select(peer => (Direction: peer.Binding.Direction == "incoming" ? "outgoing" : "incoming", peer.Binding.Route))
            .ToHashSet();
        var matches = local.Peers.Select(peer =>
        {
            bool reverseSeen = reciprocal.Contains((peer.Binding.Direction, peer.Binding.Route));
            string expectedFingerprint = peer.Binding.Direction == "incoming"
                ? other.LocalOutgoingFingerprint : other.LocalIncomingFingerprint;
            // Имена маршрутов могут повторяться у разных шлюзов. Без совпадения двух ключей
            // совпадение маршрута означает повод проверить запись, а не подтверждение личности.
            string status = (peer.Fingerprint == expectedFingerprint, reverseSeen) switch
            {
                (true, true) => "matched",
                (true, false) => "missing-reciprocal-observation",
                (false, true) => "possible-conflict",
                _ => "unverified"
            };
            return new ComparedPeer(peer, status);
        }).ToArray();

        // Отчёт получен от оператора отдельно. Сверка не меняет закреплённые ключи или допуски.
        return Encoding.UTF8.GetString(CompactJose.Serialize(new
        {
            Version,
            local.LocalIncomingFingerprint,
            local.LocalOutgoingFingerprint,
            PeerIncomingFingerprint = other.LocalIncomingFingerprint,
            PeerOutgoingFingerprint = other.LocalOutgoingFingerprint,
            Peers = matches
        }));
    }

    private FingerprintReport ReadReport(string incomingIdentity, string outgoingIdentity)
    {
        string incoming = GatewayPeerIdentity.GetFingerprint(GatewayPeerIdentity.ParseReference(incomingIdentity));
        string outgoing = GatewayPeerIdentity.GetFingerprint(GatewayPeerIdentity.ParseReference(outgoingIdentity));
        if (incoming == outgoing)
            throw new InvalidDataException("Входящие и исходящие ключи Gateway должны быть разными.");
        GatewayLearnedPeer[] peers = learning.ListPeers();
        if (peers.Length > MaximumReportPeers)
            throw new InvalidDataException("В списке слишком много отпечатков.");
        return new FingerprintReport(Version, incoming, outgoing, peers.Select(peer =>
            new Observation(new Binding(peer.Direction, peer.Endpoint, peer.Route), peer.Fingerprint)).ToArray());
    }

    private static void ValidateBinding(Binding binding)
    {
        if (binding.Direction is not ("incoming" or "outgoing") ||
            binding.Endpoint is not { Length: > 0 and <= 2048 } || binding.Endpoint.Any(char.IsControl) ||
            binding.Route is not { Length: > 0 and <= 512 })
            throw new InvalidDataException("Недопустимая привязка изученного шлюза.");
        GatewaySecureTunnel.RequireRoute(binding.Route);
    }

    private static bool IsFingerprint(string? value) =>
        value is not null && value.Length == FingerprintPrefix.Length + 2 * SHA384.HashSizeInBytes &&
        value.StartsWith(FingerprintPrefix, StringComparison.Ordinal) &&
        value.AsSpan(FingerprintPrefix.Length).IndexOfAnyExcept("0123456789ABCDEF") < 0;

}
