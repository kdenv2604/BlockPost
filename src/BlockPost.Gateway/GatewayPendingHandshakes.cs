using System.Net;

internal sealed class GatewayPendingHandshakes(int maximum, int maximumPerIp)
{
    private readonly object _gate = new();
    private readonly Dictionary<IPAddress, int> _sources = new();
    private int _total;

    public IDisposable? TryEnter(IPAddress? remoteIp)
    {
        // IPv4 и IPv4-mapped IPv6 делят один лимит. Соединения без адреса
        // тоже делят одну квоту, чтобы отсутствие метаданных не отменяло проверку.
        IPAddress source = remoteIp is { IsIPv4MappedToIPv6: true } ? remoteIp.MapToIPv4() : remoteIp ?? IPAddress.None;
        lock (_gate)
        {
            int count = _sources.GetValueOrDefault(source);
            if (_total >= maximum || count >= maximumPerIp)
                return null;
            _sources[source] = count + 1;
            ++_total;
            return new Admission(this, source);
        }
    }

    private void Leave(IPAddress source)
    {
        lock (_gate)
        {
            int count = _sources[source];
            if (count == 1)
                _sources.Remove(source);
            else
                _sources[source] = count - 1;
            --_total;
        }
    }

    private sealed class Admission(GatewayPendingHandshakes owner, IPAddress source) : IDisposable
    {
        private GatewayPendingHandshakes? _owner = owner;
        public void Dispose() => Interlocked.Exchange(ref _owner, null)?.Leave(source);
    }
}
