using System.Diagnostics;
using BlockPost;

internal sealed class TransferLimits
{
    public const int DefaultMaximum = 1;
    public const int DefaultQueueMaximum = TransferLimitStore.DefaultQueueMaximum;

    private readonly TransferLimitStore store;
    private readonly object saveGate = new();
    private readonly object gate = new();
    private readonly LinkedList<Waiter> pending = new();
    private int current;
    private int queueMaximum;
    private int activeInbound;
    private int activeOutbound;
    private int deferred;

    public TransferLimits(TransferLimitStore store, int configuredMaximum, int configuredQueueMaximum = DefaultQueueMaximum)
    {
        ArgumentNullException.ThrowIfNull(store);
        if (configuredMaximum is < TransferLimitStore.Minimum or > TransferLimitStore.Maximum)
            throw new ArgumentOutOfRangeException(nameof(configuredMaximum));
        if (configuredQueueMaximum is < TransferLimitStore.MinimumQueueMaximum or > TransferLimitStore.MaximumQueueMaximum)
            throw new ArgumentOutOfRangeException(nameof(configuredQueueMaximum));
        this.store = store;
        var saved = store.Load();
        current = saved.Maximum ?? configuredMaximum;
        queueMaximum = saved.QueueMaximum ?? configuredQueueMaximum;
    }

    public (int Maximum, int Active, int QueueMaximum, int Queued) Read()
    {
        lock (gate)
            return (current, Active, queueMaximum, pending.Count);
    }

    public int ReadDeferredCount()
    {
        lock (gate)
            return deferred;
    }

    public bool HasActiveOutbound()
    {
        lock (gate)
            return activeOutbound != 0;
    }

    public void Save(int maximum, int queueMaximum)
    {
        lock (saveGate)
        {
            // Публикуем значение после записи на диск. При сбое продолжаем
            // применять оба действующих лимита. Снижение ёмкости не вытесняет очередь.
            store.Save(maximum, queueMaximum);
            lock (gate)
            {
                current = maximum;
                this.queueMaximum = queueMaximum;
                PromoteWaiters();
            }
        }
    }

    public Slot? TryAcquireInbound()
    {
        lock (gate)
        {
            // При активной отправке новый приём отклоняем даже при свободном слоте.
            // Уже принятая передача продолжает работу со своим слотом.
            return activeOutbound == 0 && Active < current && pending.Count == 0 && HasAdmissionCapacity
                ? AcquireSlot(outbound: false) : null;
        }
    }

    public Task<Slot?> AcquireAsync(CancellationToken cancellationToken) => AcquireAsync(null, cancellationToken);

    public async Task<Slot?> AcquireAsync(string? recipient, CancellationToken cancellationToken)
    {
        LinkedListNode<Waiter> node;
        lock (gate)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (!HasAdmissionCapacity)
                return null;
            if (Active < current && pending.Count == 0)
                return AcquireSlot(outbound: true);
            node = pending.AddLast(new Waiter(recipient, cancellationToken));
        }
        return await WaitForSlotAsync(node, cancellationToken).ConfigureAwait(false);
    }

    public async Task<Slot?> DeferAsync(Slot slot, string recipient, TimeSpan delay, CancellationToken cancellationToken,
        Func<TimeSpan, CancellationToken, Task>? delayAsync = null)
    {
        ArgumentNullException.ThrowIfNull(slot);
        ArgumentException.ThrowIfNullOrWhiteSpace(recipient);
        ArgumentOutOfRangeException.ThrowIfLessThan(delay, TimeSpan.Zero);
        lock (gate)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (!slot.IsOutbound || !slot.TryRelinquish(this))
                throw new InvalidOperationException("Можно отложить только действующий исходящий слот этой очереди.");
            Debug.Assert(activeOutbound > 0);
            activeOutbound--;
            deferred++;
            PromoteWaiters(recipient);
        }

        try
        {
            await (delayAsync is null ? Task.Delay(delay, cancellationToken) : delayAsync(delay, cancellationToken))
                .ConfigureAwait(false);
        }
        catch
        {
            lock (gate)
                deferred--;
            throw;
        }

        LinkedListNode<Waiter> node;
        lock (gate)
        {
            deferred--;
            cancellationToken.ThrowIfCancellationRequested();
            // Место уже зарезервировано при первой попытке. После паузы
            // возвращаем запрос в хвост, даже если администратор снизил лимит.
            node = pending.AddLast(new Waiter(recipient, cancellationToken));
            PromoteWaiters();
        }
        return await WaitForSlotAsync(node, cancellationToken).ConfigureAwait(false);
    }

    private int Active => activeInbound + activeOutbound;

    private bool HasAdmissionCapacity => Active + pending.Count + deferred < current + queueMaximum;

    private async Task<Slot> WaitForSlotAsync(LinkedListNode<Waiter> node, CancellationToken cancellationToken)
    {
        // Выдача слота может совпасть с отменой и опередить регистрацию.
        // В таком случае возвращаем уже выданный слот следующему запросу.
        using var registration = cancellationToken.Register(() => CancelWaiter(node));
        var slot = await node.Value.Completion.Task.ConfigureAwait(false);
        if (cancellationToken.IsCancellationRequested)
        {
            slot.Dispose();
            cancellationToken.ThrowIfCancellationRequested();
        }
        return slot;
    }

    private Slot AcquireSlot(bool outbound)
    {
        var slot = new Slot(this, outbound);
        if (outbound)
            activeOutbound++;
        else
            activeInbound++;
        return slot;
    }

    private void CancelWaiter(LinkedListNode<Waiter> node)
    {
        lock (gate)
        {
            if (node.List is null)
                return;
            pending.Remove(node);
            node.Value.Completion.SetCanceled(node.Value.Token);
        }
    }

    private void PromoteWaiters(string? preferDifferentFrom = null)
    {
        while (Active < current && pending.First is { } node)
        {
            // Слот, освобождённый занятым получателем, сначала отдаём другому.
            // Для остальных слотов и при отсутствии альтернативы действует FIFO.
            if (preferDifferentFrom is not null)
            {
                LinkedListNode<Waiter>? alternative = node;
                while (alternative is not null &&
                    string.Equals(alternative.Value.Recipient, preferDifferentFrom, StringComparison.Ordinal))
                    alternative = alternative.Next;
                node = alternative ?? node;
            }
            pending.Remove(node);
            var waiter = node.Value;
            if (waiter.Token.IsCancellationRequested)
            {
                waiter.Completion.SetCanceled(waiter.Token);
                continue;
            }
            waiter.Completion.SetResult(AcquireSlot(outbound: true));
            preferDifferentFrom = null;
        }
    }

    private void Release(bool outbound)
    {
        lock (gate)
        {
            if (outbound)
            {
                Debug.Assert(activeOutbound > 0);
                activeOutbound--;
            }
            else
            {
                Debug.Assert(activeInbound > 0);
                activeInbound--;
            }
            PromoteWaiters();
        }
    }

    private sealed class Waiter(string? recipient, CancellationToken token)
    {
        public string? Recipient { get; } = recipient;
        public CancellationToken Token { get; } = token;
        public TaskCompletionSource<Slot> Completion { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
    }

    internal sealed class Slot(TransferLimits owner, bool outbound) : IDisposable
    {
        private TransferLimits? limits = owner;

        internal bool IsOutbound { get; } = outbound;

        internal bool TryRelinquish(TransferLimits owner) =>
            Interlocked.CompareExchange(ref limits, null, owner) == owner;

        public void Dispose() => Interlocked.Exchange(ref limits, null)?.Release(IsOutbound);
    }
}
