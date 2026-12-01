using System.Security.Cryptography;

namespace BlockPost.Security;

public interface IExchangeKeyStore
{
    ServerExchangeKeys Load();
    ServerExchangeKeys CreateOrLoad();
}

/// <summary>Stores the exchange key bundle as an authenticated, encrypted SQLite record.</summary>
public sealed class VaultExchangeKeyStore(string databasePath, string sqliteLibraryPath, string keyFilePath, string scope)
    : IExchangeKeyStore
{
    public ServerExchangeKeys Load()
    {
        byte[] bundle = AeadSqliteVault.Read(databasePath, sqliteLibraryPath, keyFilePath, scope);
        try { return ServerExchangeKeyStore.ReadBundle(bundle); }
        finally { CryptographicOperations.ZeroMemory(bundle); }
    }

    // The operator's init command serializes provisioning and is the only caller that creates keys.
    public ServerExchangeKeys CreateOrLoad()
    {
        try { return Load(); }
        catch (FileNotFoundException) { }

        ServerExchangeKeyStore.GenerateBundle(bundle =>
            AeadSqliteVault.WriteNew(databasePath, sqliteLibraryPath, keyFilePath, scope, bundle));
        return Load();
    }
}
