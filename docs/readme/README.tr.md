# BlockPost Quantum-Safe Gateway

Kuantum sonrası koruma

[Tüm diller](../../README.md#languages)

BlockPost, mevcut TCP hizmetlerini güvenilen düğümler arasında hızla şifreli tünellere alan açık kaynaklı bir ağ geçididir. İsteğe bağlı yerel CONNECT vekil sunucusu yapılandırılmış ana makine ve bağlantı noktası çiftlerini kabul eder. Üç taşıma yöntemi de uygulama verisini yetkili hizmete bir TCP akışı olarak iletir. Gateway etkin taşıma yöntemlerini **QUIC → WSS → TLS/TCP** sırasıyla dener ve yalnızca taşıma yöntemine erişilemediğinde sıradakine geçer. TLS, kimlik veya rota doğrulaması başarısız olursa bağlantı denemesi sona erer.

## 4.0.0 protokolü

4.0.0 profili bilinçli olarak **çift hibrittir**: anahtar kurulumu `SecP384r1MLKEM1024` içinde ML-KEM-1024 ile geçici P-384 ECDHE'yi birleştirir; eş kimlik doğrulaması ise hem karşılıklı TLS'de ML-DSA-87'yi hem de oturuma bağlı ayrı bir ECDSA P-384 kanıtını gerektirir. Dış ve iç bağlantılar TLS 1.3 ve tek şifre takımı `TLS_AES_256_GCM_SHA384` kullanır. Her el sıkışması yeni trafik anahtarları üretir. Oturum sürdürme, oturum biletleri ve 0-RTT kapalıdır. Profil RSA, P-256 ve önceki protokol sürümlerini reddeder.

QUIC ve doğrudan TLS/TCP bağlantılarında dış ALPN `blockpost-inner-stream/3` değerini alır. WSS, `http/1.1` ALPN’sini kullanır ve HTTP/1.1 WebSocket yükseltmesi içeren `GET /blockpost/v1/tunnel` isteğini tam olarak `Sec-WebSocket-Protocol: blockpost-inner-stream-v3` başlığıyla kabul eder. Diğer istekler TLS başarıyla kurulduktan sonra **BlockPost · 403 Forbidden** sayfasını alır. Üç taşıma yönteminin iç ALPN değeri `blockpost-inner/4` olarak belirlenmiştir.

`BPI4` kimliği, karşılıklı TLS ile doğrulanan ML-DSA-87 anahtarını ve oturuma bağlı bir kanıtı imzalayan ayrı bir ECDSA P-384 anahtarını bir araya getirir. Anahtar yenilemesi için eşler SLH-DSA-SHAKE-256s kök kimliği `BPR1` değerini sabitleyebilir. Kökün imzaladığı bağlama, geçerli `BPI4` kimliğini sınırlı bir süre için doğrular. `SHA384:` parmak izi kimliğin tüm baytlarını kapsar. Üçüncü taraf kitaplıklar başka algoritmaları destekleyebilir. Ağ geçidi el sıkışma ve kimlik doğrulamasında bu profili uygular. [Protokol](../protocol.md)

Gelen ve giden bağlantılar ayrı kimlikler ve kök anahtarlar kullanır. Sabitleme, anahtar yenilemesi ve iptal seçilen yönün kimliği için geçerlidir.

## Güvenilen ağ geçitlerini ekleme

İlgili giden rota için `allowLearning` seçeneğini etkinleştirin. Kurulum kılavuzu `gateway` işlevini açıklar.

1. Her iki ağ geçidinde `gateway learning enable 2m --from <IP|CIDR>` komutuyla bir pencere açın. Diğer ağ geçidinin beklenen adresini veya ağını kullanın.
2. Mevcut rota üzerinden bir istek gönderin. İlk istek, `gateway learning pending` listesine bir aday ekler. Her iki pencereyi `gateway learning disable` ile kapatın.
3. `gateway learning fingerprints` raporlarını güvenilir bir kanal üzerinden paylaşın. Tam SHA-384 parmak izlerini ve rotaları `gateway learning compare peer.json` ile denetleyin.
4. Her iki tarafta doğrulanan parmak izini `gateway learning approve SHA384:...` ile onaylayın ve isteği tekrarlayın.

4.0.0 sürümüne geçerken iki ucu da güncelleyin, taşıma sertifikalarını yeniden düzenleyin, `gateway init pq` komutunu çalıştırın ve doğrulanan kimlikleri yeniden kaydedin. [Hızlı başlangıç](../DEPLOY.md#gateway-learning) · [Geçiş](../DEPLOY.md#gateway-migration)

## Derleme ve kurulum

[4.0.0 sürümü](https://github.com/kdenv2604/BlockPost-Quantum-Safe-Gateway/releases/tag/v4.0.0), Windows, Linux ve macOS için x64 ve ARM64 paketleri ile FreeBSD için i386, x64 ve ARM64 paketlerini içerir. [FreeBSD kurulumu](https://github.com/kdenv2604/BlockPost-Quantum-Safe-Gateway/blob/be489269f66d23578f99d2e29ff52b0389d279b3/docs/FREEBSD.md). Gateway için .NET ve ASP.NET Core Runtime 10.0.16 veya üzeri, mutex desteği olan SQLite 3.54.1 veya üzeri ve ana makine mimarisine uygun yerel yardımcı program gerekir.

FreeBSD’de `uname -m` (`i386` → `i386`, `amd64` → `x64`, `arm64` → `arm64`) komutuyla mimariyi öğrenin ve uygun paketi sürümün kurulum betiğiyle yükleyin (`install-freebsd.sh`). ARM64’te sistemin varsayılan TCP gönderim tamponu boyutunu koruyun. FreeBSD 15.1 ARM64 testinde bu değer 49.032 bayttı. [.NET ve ASP.NET Core 10.0.16 çalışma zamanları](https://github.com/kdenv2604/runtime/releases/tag/freebsd-v10.0.16)

Gateway’i .NET SDK 10.0.405 veya üzeriyle `dotnet build src/BlockPost.Gateway/BlockPost.Gateway.csproj -c Release -p:BlockPostGatewayOnly=true` komutuyla derleyin. Yerel yardımcı program, sabitlenmiş OpenSSL 4.1.1 sürümüne statik olarak bağlanır. Ağ geçidi özel anahtarlarını SQLite içinde AES-256-GCM ile şifrelenmiş kayıtlarda saklar. Şifreyi açan anahtar ayrı tutulur. [Yerel yardımcı programı derleme](../../tools/blockpost-tls/OPENSSL-SOURCE.md)

[Kurulum kılavuzu](../DEPLOY.md) · [64 eşzamanlı tünele kadar kapasiteyi yapılandırma](../DEPLOY.md#gateway-capacity)

## Lisans

BlockPost’un kodu MIT lisansı ile dağıtılır. [Lisans](../../LICENSE) · [Üçüncü taraf bileşenler](../THIRD-PARTY.md)
