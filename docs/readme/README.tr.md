# BlockPost Quantum-Safe Gateway

Kuantum sonrası koruma

[Tüm diller](../../README.md#languages)

BlockPost, mevcut TCP hizmetlerini güvenilen düğümler arasında hızla şifreli tünellere alan açık kaynaklı bir ağ geçididir. İsteğe bağlı yerel CONNECT vekil sunucusu yapılandırılmış ana makine ve bağlantı noktası çiftlerini kabul eder. Üç taşıma yöntemi de uygulama verisini yetkili hizmete bir TCP akışı olarak iletir. Gateway etkin taşıma yöntemlerini **QUIC → WSS → TLS/TCP** sırasıyla dener ve yalnızca taşıma yöntemine erişilemediğinde sıradakine geçer. TLS, kimlik veya rota doğrulaması başarısız olursa bağlantı denemesi sona erer.

## 4.0.0 protokolü

4.0.0 profili bilinçli olarak **çift hibrittir**: anahtar kurulumu `SecP384r1MLKEM1024` içinde ML-KEM-1024 ile geçici P-384 ECDHE'yi birleştirir; eş kimlik doğrulaması ise hem karşılıklı TLS'de ML-DSA-87'yi hem de oturuma bağlı ayrı bir ECDSA P-384 kanıtını gerektirir. Dış ve iç bağlantılar TLS 1.3 ve tek şifre takımı `TLS_AES_256_GCM_SHA384` kullanır. Her el sıkışması yeni trafik anahtarları üretir. Oturum sürdürme, oturum biletleri ve 0-RTT kapalıdır. Profil RSA, P-256 ve önceki protokol sürümlerini reddeder.

| Bağlantı bölümü | ALPN |
| --- | --- |
| Dış QUIC ve doğrudan TLS/TCP | `blockpost-inner-stream/3` |
| Dış WSS | `http/1.1` |
| Tüm taşıma protokolleri için iç TLS | `blockpost-inner/4` |

WSS yalnızca HTTP/1.1 WebSocket yükseltmesi içeren ve `Sec-WebSocket-Protocol: blockpost-inner-stream-v3` başlığıyla birebir eşleşen `GET /blockpost/v1/tunnel` isteğini kabul eder. TLS el sıkışması başarıyla tamamlandıktan sonra diğer isteklere **BlockPost · 403 Forbidden** sayfası döndürülür.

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

[4.0.0 sürümünden](https://github.com/kdenv2604/BlockPost-Quantum-Safe-Gateway/releases/tag/v4.0.0) işletim sisteminize ve mimarinize uygun imzalı arşivi seçin. Arşivi açmadan önce güvenilir sürüm anahtarlarıyla `SHA384SUMS` dosyasının iki imzasını (ML-DSA-87 ve SLH-DSA-SHAKE-256s), ardından arşivin SHA-384 sağlama toplamını doğrulayın.

Gateway için 10.0.16 veya üzeri .NET ve ASP.NET Core çalışma zamanları ile mutex desteği olan SQLite 3.54.1 veya üzeri gerekir. Arşiv ilgili mimari için yerel `BlockPost.Quic` yardımcı programını içerir.

- **Windows x64/ARM64.** İki çalışma zamanını ve SQLite'ı ayrı olarak yükleyin. [Kurulum](../WINDOWS.md)
- **Linux x64/ARM64.** glibc 2.34 veya üzeri gerekir. `sudo sh install.sh 4.0.0` komutunu çalıştırmadan önce iki çalışma zamanını, SQLite'ı, systemd'yi ve OpenSSL 3.5 veya üzerini kurun. Betiği deponun güvenilir bir kopyasından çalıştırın. [Kurulum](../DEPLOY.md)
- **macOS.** İki çalışma zamanını ve SQLite'ı ayrı olarak yükleyin. Düzeltilen 4.0.0 arşivleri macOS 15 ve sonraki sürümleri destekler. Intel Mac'lerde x64, Apple Silicon'da ARM64 kullanın. [Kurulum](../MACOS.md)
- **FreeBSD.** Sürümün güvenilir bir kopyasındaki kurulum betiğini kullanın (FreeBSD 14.5 i386 veya 15.1 x64/ARM64). Betik arşivi doğrular, doğrulanmış 10.0.16 çalışma zamanlarını indirir ve arşivle gelen SQLite 3.55.0'ı kurar. ARM64'te sistemin TCP gönderim tamponu boyutunu koruyun. [Kurulum](https://github.com/kdenv2604/BlockPost-Quantum-Safe-Gateway/blob/366ddc1f9d1f34e24192d36b39a933f5b31a4312/docs/FREEBSD.md)

İki test ağ geçidini yerel olarak otomatik denetlemek için [Docker Compose demosunu](https://github.com/kdenv2604/BlockPost-Quantum-Safe-Gateway/blob/13b5177bf7dd34804c9f4bd33c2f5a4bb88c5f27/demo/README.md) kullanın. Üretim ağ geçitlerini ilk kez bağlarken yukarıda belirtildiği gibi parmak izlerini güvenilir bir kanal üzerinden karşılaştırıp onaylayın.

Gateway’i .NET SDK 10.0.405 veya üzeriyle `dotnet publish src/BlockPost.Gateway/BlockPost.Gateway.csproj -c Release -p:BlockPostGatewayOnly=true -p:Version=4.0.0 -o ./app` komutuyla derleyin. Yerel yardımcı program, sabitlenmiş OpenSSL 4.1.1 sürümüne statik olarak bağlanır. Ağ geçidi özel anahtarlarını SQLite içinde AES-256-GCM ile şifrelenmiş kayıtlarda saklar. Şifreyi açan anahtar ayrı tutulur. [Yerel yardımcı programı derleme](../../tools/blockpost-tls/OPENSSL-SOURCE.md)

[Kurulum kılavuzu](../DEPLOY.md) · [64 eşzamanlı tünele kadar kapasiteyi yapılandırma](../DEPLOY.md#gateway-capacity)

## Lisans

BlockPost’un kodu MIT lisansı ile dağıtılır. [Lisans](../../LICENSE) · [Üçüncü taraf bileşenler](../THIRD-PARTY.md)
