# BlockPost Gateway Post-Quantum

Kuantum sonrası koruma

[Tüm diller](../../README.md)

BlockPost, güvenilen düğümleri şifreli tünellerle birbirine bağlar ve yalnızca izin verilen rotalara erişim verir. Gateway, QUIC, WSS ve TLS/TCP üzerinden aynı imzalı TCP tüneli profilini kullanır. İsteğe bağlı yerel CONNECT vekil sunucusu yalnızca yapılandırılmış ana makine ve bağlantı noktası çiftlerini kabul eder ve etkin taşıma yöntemlerini **QUIC → WSS → TLS/TCP** sırasıyla dener. Kabul edilen her tünel yetkili yerel TCP hizmetine yönlendirilir. TLS içinde ML-KEM-1024 ve ML-DSA-87’yi destekleyen ve sertifikaya güvenen tarayıcılar, WebSocket yükseltmesi içermeyen isteklerde **BlockPost · 403 Forbidden** sayfasını alır.

4.0.0 WSS profili yalnızca HTTP/1.1 WebSocket yükseltmesi içeren `GET /blockpost/v1/tunnel` isteğini ve tam olarak `Sec-WebSocket-Protocol: blockpost-inner-stream-v3` başlığını kabul eder. Diğer istekler TLS başarıyla kurulduktan sonra markalı 403 sayfasını alır.

## İndirme ve kurulum

Gateway, Linux için systemd şablonlarını içerir. Sistemde ASP.NET Core Runtime 10 ve mutex desteği olan SQLite 3.37 veya üzeri gerekir. [Gateway sürümleri ve SHA‑256](https://github.com/kdenv2604/BlockPost-Post-Quantum/releases)

**3.4.0 Unified**, Gateway 1.4.0 ile aynı kuantum sonrası tünel profilini kullanır ve ağ geçidi anahtarlarının otomatik olarak yenilenmesini sağlar. Dağıtımdaki iki yönetilen DLL de obfüske edilmiştir. Yedi platformun her biri için ayrı bir arşiv vardır. [3.4.0 Unified sürümünü indirin](https://github.com/kdenv2604/BlockPost-Post-Quantum/releases/tag/v3.4.0-unified)

Sertifikaların geçerlilik süresini denetlemek için iki düğümün saatini NTP ile eşitleyin. Gateway, özel anahtarlarını SQLite içinde AES‑256‑GCM ile şifrelenmiş kayıtlar olarak saklar. Şifreyi açan anahtar ayrı bir sistem kimlik bilgisi olarak yüklenir.

Yerel yardımcı program Windows x64 ve ARM64, Linux x64 ve ARM64 ve FreeBSD i386, x64 ve ARM64 üzerinde üç taşıma yöntemini ve iç kanalı destekler. [Gateway kurulumu](../DEPLOY.md)

## Gateway öğrenme modu

Gateway 1.4.0, QUIC, WSS, doğrudan TCP ve iç kanal için ML-KEM-1024 ve ML-DSA-87 ile TLS 1.3 kullanır. Ağ geçitleri ML-DSA-87 sertifikalarıyla birbirlerinin kimliğini doğrular. SHA‑256 parmak izi, DER SPKI biçimindeki açık anahtarı içeren `BPI3` kimliğinin tamamını kapsar. Oturum sürdürme ve 0‑RTT kapalıdır. Geçişte taşıma sertifikalarını yeniden düzenleyin, `init pq` komutunu çalıştırın ve ağ geçitlerini yeniden kaydedin.

Üçüncü taraf kitaplıkları klasik asimetrik algoritmaları destekleyebilir. Hazır BlockPost derlemesindeki tünel, anahtar değişimi için yalnızca ML-KEM-1024 ve imzalar için yalnızca ML-DSA-87 kullanır.

Her iki ağ geçidinde `gateway learning enable 2m` komutunu çalıştırın ve mevcut bir rotayı kullanın. Pencereyi `gateway learning disable` ile kapatın. `gateway learning fingerprints` raporlarını güvenilir bir kanal üzerinden paylaşın ve `gateway learning compare peer.json` ile karşılaştırın. Her iki uç yeni protokolü kullanmalıdır.

[Quick start](../DEPLOY.md#gateway-learning) · [Protocol](../protocol.md)

## Derleme ve lisans

Gateway’i .NET 10 SDK ile `dotnet build src/BlockPost.Gateway/BlockPost.Gateway.csproj -c Release -p:BlockPostGatewayOnly=true` komutuyla derleyin. Yerel yardımcı program için Go 1.27.4 gerekir. BlockPost’un kodu MIT lisansı ile dağıtılır. [Lisans](../../LICENSE) · [Üçüncü taraf bileşenler](../THIRD-PARTY.md)
