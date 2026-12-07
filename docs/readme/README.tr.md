# BlockPost Gateway Post-Quantum

Kuantum sonrası koruma

[Tüm diller](../../README.md)

BlockPost, güvenilen düğümleri şifreli tünellerle birbirine bağlar ve yalnızca izin verilen rotalara erişim verir. Gateway, QUIC, WSS ve TLS/TCP üzerinden aynı imzalı TCP tüneli profilini kullanır. İsteğe bağlı yerel CONNECT vekil sunucusu yalnızca yapılandırılmış ana makine ve bağlantı noktası çiftlerini kabul eder ve etkin taşıma yöntemlerini **QUIC → WSS → TLS/TCP** sırasıyla dener. Kabul edilen her tünel yetkili yerel TCP hizmetine yönlendirilir. Karma TLS bağlantısından sonra WebSocket yükseltmesi içermeyen tarayıcı isteklerine, tarayıcının açık veya koyu tema tercihine uyan **BlockPost · 403 Forbidden** sayfası gösterilir.

## İndirme ve kurulum

Gateway, Linux için systemd şablonlarını içerir. Sistemde ASP.NET Core Runtime 10 ve mutex desteği olan SQLite 3.37 veya üzeri gerekir. [Gateway 1.3.0 ve SHA‑256](https://github.com/kdenv2604/BlockPost-Post-Quantum/releases)

Sertifikaların geçerlilik süresini denetlemek için iki düğümün saatini NTP ile eşitleyin. Gateway, özel anahtarlarını SQLite içinde AES‑256‑GCM ile şifrelenmiş kayıtlar olarak saklar. Şifreyi açan anahtar ayrı bir sistem kimlik bilgisi olarak yüklenir.

Yerel yardımcı program Windows x64 ve ARM64, Linux x64 ve ARM64 ve FreeBSD i386, x64 ve ARM64 üzerinde üç taşıma yöntemini ve iç kanalı destekler. BlockPost Server için ayrı bir kaynak kod kurulum kılavuzu vardır. [Gateway kurulumu](../DEPLOY.md) · [Server kurulumu](../SERVER.md)

## Gateway öğrenme modu

Gateway 1.3.0, QUIC, WSS, doğrudan TCP ve iç kanal için X25519MLKEM768 ile TLS 1.3 zorunlu tutar. ECDSA P‑384/SHA‑384 ve ML‑DSA‑65, her iki anahtara da sahip olunduğunu kanıtlar. ML‑DSA kanıtı bu oturumun TLS dışa aktarıcısına bağlıdır. Tek bir SHA‑256 parmak izi `BPI2` genel kimliğinin tamamını kapsar. RSA, P‑256, oturum sürdürme ve 0‑RTT devre dışıdır. Eski bir sürümden geçerken `init hybrid` çalıştırın ve ağ geçitlerini yeniden kaydedin.

Her iki ağ geçidinde `gateway learning enable 2m` komutunu çalıştırın ve mevcut bir rotayı kullanın. Pencereyi `gateway learning disable` ile kapatın. `gateway learning fingerprints` raporlarını güvenilir bir kanal üzerinden paylaşın ve `gateway learning compare peer.json` ile karşılaştırın. Her iki uç yeni protokolü kullanmalıdır.

[Quick start](../DEPLOY.md#gateway-learning) · [Protocol](../protocol.md)

## Derleme ve lisans

Gateway’i .NET 10 SDK ile `dotnet build src/BlockPost.Gateway/BlockPost.Gateway.csproj -c Release -p:BlockPostGatewayOnly=true` komutuyla derleyin. Yerel yardımcı program için Go 1.26.4 gerekir. BlockPost’un kodu MIT lisansı ile dağıtılır. [Lisans](../../LICENSE) · [Üçüncü taraf bileşenler](../THIRD-PARTY.md)
