# BlockPost

[Tüm diller](../../README.md)

BlockPost, güvenilen düğümleri şifreli tünellerle birbirine bağlar ve yalnızca izin verilen rotalara erişim verir. Gateway, QUIC, WSS ve TLS/TCP üzerinden aynı imzalı TCP tüneli profilini kullanır. İsteğe bağlı yerel CONNECT vekil sunucusu yalnızca yapılandırılmış ana makine ve bağlantı noktası çiftlerini kabul eder ve etkin taşıma yöntemlerini **QUIC → WSS → TLS/TCP** sırasıyla dener. Kabul edilen her tünel yetkili yerel TCP hizmetine yönlendirilir. Normal tarayıcı isteklerine, tarayıcının açık veya koyu tema tercihine uyan **BlockPost · 403 Forbidden** sayfası gösterilir.

## İndirme ve kurulum

Gateway, Linux için nginx ve systemd şablonlarını içerir. Sistemde ASP.NET Core Runtime 10 ve mutex desteği olan SQLite 3.37 veya üzeri gerekir. [Gateway 1.3.0 ve SHA‑256](https://github.com/kdenv2604/BlockPost/releases)

İki düğümün saatini NTP ile eşitleyin. Gönderenin saati ilerideyse, `allowedClockSkewSeconds` için önerilen değer 60 saniyedir. İmzalı isteğin son geçerlilik zamanı ayrıca denetlenir. Gateway, özel anahtarlarını SQLite içinde AES‑256‑GCM ile şifrelenmiş kayıtlar olarak saklar. Şifreyi açan anahtar ayrı bir sistem kimlik bilgisi olarak yüklenir.

Gateway, Linux üzerinde uçtan uca sınandı. QUIC yardımcı programı FreeBSD i386 için çapraz derlendi. Gateway kılavuzu CONNECT ve doğrudan taşıma yöntemlerini açıklar. Yerel yönetim ve ek veri alışverişi kipleri sunan BlockPost Server için kaynak koddan kurulum kılavuzu vardır. [Gateway kurulumu](../DEPLOY.md) · [Server kurulumu](../SERVER.md)

## Gateway öğrenme modu

Gateway 1.3.0, QUIC, WSS ve TLS/TCP üzerinden karşılıklı TLS 1.3 kullanır. ECDSA P-256, her iki ağ geçidinin kimliğini doğrular. ECDHE, her bağlantının trafik anahtarları için yeni bir sır oluşturur. Korunan kanalda RSA, oturum sürdürme ve 0-RTT kapalıdır.

Her iki ağ geçidinde `gateway learning enable 2m` komutunu çalıştırın ve mevcut bir rotayı kullanın. Pencereyi `gateway learning disable` ile kapatın. `gateway learning fingerprints` raporlarını güvenilir bir kanal üzerinden paylaşın ve `gateway learning compare peer.json` ile karşılaştırın. Her iki uç yeni protokolü kullanmalıdır.

[Quick start](../DEPLOY.md#gateway-learning) · [Protocol](../protocol.md)

## Derleme ve lisans

.NET 10 SDK ile `dotnet build BlockPost.slnx -c Release` komutunu çalıştırın. Windows üzerinde kaynak koddan derlemek için `PATH` içinde Go 1.26.4 de gerekir. BlockPost'un kendi kodu MIT lisansı ile dağıtılır. [Lisans](../../LICENSE) · [Üçüncü taraf bileşenler](../THIRD-PARTY.md)
