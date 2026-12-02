# BlockPost

[Tüm diller](../../README.md)

BlockPost, güvenilen düğümleri şifreli tünellerle birbirine bağlar ve yalnızca izin verilen rotalara erişim verir. Gateway, QUIC, WSS ve TLS/TCP üzerinden aynı imzalı TCP tüneli profilini kullanır. İsteğe bağlı yerel CONNECT vekil sunucusu yalnızca yapılandırılmış ana makine ve bağlantı noktası çiftlerini kabul eder ve etkin taşıma yöntemlerini **QUIC → WSS → TLS/TCP** sırasıyla dener. Kabul edilen her tünel yetkili yerel TCP hizmetine yönlendirilir. Normal tarayıcı isteklerine, tarayıcının açık veya koyu tema tercihine uyan **BlockPost · 403 Forbidden** sayfası gösterilir.

## İndirme ve kurulum

Gateway, Linux için nginx ve systemd şablonlarını içerir. Sistemde ASP.NET Core Runtime 10 ve mutex desteği olan SQLite 3.37 veya üzeri gerekir. [Gateway 1.2.4 ve SHA‑256](https://github.com/kdenv2604/BlockPost/releases/tag/v1.2.4)

İki düğümün saatini NTP ile eşitleyin. Gönderenin saati ilerideyse, `allowedClockSkewSeconds` için önerilen değer 60 saniyedir. İmzalı isteğin son geçerlilik zamanı ayrıca denetlenir. Gateway, özel anahtarlarını SQLite içinde AES‑256‑GCM ile şifrelenmiş kayıtlar olarak saklar. Şifreyi açan anahtar ayrı bir sistem kimlik bilgisi olarak yüklenir.

Gateway, Linux üzerinde uçtan uca sınandı. QUIC yardımcı programı FreeBSD i386 için çapraz derlendi. Gateway kılavuzu CONNECT ve doğrudan taşıma yöntemlerini açıklar. Yerel yönetim ve ek veri alışverişi kipleri sunan BlockPost Server için kaynak koddan kurulum kılavuzu vardır. [Gateway kurulumu](../DEPLOY.md) · [Server kurulumu](../SERVER.md)

## Gateway öğrenme modu

Öğrenme modu varsayılan olarak kapalıdır. Bu modu kullanmak için `BLOCKPOST_LEARNING_SOCKET=/run/blockpost-gateway/learning.sock` Unix soketini ayrı bir HTTPS girişine bağlayın. Bu giriş yalnızca iş ortağı Gateway'lerinin güvenilen sertifika otoritesinin düzenlediği TLS istemci sertifikalarını kabul eder. Normal tüneller ayrı WSS girişini kullanmaya devam eder.

Önce `gateway` kabuk işlevini tanımlayın. İşlev, komutları hizmet hesabı, hizmet yapılandırması ve anahtar kasasını açan anahtarla çalıştırır. [İşlevi ve HTTPS girişini yapılandırın](../DEPLOY.md#gateway-learning)

1. Bağlantı kabul edecek her Gateway'de `gateway learning enable 2h` komutuyla örneğin iki saatlik bir pencere açın. Bitiş zamanını `gateway learning status` komutuyla kontrol edin.
2. Bağlantıyı başlatan Gateway'de `gateway learning introduce /etc/blockpost-gateway/peer.json` komutunu çalıştırın. Her iki Gateway de bağlantı kabul edecekse işlemi ters yönde tekrarlayın.
3. Pencereyi erken kapatmak için `gateway learning disable` komutunu çalıştırın. Daha önce kaydedilen Gateway'lerin önceden yapılandırılmış yerel TCP rotasına erişimi devam eder.

## Derleme ve lisans

.NET 10 SDK ile `dotnet build BlockPost.slnx -c Release` komutunu çalıştırın. Windows üzerinde kaynak koddan derlemek için `PATH` içinde Go 1.26.4 de gerekir. BlockPost'un kendi kodu MIT lisansı ile dağıtılır. [Lisans](../../LICENSE) · [Üçüncü taraf bileşenler](../THIRD-PARTY.md)
