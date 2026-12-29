# Picus Custom Report

Picus simülasyon sonuçlarından ekiplerin doğrudan kullanabileceği **Excel raporu** üretir.
Simülasyon seçilir, son tamamlanan run'ın sonuçları Picus API'den alınır ve rapor yazılır.

## Rapor içeriği

| Sayfa | İçerik |
|---|---|
| **Özet** | Genel sayılar, prevention oranı, modül özetleri, uyarılar (alınamayan detaylar vb.) |
| **Execution Details** | Endpoint aksiyonlarının process'leri (komut + çıktı) |
| **Karşılaştırma** | Önceki tamamlanan run'a göre yeni açıklar, kapananlar, prevention oranı değişimi |
| **Network Infiltration** | İndirilen zararlı dosyalar, hash'ler, protokol sonuçları, seçilen güvenlik cihazlarında imza durumu ve öneri. Vendor hücresi: imza adı (imza var ama engellenmedi → konfigürasyon), `İMZA YOK` (vendor'a case), `ENGELLENDİ` (engellenen aksiyon; imza sorulmaz) |
| **Web Application** | OWASP / CWE / CVE, cihaz imzaları ve öneri |
| **E-mail Infiltration** | Ek tipi (çalıştırılabilir, disk imajı, OneNote, HTML, makrolu Office, arşiv, PDF…), çift uzantı / RTLO uyarısı, varsa konu ve gönderen, hash'ler, CVE, MITRE ve ek tipine / kategoriye göre öneri |
| **URL Filtering** | Engellenmeyen URL'ler, kategori ve öneri |
| **Data Exfiltration** | Verinin çıktığı protokoller ve protokole göre DLP / egress önerisi |
| **Zararlılar** | Simülasyonun bıraktığı / çalıştırdığı dosyalar (EDR'a verilecek liste). Windows'un kendi dosyaları (cmd.exe, powershell.exe…) listeye alınmaz; şüpheli klasörde görülenler "Masquerade" olarak işaretlenir |
| **Aksiyonlar** | Tüm aksiyonlar ve sonuçları |

Komutlar ve araç çıktıları dosyada nötr saklanır; Excel açıldığında temiz hâliyle görünür,
böylece rapor dosyası AV/EDR tarafından silinmez.

## Gereksinimler

- **Windows** (ekran için tkinter; Python ile birlikte gelir)
- **Python 3.9+** — https://www.python.org/downloads/ (kurulumda *Add Python to PATH* işaretlenmeli)
- Python paketleri: `requests`, `openpyxl` (bkz. `requirements.txt`)
- Picus hesabında **API token** (panelde *Generate Token*)
- Picus **API adresi** (tenant'ınızın bölgesine ait API adresi)
- Picus API'ye erişim (443/HTTPS)

## Kurulum

1. Depoyu indirin:
   ```bash
   git clone https://github.com/ezetrol4/picus-custom-report.git
   cd picus-custom-report
   ```
   ya da GitHub'da **Code → Download ZIP** ile indirip bir klasöre açın.
2. Paketleri kurun:
   ```bash
   pip install -r requirements.txt
   ```
3. Picus panelinde **Generate Token** ile API token'ı üretin ve güvenli bir yere kaydedin.

## Token ve API adresini verme

Üç yoldan biri yeterlidir:

**a) Hiçbir şey yapmayın** — program ilk açılışta API adresini ve token'ı sorar.
API adresi `picus_ayarlar.json`'a kaydedilir; token kaydedilmez, her açılışta sorulur.

**b) `.env` dosyası (önerilen)** — `.env.example` dosyasını `.env` adıyla kopyalayıp doldurun:
```
PICUS_REFRESH_TOKEN=<panelden aldığınız token>
PICUS_BASE_URL=<Picus API adresi>
```

**c) Koda yazma** — `picus_edr_ioc.py` dosyasının başındaki **AYARLAR** bloğunda
`PICUS_API_TOKEN` ve `PICUS_API_URL` değerlerini doldurun.

> `.env` dosyasını `.gitignore` depo dışında tutar. **Koda yazılan token'ı korumaz:** (c) yolunu kullandıysanız
> commit'ten önce `PICUS_API_TOKEN` ve `PICUS_API_URL` değerlerini boşaltın. Token içeren dosyaları paylaşmayın.

Bağlantıyı test etmek için:
```bash
python picus_payload_export.py --test
```

## Kullanım

### Ekran (önerilen)
```bash
python picus_edr_ioc.py
```
1. Simülasyon listesinden birini seçin. Seçtiğiniz anda run'ın aksiyonları ve vendor imzaları
   **arka planda hazırlanmaya başlar**. Pencerenin altında "Arka planda hazırlanıyor … kalan ~N dk"
   yazar, bitince "Rapor verisi hazır ✓" görünür.
2. Network Infiltration / Web Application simülasyonlarında **Güvenlik cihazları** alanı açılır:
   ortamınızdaki cihazları (Palo Alto, Fortigate, F5…) seçin. Seçilmezse tüm vendor'lara bakılır.
   Seçim değişirse arka plan hazırlığı yeni seçimle devam eder.
3. **Dökümanı Çıkart** → kaydedilecek yeri seçin. Rapor `Picus_<simülasyon>.xlsx` olarak yazılır.
   Arka planda alınanlar tekrar sorulmaz, rapor kaldığı yerden devam eder.
   Çalışırken buton **İptal**'e döner; devam eden istek bitince işlem durur.
   Simülasyonun önceki tamamlanan bir run'ı varsa **Karşılaştırma** sayfası otomatik eklenir.
   Rapor sürerken Windows'un boşta uykuya geçmesi engellenir (kapak kapatma engellenmez).

## Vendor imzaları: süre ve ölçümler

Picus imza servisinin (`/v1/mitigation/devices/{id}/signatures`) önünde AWS WAF vardır.
Canlı ölçümde (Aralık 2026) bulunanlar:

- Sınır **cihaz başına**: aynı cihaza ~160 sn'de ~130 sorgu gidince HTTP 405 (captcha) döner.
  O anda diğer cihazlar normal cevap verir. Blok ~5 dk sonra kendiliğinden kalkar.
- Bir sorgu en fazla 10 aksiyon alır. Yanıtta imzanın hangi aksiyona ait olduğu yazmaz.
- Eski sürüm ilk 405'te bütün imza sorgularını durdurup sorgulanamayan vendor'ları "imza yok"
  sayıyordu. Müşterilerde **vendor kolonunun hiç çıkmaması** bundandı.

Program bu sınırın altında kalır:

- Vendor'lar dönüşümlü sorulur. Her vendor'a 5 dakikada en fazla 80 sorgu gider. Sayaç dosyada
  saklandığı için art arda raporlarda da sınır aşılmaz.
- İmzası seyrek vendor 10'luk gruplarla taranır: boş dönen grup tek sorguda biter. İmzası yoğun
  vendor'da 55 aksiyon 11 kodlu sorguyla ayrıştırılır. Birden çok aksiyonda ortak çıkan imzalar
  10'luk alt gruplarla çözülür.
- Yine de blok gelirse yalnız o vendor bekletilir ve sınırı düşürülür. 3 bloktan sonra o
  vendor'un kalanları "Sorgulanamadı" yazılır, "imza yok" sayılmaz.
- Sonuçlar 7 gün saklanır; aynı aksiyonlar bir daha sorulmaz.
- Kopan bağlantıda (uyku sonrası, proxy, ağ kesintisi) istek tekrar denenir.
- İmza yalnız **Not Blocked** aksiyonlar için sorulur. Vendor hücresinde bloklanan aksiyonlarda
  `ENGELLENDİ`, imzası olmayanlarda `İMZA YOK`, imzası olup engellenmeyenlerde imza adı yazar.

Ölçüm (IPS/Firewall simülasyonu, 375 aksiyonun hepsi Not Blocked, 15 vendor, boş önbellek):

| | Tek tek sorgu | Önceki sürüm | Şimdi |
|---|---|---|---|
| Fortigate AV (168/336 aksiyonda imza, 3 imza 10-14 aksiyonda ortak) | 336 | 339 | 221 |
| Palo Alto (neredeyse her aksiyonda imza) | 336 | 202 | 105 |
| İmzası olmayan 13 vendor (her biri) | 336 | 34 | 34 |
| **Toplam süre** | — | ~20 dk | **~14 dk**, 0 blok |

Sonuçlar tek tek sorgulamayla 5040 sonucun hepsinde aynı çıktı. Süreyi imzası yoğun vendor
belirler. Yalnız Palo Alto seçiliyse ~5 dk, yalnız Fortigate AV ~10 dk, imzasız vendor'lar
1 dakikanın altında sürer. Gerçek müşteride bloklanan aksiyonlar sorulmadığı için daha kısadır.

**Kalan süre tahmini:** Her vendor'un kalan sorgusu, o vendor'da şimdiye kadar aksiyon başına
düşen sorgu sayısından tahmin edilir. Bu sorguların 5 dakikalık sınıra göre ne zaman
gönderilebileceği hesaplanır; böylece sınır beklemeleri tahmine girer. İlerleme çubuğu da bu
süreye göre ilerler. Önceki sürüm yalnız biten grup sayısına bakıyordu ve 10 dk kalmışken
"~74 sn" gösteriyordu. Gerçek veriyle yapılan ölçümde ortalama sapma ~2-3 dk. Ortak imzalar
aksiyon aralığının bir yerinde kümelenebildiği ve 10-20 sorguluk şaşma işi bir sonraki
5 dakikalık pencereye kaydırabildiği için tahmin bazen ~5 dk sıçrayabilir.

### Exe (müşteride Python kurmadan)
```bat
build_exe.bat            :: dist\PicusRapor.exe (tek dosya)
build_exe.bat onedir     :: dist\PicusRapor\ (klasör; AV/EDR tek dosya exe'ye takılırsa)
```
Build için yalnızca build yapılan makinede Python gerekir. `.env`, sertifika dosyaları ve
`picus_ayarlar.json` exe'nin yanına konur. Exe yalnızca ekran içindir; komut satırı
modu için Python ile çalıştırın.

### Komut satırı (panelden alınan CSV ile)
```bash
python picus_edr_ioc.py export.csv                              # hash'siz, API gerekmez
python picus_edr_ioc.py export.csv --enrich                     # hash'ler API'den
python picus_edr_ioc.py export.csv --csv-out --delimiter ";"    # Türkçe Excel için CSV de yaz
```

| Argüman | Açıklama |
|---|---|
| `--out` | Çıktı dosya adı |
| `--enrich` | Dosya hash'lerini Picus API'den al |
| `--enrich-scope executed\|all` | `executed` (varsayılan): yalnız Blocked / Not Blocked aksiyonlar |
| `--base-url` | Picus API adresi |
| `--refresh-token` | Picus API token |
| `--ca-bundle` | Ek CA sertifika dosyası (bkz. [SSL / sertifika](#ssl--sertifika)) |
| `--max-rps` | Saniyedeki en fazla istek (varsayılan 3) |
| `--password` | Excel açılış parolası (`pip install msoffcrypto-tool` gerekir) |

## Raporu açarken

- Excel **Korumalı Görünüm**'de açarsa **Düzenlemeyi Etkinleştir**'e basın; komutlar o zaman görünür.
- Raporu **Excel'de kaydetmeyin** (kapatırken "Kaydedilsin mi?" sorusuna *Kaydetme* deyin).
  Kaydedilirse komutlar dosyaya düz metin yazılır ve AV/EDR dosyayı silebilir.

## Çalışırken oluşan dosyalar

| Dosya | İçerik |
|---|---|
| `picus_ayarlar.json` | API adresi ve seçili güvenlik cihazları |
| `picus_imza_onbellek.json` | Vendor imza sorgularının önbelleği (7 gün) |
| `picus_hata_kaydi.json` | Cihaz listesi / vendor imzası / aksiyon detayı alınamadığında ya da tanınmayan sonuç değeri geldiğinde ayrıntı (token içermez). Sorunsuz çıktıda silinir |
| `*_api_audit.json` | CSV modunda `--enrich` istek kaydı |

## SSL / sertifika

Ağda SSL inspection yapan bir proxy / firewall varsa Picus API'nin sertifikası kurumun
kendi kök sertifikasıyla imzalanır. Program sertifikaları şu sırayla toplar ve hepsine
birlikte güvenir (doğrulama hiçbir zaman kapatılmaz):

1. Python'un standart listesi (certifi)
2. **Windows sertifika deposu** — kurum sertifikayı GPO ile dağıttıysa ek bir şey gerekmez
3. **Program klasöründeki** `.pem` / `.crt` / `.cer` dosyaları (PEM ya da DER, ikisi de olur)
4. `.env`'deki `PICUS_CA_BUNDLE=<dosya yolu>` ve komut satırındaki `--ca-bundle`

Sertifika hatası alınırsa: kurumun kök sertifikasını (tarayıcıda kilit simgesi →
sertifika → en üstteki kök → *Dışa aktar*) program klasörüne koyup tekrar deneyin.
`python picus_payload_export.py --test` kullanılan sertifika listesini de yazar.

## Sorun giderme

| Belirti | Çözüm |
|---|---|
| "Token geçersiz ya da süresi dolmuş" | Panelden yeni token üretin |
| "Picus API'ye bağlanılamadı" | API adresini, internet/proxy erişimini kontrol edin |
| SSL hatası (`CERTIFICATE_VERIFY_FAILED`) | Kurum kök sertifikasını program klasörüne koyun (bkz. [SSL / sertifika](#ssl--sertifika)) |
| "İmza bilgisi alınamadı" | Picus imza servisi geçici olarak engelledi; birkaç dakika sonra tekrar deneyin (alınanlar saklanır, yalnız eksikler sorulur) |
| Vendor imzaları uzun sürüyor | Picus imza servisi cihaz başına sorgu sınırı koyar (bkz. [Vendor imzaları: süre ve ölçümler](#vendor-imzaları-süre-ve-ölçümler)). İmzası çok olan vendor (ör. Fortigate AV) varsa ilk rapor ~10-14 dk sürebilir. Simülasyon seçildiği anda veriler arka planda hazırlanmaya başlar, cihaz seçmek süreyi kısaltır. Sonuçlar 7 gün saklanır, sonraki raporlar hızlı çıkar |
| Network / Web sayfasında vendor kolonu yok | Rapor sonunda uyarı varsa cihaz listesi alınamamıştır; `picus_hata_kaydi.json`'a bakın, birkaç dakika sonra tekrar deneyin |
| "Tanınmayan sonuç değerleri" uyarısı | Picus yeni bir sonuç değeri dönmüş; `picus_hata_kaydi.json`'daki değeri bildirin, eşlemeye eklenir |
| `ModuleNotFoundError` | `pip install -r requirements.txt` |

Program Picus API'de yalnızca okuma (GET) yapar; simülasyon başlatmaz, ayar değiştirmez.
