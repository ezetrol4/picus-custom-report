# Picus Custom Report

Picus simülasyon sonuçlarından ekiplerin doğrudan kullanabileceği **Excel raporu** üretir.
Simülasyon seçilir, son tamamlanan run'ın sonuçları Picus API'den alınır ve rapor yazılır.

## Rapor içeriği

| Sayfa | İçerik |
|---|---|
| **Özet** | Genel sayılar, prevention oranı, modül özetleri |
| **Execution Details** | Endpoint aksiyonlarının process'leri (komut + çıktı) |
| **Network Infiltration** | İndirilen zararlı dosyalar, hash'ler, protokol sonuçları, seçilen güvenlik cihazlarında imza durumu ve öneri |
| **Web Application** | OWASP / CWE / CVE, cihaz imzaları ve öneri |
| **E-mail Infiltration** | Ekler, hash'ler, CVE ve öneri |
| **URL Filtering** | Engellenmeyen URL'ler, kategori ve öneri |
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

> `.env` ve token içeren dosyaları kimseyle paylaşmayın, depoya eklemeyin (`.gitignore` bunu engeller).

Bağlantıyı test etmek için:
```bash
python picus_payload_export.py --test
```

## Kullanım

### Ekran (önerilen)
```bash
python picus_edr_ioc.py
```
1. Simülasyon listesinden birini seçin.
2. Network Infiltration / Web Application simülasyonlarında **Güvenlik cihazları** alanı açılır:
   ortamınızdaki cihazları (Palo Alto, Fortigate, F5…) seçin. Seçilmezse tüm vendor'lara bakılır.
3. **Dökümanı Çıkart** → kaydedilecek yeri seçin. Rapor `Picus_<simülasyon>.xlsx` olarak yazılır.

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
| `--ca-bundle` | Kurumsal SSL inspection varsa CA sertifika dosyası |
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
| `*_api_audit.json` | CSV modunda `--enrich` istek kaydı |

## Sorun giderme

| Belirti | Çözüm |
|---|---|
| "Token geçersiz ya da süresi dolmuş" | Panelden yeni token üretin |
| "Picus API'ye bağlanılamadı" | API adresini, internet/proxy erişimini kontrol edin |
| SSL hatası | Kurumsal SSL inspection varsa `--ca-bundle <ca.pem>` |
| "İmza bilgisi alınamadı" | Picus imza servisi geçici olarak engelledi; birkaç dakika sonra tekrar deneyin |
| `ModuleNotFoundError` | `pip install -r requirements.txt` |

Program Picus API'de yalnızca okuma (GET) yapar; simülasyon başlatmaz, ayar değiştirmez.
