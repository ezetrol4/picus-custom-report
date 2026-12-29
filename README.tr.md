# Picus Custom Report

[English](README.md)

[![Test](https://github.com/ezetrol4/picus-custom-report/actions/workflows/test.yml/badge.svg)](https://github.com/ezetrol4/picus-custom-report/actions/workflows/test.yml)

Picus simülasyon sonuçlarından, ekiplerin doğrudan kullanabileceği bir Excel raporu üretir.
Picus API'de yalnızca okuma yapar; simülasyon başlatmaz, ayar değiştirmez.

Bağımsız bir projedir, Picus Security'nin resmi ürünü değildir.

## Raporda ne var?

| Sayfa | İçerik |
|---|---|
| Özet | Genel sayılar, prevention oranı, uyarılar |
| Execution Details | Endpoint aksiyonlarının komutları ve çıktıları |
| Karşılaştırma | Önceki tamamlanan run'a göre açılan ve kapanan açıklar |
| Network Infiltration, Web Application | Sonuçlar, Picus'un önerdiği vendor imzaları, öneri |
| E-mail Infiltration | Ek tipi, hash'ler, CVE, öneri |
| URL Filtering, Data Exfiltration | Geçen URL'ler ve protokoller, öneri |
| Zararlılar | EDR'a verilecek dosya listesi (Windows'un kendi dosyaları hariç) |
| Aksiyonlar | Tüm aksiyonlar |

Komut ve URL'ler rapora çalıştırılamaz halde yazılır (`hxxp://site[.]com`).

![Network Infiltration sayfası](examples/rapor.png)

Uydurma veriyle hazırlanmış örnek: [ornek_rapor.xlsx](examples/ornek_rapor.xlsx)

## Kurulum

Python 3.9+ gerekir.

```bash
git clone https://github.com/ezetrol4/picus-custom-report.git
cd picus-custom-report
pip install -r requirements.txt
```

`.env.example` dosyasını `.env` adıyla kopyalayıp Picus panelinde **Generate Token** ile
ürettiğiniz token'ı ve API adresini yazın. Boş bırakırsanız program açılışta sorar; token'ı
kaydetmez.

```bash
python picus_edr_ioc.py --test     # bağlantıyı dener
```

## Kullanım

```bash
python picus_edr_ioc.py
```

![Ekran](examples/ekran.png)

1. Simülasyonu seçin. Son tamamlanan run kullanılır, veriler arka planda hazırlanmaya başlar.
2. Network ve Web simülasyonlarında ortamınızdaki güvenlik cihazlarını seçin.
3. **Dökümanı Çıkart**'a basın.

Tüm vendor'lar sorgulanırsa ilk rapor 10-15 dakika sürebilir. İmzalar 7 gün saklanır, sonraki
raporlar hızlıdır.

Panelden alınan CSV ile:

```bash
python picus_edr_ioc.py export.csv             # API gerekmez
python picus_edr_ioc.py export.csv --enrich    # hash'leri API'den ekler
```

Diğer seçenekler için `--help`.

### Exe (Python kurmadan)

Hazır `PicusRapor.exe`: [Releases](https://github.com/ezetrol4/picus-custom-report/releases/latest). İmzasız olduğu
için SmartScreen uyarı verebilir. `.env` dosyasını exe'nin yanına koyun. Kendiniz derlemek için
`build_exe.bat`.

## Vendor imzaları nasıl okunmalı?

İmza bilgisi Picus'un öneri veritabanından gelir, cihazınızdaki policy'yi doğrulamaz.

- **İmza adı yazıyorsa:** Picus bu saldırı için imza öneriyor. Cihazda yüklü, aktif ve block
  modunda olduğunu kontrol edin.
- **Eşleşme yok:** Picus'ta eşleşen imza yok. Vendor'da da olmadığı anlamına gelmez; önce
  üreticinin güncel listesine bakın.
- **Sorgulanamadı:** Bilgi alınamadı, raporu tekrar çıkartın.

## Sorun giderme

| Belirti | Çözüm |
|---|---|
| Token geçersiz | Panelden yeni token üretin |
| SSL hatası | Kurumun kök sertifikasını (`.pem` / `.crt` / `.cer`) program klasörüne koyun |
| Tamamlanmış run yok | Simülasyonun bitmesini bekleyin; yarım run'dan rapor çıkmaz |
| İmza ya da detay alınamadı | Birkaç dakika sonra tekrar deneyin; ayrıntı `picus_hata_kaydi.json` dosyasında |

## Test

```bash
python -m unittest
```

## Lisans

[MIT](LICENSE)
