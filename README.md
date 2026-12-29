# Picus Custom Report

[Türkçe](README.tr.md)

[![Test](https://github.com/ezetrol4/picus-custom-report/actions/workflows/test.yml/badge.svg)](https://github.com/ezetrol4/picus-custom-report/actions/workflows/test.yml)

Turns Picus simulation results into an Excel report that security teams can act on.
It only reads from the Picus API; it never starts simulations or changes settings.
The interface and the report are in Turkish.

This is an independent project, not an official Picus Security product.

## What's in the report?

| Sheet | Content |
|---|---|
| Özet | Totals, prevention rate, warnings |
| Execution Details | Commands and output of endpoint actions |
| Karşılaştırma | Gaps opened and closed since the previous completed run |
| Network Infiltration, Web Application | Results, vendor signatures suggested by Picus, advice |
| E-mail Infiltration | Attachment type, hashes, CVEs, advice |
| URL Filtering, Data Exfiltration | URLs and protocols that got through, advice |
| Zararlılar | File list for your EDR (excluding Windows' own files) |
| Aksiyonlar | All actions |

Commands and URLs are defanged (`hxxp://site[.]com`).

![Network Infiltration sheet](examples/rapor.png)

Sample with made-up data: [ornek_rapor.xlsx](examples/ornek_rapor.xlsx)

## Setup

**Without Python:** download `PicusRapor.exe` from
[Releases](https://github.com/ezetrol4/picus-custom-report/releases/latest). It is unsigned, so
SmartScreen may warn you.

**With Python 3.9+:**

```bash
git clone https://github.com/ezetrol4/picus-custom-report.git
cd picus-custom-report
pip install -r requirements.txt
python picus_edr_ioc.py
```

Copy `.env.example` to `.env` (next to the exe, if you use it) and fill in the token from
**Generate Token** in Picus and your API address. If you leave them empty, the program asks on
startup and does not store the token.

## Usage

![Main window](examples/ekran.png)

1. Pick a simulation. The last completed run is used.
2. For Network and Web simulations, pick the security devices you have.
3. Click **Dökümanı Çıkart** to save the report.

If every vendor is queried, the first report can take 10-15 minutes. Signatures are cached for
7 days.

From a CSV exported from Picus:

```bash
python picus_edr_ioc.py export.csv             # no API needed
python picus_edr_ioc.py export.csv --enrich    # adds hashes from the API
```

## Reading vendor signatures

Signatures come from Picus' suggestions. They do not verify the policy on your device.

- **A signature name:** Picus suggests it for this attack. Check that it is installed, active and
  in block mode.
- **Eşleşme yok (no match):** Picus has no matching signature. The vendor may still have one, so
  check their current list first.
- **Sorgulanamadı (not queried):** the lookup failed. Export the report again.

## License

[MIT](LICENSE)
