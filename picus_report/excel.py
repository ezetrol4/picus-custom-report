"""Excel ve CSV çıktısı."""
import csv
import io
import re

from openpyxl import Workbook
from openpyxl.cell.cell import ILLEGAL_CHARACTERS_RE
from openpyxl.styles import Alignment, Border, Font, PatternFill, Side
from openpyxl.utils import get_column_letter

from .recommendations import NO_MATCH

PROCESS_HEADERS = ["Sonuç", "Platform", "Threat ID", "Threat", "Action ID", "Aksiyon", "Process",
                   "Komut", "Çıktı", "MITRE Teknik", "Kullanıcı", "Başlangıç (UTC)"]
FILE_HEADERS = ["Sonuç", "Dosya Adı", "Uzantı", "Tür", "Masquerade", "Not Blocked Aksiyon",
                "Blocked Aksiyon", "Görülen Yollar", "SHA256", "SHA1", "MD5", "Threat Sayısı",
                "Threatler", "Aksiyonlar", "MITRE Teknikleri", "Örnek Komut", "Picus Linki"]
ACTION_HEADERS = ["Sonuç", "Threat ID", "Threat", "Severity", "Action ID", "Aksiyon", "Açıklama",
                  "MITRE Taktik", "MITRE Teknik", "Payload (Komutlar)", "İlgili Dosyalar",
                  "Başlangıç (UTC)", "Picus Linki"]

WIDTHS = {"Sonuç": 13, "Önceki Sonuç": 13, "Platform": 10, "Threat ID": 9, "Action ID": 10,
          "Severity": 9, "Process": 11, "Uzantı": 8, "Tür": 20, "Masquerade": 12, "CWE": 10,
          "Not Blocked Aksiyon": 11, "Blocked Aksiyon": 11, "Threat Sayısı": 9, "CVE": 16,
          "VirusTotal": 13, "Picus Linki": 13, "Başlangıç (UTC)": 20, "Kullanıcı": 22, "OWASP": 22,
          "Protokol Sonuçları": 20, "Kategori": 24, "Ek Tipi": 24, "MITRE Taktik": 24,
          "Aksiyon": 44, "SHA256": 66, "SHA1": 42, "Komut": 80, "Payload (Komutlar)": 80,
          "Çıktı": 60, "Öneri": 60, "Açıklama": 60, "Örnek Komut": 70, "Görülen Yollar": 55,
          "Aksiyonlar": 55, "Threatler": 45, "URL": 50}
NO_WRAP = {"Görülen Yollar", "Threatler", "Aksiyonlar", "MITRE Teknikleri"}
DEFANGED = {"Komut", "Çıktı", "Payload (Komutlar)", "Örnek Komut", "URL", "Domain"}
LINKS = {"VirusTotal": "VirusTotal'da aç", "Picus Linki": "Picus'ta aç"}
CELL_MAX = 32000

NAVY = "1F3864"
COLORS = {"Not Blocked": ("FFC7CE", "9C0006"), "Blocked": ("C6EFCE", "006100")}
FILLS = {k: PatternFill("solid", start_color=v[0]) for k, v in COLORS.items()}
HEADER_FILL = PatternFill("solid", start_color=NAVY)
BORDER = Border(*[Side(style="thin", color="D9D9D9")] * 4)
FANGS = [(re.compile(r"\bhttp", re.I), "hxxp"),
         (re.compile(r"(?<=\w)\.(?=\w)"), "[.]"),
         (re.compile(r"::"), "[::]"),
         (re.compile(r"(?<=[a-z])-(?=[A-Z])"), "[-]")]


def defang(text):
    """Komut ve URL'ler çalıştırılamaz / tıklanamaz yazılır: hxxp://site[.]com."""
    for pattern, replacement in FANGS:
        text = pattern.sub(replacement, text)
    return text


def _font(**kw):
    return Font(name="Arial", size=kw.pop("size", 10), **kw)


def _text(header, value):
    value = ILLEGAL_CHARACTERS_RE.sub("", value)
    if header in DEFANGED:
        value = defang(value)
    return value if len(value) <= CELL_MAX else value[:CELL_MAX] + "\n...[kısaltıldı]"


def _sheet(wb, title, headers, recs):
    ws = wb.create_sheet(title)
    for col, header in enumerate(headers, 1):
        c = ws.cell(1, col, header)
        c.font, c.fill, c.border = _font(bold=True, color="FFFFFF"), HEADER_FILL, BORDER
        c.alignment = Alignment(vertical="center", wrap_text=True)
        ws.column_dimensions[get_column_letter(col)].width = WIDTHS.get(header, 34)
    ws.row_dimensions[1].height = 30

    link_font = _font(underline="single", color="0563C1")
    no_match_font = _font(bold=True, color="C00000")
    for row, rec in enumerate(recs, 2):
        result = rec["Sonuç"]
        color = COLORS[result][1] if result in COLORS else "808080"
        fonts = _font(color=color), _font(color=color, bold=result in COLORS)
        for col, header in enumerate(headers, 1):
            value = rec[header]
            c = ws.cell(row, col)
            c.font, c.border = fonts[col == 1], BORDER
            c.alignment = Alignment(vertical="top", wrap_text=header not in NO_WRAP)
            if result in FILLS:
                c.fill = FILLS[result]
            if value in ("", None):
                continue
            if header in LINKS and str(value).startswith("http"):
                c.value, c.hyperlink, c.font = LINKS[header], value, link_font
            elif isinstance(value, str):
                c.value = _text(header, value)
                c.data_type = "s"          # "=" ile başlayan metin formül olmasın
                if value == NO_MATCH:
                    c.font = no_match_font
            else:
                c.value = value
    ws.freeze_panes = "C2"
    ws.auto_filter.ref = f"A1:{get_column_letter(len(headers))}{max(len(recs), 1) + 1}"


def _summary(ws, sections):
    ws.title = "Özet"
    ws.column_dimensions["A"].width, ws.column_dimensions["B"].width = 48, 60
    ws["A1"] = "Picus Simülasyon Sonuçları"
    ws["A1"].font = _font(size=14, bold=True, color=NAVY)
    row = 3
    for heading, lines in sections:
        if heading:
            ws.cell(row, 1, heading).font = _font(bold=True, color=NAVY)
            row += 1
        for key, value in lines:
            a, b = ws.cell(row, 1, key), ws.cell(row, 2, value)
            if isinstance(value, str):
                b.data_type = "s"
            a.font, b.font = _font(bold=True), _font()
            b.alignment = Alignment(horizontal="left", wrap_text=True)
            if key in FILLS:
                a.fill = b.fill = FILLS[key]
            row += 1
        row += 1


def write_xlsx(out, sections, pages, password=""):
    wb = Workbook()
    _summary(wb.active, sections)
    for page in pages:
        _sheet(wb, page["title"], page["headers"], page["recs"])
    buf = io.BytesIO()
    wb.save(buf)
    if password:
        try:
            from msoffcrypto.format.ooxml import OOXMLFile
        except ImportError:
            raise RuntimeError("Excel parolası için: pip install msoffcrypto-tool")
        plain, buf = buf, io.BytesIO()
        OOXMLFile(plain).encrypt(password, buf)
    with open(out, "wb") as f:
        f.write(buf.getvalue())


def write_csv(out, recs, delimiter=","):
    def cell(header, value):
        value = _text(header, str(value)).replace("\n", " | ")
        return "'" + value if value[:1] in tuple("=+-@") else value      # formül enjeksiyonu

    with open(out, "w", newline="", encoding="utf-8-sig") as f:
        w = csv.writer(f, delimiter=delimiter)
        w.writerow(FILE_HEADERS)
        w.writerows([cell(h, r[h]) for h in FILE_HEADERS] for r in recs)
