"""Komut satırı: panelden alınan CSV export'undan rapor."""
import argparse
import csv
import getpass
import os
import sys

from .api import executed
from .client import SSL_HELP, PicusClient, is_ssl_error
from .config import ERROR_LOG, clean_token, env, load_env, write_json
from .ioc import LINK_RE, find_hashes
from .report import generate_report

REQUIRED = {"actionPayload", "actionPayloadOutputTabLink", "actionId", "threatId",
            "actionPreventionResult"}


def load_rows(path):
    csv.field_size_limit(10 ** 9)
    with open(path, newline="", encoding="utf-8-sig") as f:
        rows = list(csv.DictReader(f))
    missing = REQUIRED - set(rows[0] if rows else [])
    if missing:
        sys.exit(f"CSV beklenen Picus formatında değil, eksik kolon: {', '.join(sorted(missing))}")
    return rows


def connect(args):
    base = args.base_url or env("PICUS_BASE_URL")
    token = clean_token(args.refresh_token or env("PICUS_REFRESH_TOKEN"))
    if sys.stdin.isatty():
        base = base or input("Picus API adresi: ").strip()
        token = token or clean_token(getpass.getpass("Picus API token (görünmez): "))
    if not (base and token):
        sys.exit("API adresi ve token gerekli (.env: PICUS_BASE_URL, PICUS_REFRESH_TOKEN).")
    try:
        client = PicusClient(base, token, max_rps=args.max_rps, ca_file=args.ca_bundle)
        client.authenticate()
    except Exception as e:
        sys.exit(f"Picus API'ye bağlanılamadı ({base}): {SSL_HELP if is_ssl_error(e) else ''}\n{e}")
    print(f"Bağlantı tamam: {base}", file=sys.stderr)
    return client


def add_hashes(client, rows, scope):
    """Satırlara API'deki hash'leri ekler, hataları döndürür."""
    by_link, no_link = {}, 0
    for r in rows:
        if scope != "all" and not executed(r):
            continue
        m = LINK_RE.search(r["actionPayloadOutputTabLink"])
        if m:
            by_link.setdefault(m.groups(), []).append(r)
        else:
            no_link += 1
    if no_link:
        print(f"Uyarı: {no_link} aksiyonda Picus linki yok, hash'leri alınamaz. Bu CSV yerine "
              "ekrandan rapor alın.", file=sys.stderr)

    errors, id_order = [], [2, 3]          # linkteki internal / display id'den hangisi çalışırsa
    for i, (key, group) in enumerate(by_link.items(), 1):
        sim, run, *_, action, node = key
        for pos in list(id_order):
            try:
                detail = client.get(f"/v1/simulations/{sim}/run/{run}/threats/{key[pos]}"
                                    f"/actions/{action}", node_id=node)
            except Exception as e:
                error = str(e)
                continue
            id_order.sort(key=lambda p: p != pos)
            for r in group:
                r["_hashes"] = find_hashes(detail)
            break
        else:
            errors.append(("/".join(key), error))
        if i % 50 == 0 or i == len(by_link):
            print(f"  hash {i}/{len(by_link)}, hata {len(errors)}", file=sys.stderr)
    return errors


def main():
    load_env()
    if len(sys.argv) == 1:
        from .gui import run_gui
        return run_gui()

    ap = argparse.ArgumentParser(description="Argümansız çalıştırılırsa ekran açılır.")
    ap.add_argument("csv", nargs="?", help="Picus panelinden alınan run CSV'si")
    ap.add_argument("--test", action="store_true", help="yalnızca API bağlantısını dene")
    ap.add_argument("--out", help="çıktı dosya adı")
    ap.add_argument("--csv-out", action="store_true", help="zararlı listesini CSV olarak da yaz")
    ap.add_argument("--delimiter", default=",", help='CSV ayırıcı; Türkçe Excel için ";"')
    ap.add_argument("--enrich", action="store_true", help="hash'leri API'den al")
    ap.add_argument("--enrich-scope", choices=["all", "executed"], default="executed")
    ap.add_argument("--base-url")
    ap.add_argument("--refresh-token")
    ap.add_argument("--ca-bundle")
    ap.add_argument("--max-rps", type=float, default=3.0)
    ap.add_argument("--password", default=env("EXCEL_PASSWORD"), help="Excel açılış parolası")
    args = ap.parse_args()
    if args.test:
        connect(args)
        return
    if not args.csv:
        ap.error("CSV dosyası gerekli")

    rows = load_rows(args.csv)
    errors = add_hashes(connect(args), rows, args.enrich_scope) if args.enrich else []
    if errors:
        write_json(ERROR_LOG, {"aksiyon_detay_hatalari": errors[:100]})
        print(f"{len(errors)} aksiyonun detayı alınamadı ({ERROR_LOG})", file=sys.stderr)

    links = (LINK_RE.search(r["actionPayloadOutputTabLink"]) for r in rows)
    runs = sorted({m.group(1, 2) for m in links if m})
    name = args.out or f"picus_run_{'_'.join(run for _, run in runs) or 'x'}"
    out = os.path.splitext(name)[0] + ".xlsx"
    info = [("Simülasyon / Run", ", ".join(f"Simulation {s} / Run {r}" for s, r in runs)),
            ("Agent", ", ".join(sorted({r.get("agentName") or "" for r in rows} - {""}))),
            ("Kaynak", os.path.basename(args.csv))]
    st = generate_report(rows, info, out, password=args.password,
                         csv_delimiter=args.delimiter if args.csv_out else None)
    print(f"Aksiyon: Not Blocked {st['actions']['Not Blocked']}, "
          f"Blocked {st['actions']['Blocked']}\n"
          f"Dosya: {sum(st['files'].values())} (hash'li {st['hashed']}, "
          f"masquerade {st['masquerade']})\nYazıldı: {out}", file=sys.stderr)
