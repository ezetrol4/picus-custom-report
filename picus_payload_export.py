#!/usr/bin/env python3
"""
Picus Customer API icin salt okunur istemci.

  * Kimlik: Picus panelinde "Generate Token" ile uretilen refresh token.
    POST /v1/auth/token ile access token alinir; suresi dolmadan ya da 401
    gelince yenilenir.
  * Token alma disinda yalnizca GET istegi atar.
  * Token'lar loglanmaz; audit listesi yol, parametre ve durum kodunu tutar.
  * Ayni klasordeki .env dosyasindan PICUS_REFRESH_TOKEN / PICUS_BASE_URL okunur.

Komut satirindan:
  python picus_payload_export.py --test                       # token gecerli mi
  python picus_payload_export.py /v1/simulations              # JSON'u yazdir
  python picus_payload_export.py /v1/... -p node_id=5 -o cikti.json
"""

import argparse
import glob
import hashlib
import json
import os
import re
import ssl
import sys
import tempfile
import time

# .exe (PyInstaller) olarak calisirken ayar, .env ve sertifika dosyalari exe'nin yaninda
HERE = os.path.dirname(os.path.abspath(sys.executable if getattr(sys, "frozen", False)
                                      else __file__))
DEFAULT_BASE = ""                  # PICUS_BASE_URL (.env / ortam) ile verilir
CERT_EXTS = (".pem", ".crt", ".cer")
PEM_RE = re.compile(rb"-----BEGIN CERTIFICATE-----.+?-----END CERTIFICATE-----", re.S)


def load_env(path=os.path.join(HERE, ".env")):
    """KEY=VALUE satirlarini ortama yukler; tanimli degiskenlere dokunmaz."""
    if not os.path.isfile(path):
        return
    with open(path, encoding="utf-8-sig") as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            os.environ.setdefault(k.strip(), v.strip().strip('"').strip("'"))


# --------------------------------------------------------------------------- #
# Sertifikalar
#
# requests yalnizca certifi'nin listesine guvenir; Windows sertifika deposuna
# bakmaz. Kurumsal SSL inspection yapan ortamlarda tarayici calisirken Python
# "CERTIFICATE_VERIFY_FAILED" verir. Bu yuzden dogrulama icin birlesik bir liste
# hazirlanir:
#   certifi + Windows deposu (ROOT, CA) + program klasorundeki .pem/.crt/.cer
#   dosyalari + PICUS_CA_BUNDLE (.env / ortam) + --ca-bundle
# Dogrulama hicbir zaman kapatilmaz.
# --------------------------------------------------------------------------- #
def _pem_certs(data):
    """Dosya icerigindeki sertifikalar (PEM, birden fazla olabilir; ya da tek DER)."""
    if b"-----BEGIN CERTIFICATE-----" in data:
        return [m.decode("ascii", "ignore") for m in PEM_RE.findall(data)]
    try:
        return [ssl.DER_cert_to_PEM_cert(data)]
    except Exception:
        return []


def _windows_certs():
    out = []
    for store in ("ROOT", "CA"):
        try:
            items = ssl.enum_certificates(store)
        except (AttributeError, OSError):      # Windows disi / erisim yok
            continue
        for der, enc, trust in items:
            if enc == "x509_asn" and (trust is True or "1.3.6.1.5.5.7.3.1" in trust):
                out.append(ssl.DER_cert_to_PEM_cert(der))
    return out


def _local_cert_files(extra=None):
    files = sorted(p for p in glob.glob(os.path.join(HERE, "*"))
                   if p.lower().endswith(CERT_EXTS) and os.path.isfile(p))
    for p in (os.getenv("PICUS_CA_BUNDLE"), extra):
        if p:
            p = p if os.path.isabs(p) else os.path.join(HERE, p)
            if not os.path.isfile(p):
                raise FileNotFoundError(f"CA sertifika dosyasi bulunamadi: {p}")
            files.append(p)
    return files


def ca_bundle(extra=None):
    """Dogrulamada kullanilacak birlesik PEM dosyasinin yolu.
    Hazirlanamazsa True (requests'in varsayilani) doner."""
    try:
        import certifi
        with open(certifi.where(), encoding="ascii", errors="ignore") as f:
            base = f.read()
    except Exception:
        base = ""
    extra_pems = _windows_certs()
    for p in _local_cert_files(extra):
        with open(p, "rb") as f:
            extra_pems += _pem_certs(f.read())
    if not extra_pems:
        return True
    # OpenSSL bozuk tek bir sertifika yuzunden tum dosyayi reddeder; tek tek denenir.
    ok, seen = [], set()
    probe = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    for pem in extra_pems:
        h = hashlib.sha1(pem.encode()).hexdigest()
        if h in seen:
            continue
        seen.add(h)
        try:
            probe.load_verify_locations(cadata=pem)
            ok.append(pem)
        except (ssl.SSLError, ValueError):
            pass
    text = base.rstrip() + "\n\n" + "\n".join(p.strip() + "\n" for p in ok)
    path = os.path.join(tempfile.gettempdir(), "picus_ca_bundle.pem")
    with open(path, "w", encoding="ascii", errors="ignore") as f:
        f.write(text)
    return path


def is_ssl_error(e):
    s = f"{type(e).__name__} {e}"
    return "SSLError" in s or "CERTIFICATE_VERIFY_FAILED" in s


SSL_HELP = ("SSL sertifikası doğrulanamadı. Ağda SSL inspection (proxy / firewall) varsa:\n"
            "  • Kurumun kök sertifikasını (.cer / .pem / .crt) program klasörüne koyun,\n"
            "    ya da .env'e PICUS_CA_BUNDLE=<dosya yolu> yazın.\n"
            "Sertifika Windows'a yüklüyse program onu kendisi kullanır.")


class PicusError(Exception):
    def __init__(self, status, path, body=""):
        self.status = status
        super().__init__(f"HTTP {status} {path}: {body[:300]}")


class PicusClient:
    RETRY_STATUS = {429, 500, 502, 503, 504}

    def __init__(self, base_url, refresh_token, max_rps=3.0, verify=None, timeout=60,
                 retries=3):
        """verify: None/True -> ca_bundle(); dosya yolu -> ca_bundle(o dosya)."""
        import requests
        if not refresh_token:
            raise ValueError("refresh token bos")
        if not (base_url or DEFAULT_BASE):
            raise ValueError("Picus API adresi bos")
        self.base = (base_url or DEFAULT_BASE).rstrip("/")
        self._refresh_token = refresh_token
        self._access, self._expire = None, 0.0
        self._min_gap = 1.0 / max_rps if max_rps and max_rps > 0 else 0.0
        self._last = 0.0
        self.timeout, self.retries = timeout, retries
        self.s = requests.Session()
        self.s.verify = ca_bundle(verify if isinstance(verify, str) else None) \
            if verify is None or verify is True or isinstance(verify, str) else verify
        self.s.headers.update({"Accept": "application/json",
                               "User-Agent": "picus-custom-report/1.0"})
        self.audit = []

    # ------------------------------------------------------------------ auth
    def authenticate(self):
        r = self.s.post(self.base + "/v1/auth/token",
                        json={"refresh_token": self._refresh_token}, timeout=self.timeout)
        self.audit.append({"method": "POST", "path": "/v1/auth/token",
                           "status": r.status_code, "ts": time.time()})
        if r.status_code != 200:
            raise PicusError(r.status_code, "/v1/auth/token", r.text)
        d = r.json()
        self._access = d["token"]
        exp = d.get("expire_at") or 0
        exp = exp / 1000.0 if exp > 1e11 else float(exp)          # ms -> sn
        self._expire = exp or (time.time() + 600)

    def _token(self):
        if not self._access or time.time() > self._expire - 60:
            self.authenticate()
        return self._access

    # ------------------------------------------------------------------ GET
    def _throttle(self):
        wait = self._min_gap - (time.monotonic() - self._last)
        if wait > 0:
            time.sleep(wait)
        self._last = time.monotonic()

    @staticmethod
    def _reset_wait(r):
        """X-Ratelimit-Reset (epoch) -> beklenecek saniye (en fazla 60)."""
        try:
            reset = float(r.headers.get("X-Ratelimit-Reset", ""))
        except ValueError:
            return 0
        if reset > 1e11:
            reset /= 1000.0
        return max(0.0, min(60.0, reset - time.time()))

    def _retry_wait(self, r, attempt):
        ra = r.headers.get("Retry-After", "")
        if ra.replace(".", "", 1).isdigit():
            return float(ra)
        return self._reset_wait(r) or 2 ** attempt

    def get(self, path, **params):
        """GET istegi; JSON yaniti dondurur, basarisizsa PicusError firlatir."""
        if not path.startswith("/"):
            path = "/" + path
        params = {k: v for k, v in params.items() if v is not None}
        reauthed = False
        import requests
        for attempt in range(self.retries + 1):
            self._throttle()
            t0 = time.time()
            try:
                r = self.s.get(self.base + path, params=params, timeout=self.timeout,
                               headers={"Authorization": f"Bearer {self._token()}"})
            except (requests.exceptions.ConnectionError, requests.exceptions.Timeout) as e:
                # kopan baglanti (uyku sonrasi, proxy, ag kesintisi): bekleyip tekrar dene
                if is_ssl_error(e) or attempt >= self.retries:
                    raise
                self.audit.append({"method": "GET", "path": path, "params": params,
                                   "status": f"baglanti hatasi: {type(e).__name__}", "ts": t0})
                time.sleep(2 ** attempt * 2)
                continue
            self.audit.append({"method": "GET", "path": path, "params": params,
                               "status": r.status_code,
                               "ms": int((time.time() - t0) * 1000), "ts": t0})
            if r.status_code == 401 and not reauthed:
                self._access, reauthed = None, True          # bir kez yeniden giris
                continue
            if r.status_code in self.RETRY_STATUS and attempt < self.retries:
                time.sleep(self._retry_wait(r, attempt))
                continue
            if r.status_code != 200:
                raise PicusError(r.status_code, path, r.text)
            if r.headers.get("X-Ratelimit-Remaining") == "0":   # dakikalik kota doldu
                time.sleep(self._reset_wait(r) or 1)
            try:
                return r.json()
            except ValueError:
                raise PicusError(r.status_code, path, "JSON olmayan yanit: " + r.text)
        raise PicusError(r.status_code, path, r.text)


def client_from_env(**kw):
    load_env()
    token = (os.getenv("PICUS_REFRESH_TOKEN") or "").strip()
    if not token and sys.stdin.isatty() and sys.stderr.isatty():
        import getpass
        token = getpass.getpass("Picus API token (yapistirin, ekranda gorunmez): ").strip()
    if not token:
        sys.exit("Picus API token'i yok: .env / PICUS_REFRESH_TOKEN ile verin.")
    base = (os.getenv("PICUS_BASE_URL") or DEFAULT_BASE).strip()
    if not base and sys.stdin.isatty() and sys.stderr.isatty():
        base = input("Picus API adresi (ornek https://api....): ").strip()
    if not base:
        sys.exit("Picus API adresi yok: .env / PICUS_BASE_URL ile verin.")
    return PicusClient(base, token, **kw)


def main():
    ap = argparse.ArgumentParser(description="Picus API GET istemcisi")
    ap.add_argument("path", nargs="?", help="ornek: /v1/simulations")
    ap.add_argument("-p", "--param", action="append", default=[], help="k=v (tekrarlanabilir)")
    ap.add_argument("-o", "--out", help="JSON'u bu dosyaya yaz")
    ap.add_argument("--test", action="store_true", help="yalnizca token gecerli mi bak")
    args = ap.parse_args()

    c = client_from_env()
    if args.test or not args.path:
        try:
            c.authenticate()
        except Exception as e:
            if is_ssl_error(e):
                sys.exit(f"{SSL_HELP}\n\n  {e}")
            raise
        left = int((c._expire - time.time()) / 60)
        print(f"OK - access token alindi ({c.base}), ~{left} dk gecerli.", file=sys.stderr)
        print(f"Sertifika listesi: {c.s.verify}", file=sys.stderr)
        return
    params = dict(p.split("=", 1) for p in args.param)
    data = c.get(args.path, **params)
    text = json.dumps(data, ensure_ascii=False, indent=2)
    if args.out:
        with open(args.out, "w", encoding="utf-8") as f:
            f.write(text)
        print(f"Yazildi: {args.out}", file=sys.stderr)
    else:
        print(text)


if __name__ == "__main__":
    main()
