"""Picus API istemcisi. Token alma dışında yalnızca GET atar."""
import glob
import os
import re
import ssl
import tempfile
import time

import certifi
import requests

from .config import HERE

PEM_RE = re.compile(rb"-----BEGIN CERTIFICATE-----.+?-----END CERTIFICATE-----", re.S)
SERVER_AUTH = "1.3.6.1.5.5.7.3.1"
RETRY_STATUS = {429, 500, 502, 503, 504}
SSL_HELP = ("SSL sertifikası doğrulanamadı. Ağda SSL inspection varsa kurumun kök "
            "sertifikasını (.cer / .pem / .crt) program klasörüne koyun ya da .env'e "
            "PICUS_CA_BUNDLE=<dosya yolu> yazın.")


class PicusError(Exception):
    def __init__(self, status, path, body=""):
        self.status = status
        super().__init__(f"HTTP {status} {path}: {body[:300]}")


def is_ssl_error(e):
    text = f"{type(e).__name__} {e}"
    return "SSLError" in text or "CERTIFICATE_VERIFY_FAILED" in text


def _windows_certs():
    for store in ("ROOT", "CA"):
        try:
            certs = ssl.enum_certificates(store)
        except (AttributeError, OSError):
            continue
        for der, enc, trust in certs:
            if enc == "x509_asn" and (trust is True or SERVER_AUTH in trust):
                yield ssl.DER_cert_to_PEM_cert(der)


def _file_certs(extra):
    files = [p for p in glob.glob(os.path.join(HERE, "*"))
             if p.lower().endswith((".pem", ".crt", ".cer"))]
    for p in filter(None, (os.getenv("PICUS_CA_BUNDLE"), extra)):
        p = os.path.join(HERE, p)
        if not os.path.isfile(p):
            raise FileNotFoundError(f"CA sertifika dosyası bulunamadı: {p}")
        files.append(p)
    for p in files:
        with open(p, "rb") as f:
            data = f.read()
        pems = PEM_RE.findall(data)
        if pems:
            yield from (pem.decode("ascii", "ignore") for pem in pems)
        else:
            yield ssl.DER_cert_to_PEM_cert(data)


def ca_bundle(extra=None):
    """certifi + Windows deposu + yerel sertifikalar, tek PEM dosyasında."""
    probe, valid = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT), []
    for pem in dict.fromkeys([*_windows_certs(), *_file_certs(extra)]):
        try:                               # tek bozuk sertifika bütün listeyi geçersiz kılar
            probe.load_verify_locations(cadata=pem)
            valid.append(pem.strip())
        except (ssl.SSLError, ValueError):
            pass
    if not valid:
        return True
    with open(certifi.where(), encoding="ascii", errors="ignore") as f:
        base = f.read()
    path = os.path.join(tempfile.gettempdir(), "picus_ca_bundle.pem")
    with open(path, "w", encoding="ascii") as f:
        f.write("\n".join([base, *valid, ""]))
    return path


class PicusClient:
    def __init__(self, base_url, refresh_token, max_rps=3.0, ca_file=None, timeout=60, retries=3):
        self.base = base_url.rstrip("/")
        self.timeout, self.retries = timeout, retries
        self._refresh_token = refresh_token
        self._access, self._expire = None, 0.0
        self._gap, self._last = 1.0 / max_rps, 0.0
        self.session = requests.Session()
        self.session.verify = ca_bundle(ca_file)
        self.session.headers.update({"Accept": "application/json",
                                     "User-Agent": "picus-custom-report"})

    def authenticate(self):
        r = self.session.post(self.base + "/v1/auth/token", timeout=self.timeout,
                              json={"refresh_token": self._refresh_token})
        if r.status_code != 200:
            raise PicusError(r.status_code, "/v1/auth/token", r.text)
        data = r.json()
        self._access = data["token"]
        self._expire = _seconds(data.get("expire_at")) or time.time() + 600

    def _send(self, path, params):
        if not self._access or time.time() > self._expire - 60:
            self.authenticate()
        time.sleep(max(0.0, self._gap - (time.monotonic() - self._last)))
        self._last = time.monotonic()
        return self.session.get(self.base + path, params=params, timeout=self.timeout,
                                headers={"Authorization": f"Bearer {self._access}"})

    def get(self, path, **params):
        reauthed = False
        for attempt in range(self.retries + 1):
            last = attempt == self.retries
            try:
                r = self._send(path, params)
            except (requests.ConnectionError, requests.Timeout) as e:
                if last or is_ssl_error(e):
                    raise
                time.sleep(2 ** attempt * 2)
                continue
            if r.status_code == 401 and not reauthed and not last:
                self._access, reauthed = None, True
                continue
            if r.status_code in RETRY_STATUS and not last:
                time.sleep(_retry_wait(r) or 2 ** attempt)
                continue
            if r.status_code != 200:
                raise PicusError(r.status_code, path, r.text)
            if r.headers.get("X-Ratelimit-Remaining") == "0":
                time.sleep(_reset_wait(r) or 1)
            try:
                return r.json()
            except ValueError:
                raise PicusError(r.status_code, path, "JSON olmayan yanıt: " + r.text)


def _seconds(epoch):
    try:
        epoch = float(epoch or 0)
    except ValueError:
        return 0.0
    return epoch / 1000 if epoch > 1e11 else epoch


def _reset_wait(r):
    reset = _seconds(r.headers.get("X-Ratelimit-Reset"))
    return min(60.0, max(0.0, reset - time.time()))


def _retry_wait(r):
    try:
        return float(r.headers.get("Retry-After", ""))
    except ValueError:
        return _reset_wait(r)
