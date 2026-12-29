#!/usr/bin/env python3
"""
Picus rapor ekrani.

  python picus_edr_ioc.py   ya da   python picus_gui.py

Simulasyon secilir, son tamamlanan run'in sonuclari Picus API'den alinip Excel
raporu yazilir. Network Infiltration / Web Application simulasyonlarinda ortamda
kullanilan guvenlik cihazlari secilebilir; vendor imzalari bunlara gore sorgulanir.

Token: PICUS_REFRESH_TOKEN (ortam / .env) > picus_edr_ioc.py AYARLAR > ekranda sorulur.
API adresi: PICUS_BASE_URL (ortam / .env) > AYARLAR > picus_ayarlar.json > ekranda sorulur.
"""

import copy
import json
import os
import queue
import re
import sys
import threading
import time
import tkinter as tk
from tkinter import filedialog, messagebox, simpledialog, ttk

# .exe (PyInstaller) olarak calisirken ayar, .env ve sertifika dosyalari exe'nin yaninda
HERE = os.path.dirname(os.path.abspath(sys.executable if getattr(sys, "frozen", False)
                                      else __file__))
sys.path.insert(0, HERE)

import picus_edr_ioc as core                                   # noqa: E402
from picus_payload_export import (PicusClient, PicusError, SSL_HELP,  # noqa: E402
                                  is_ssl_error, load_env)

NAVY, GREY, BG = "#1F3864", "#6B7280", "#FFFFFF"
STATUS_TR = {"COMPLETED": "Tamamlandı", "RUNNING": "Çalışıyor", "STOPPED": "Durduruldu",
             "NOT STARTED": "Başlamadı", "SCHEDULED": "Zamanlandı",
             "WAITING FOR THE FIRST RUN": "İlk run bekleniyor"}
MAX_RPS = 5.0
SETTINGS = os.path.join(HERE, "picus_ayarlar.json")          # secili cihazlar
SIG_CACHE = os.path.join(HERE, "picus_imza_onbellek.json")    # imza onbellegi
ERROR_LOG = os.path.join(HERE, "picus_hata_kaydi.json")       # vendor/imza hatalari


def write_error_log(device_err, sig_errors, detail_errors=None, unknown_prev=None):
    """Vendor imzasi / aksiyon detayi alinamadiginda nedeni sonradan gorebilmek icin
    (token yazilmaz)."""
    try:
        with open(ERROR_LOG, "w", encoding="utf-8") as f:
            json.dump({"zaman": time.strftime("%Y-%m-%d %H:%M:%S"),
                       "cihaz_listesi_hatasi": device_err or "",
                       "imza_hatalari": [{"cihaz": k[0], "aksiyonlar": k[1], "hata": e}
                                         for k, e in (sig_errors or [])[:100]],
                       "aksiyon_detay_hatalari": [{"aksiyon": list(k), "hata": e}
                                                  for k, e in (detail_errors or [])[:100]],
                       "taninmayan_sonuc_degerleri": unknown_prev or {}},
                      f, ensure_ascii=False, indent=1)
    except OSError:
        pass


def load_settings():
    try:
        with open(SETTINGS, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return {}


def save_settings(d):
    try:
        with open(SETTINGS, "w", encoding="utf-8") as f:
            json.dump(d, f, ensure_ascii=False, indent=1)
    except OSError:
        pass


class App:
    def __init__(self, root):
        self.root, self.q = root, queue.Queue()
        self.client, self.sims, self.busy = None, [], False
        self.devices = []                                  # [(id, ad)]
        self.dev_err = ""                                  # cihaz listesi alinamadiysa neden
        self.cancel_ev = threading.Event()
        self.dev_sel = set(load_settings().get("devices") or [])
        self.mods = {}                                     # sim_id -> {modul id: ad}
        # on yukleme: secilen simulasyonun aksiyonlari ve imzalari arka planda hazirlanir
        self.pre = None                                    # {"key", "stop", "thread"}
        self.pre_rows = {}                                 # (sim_id, run_id) -> rows_from_api
        root.title("Picus")
        root.configure(bg=BG)
        w, h = 640, 500
        x = (root.winfo_screenwidth() - w) // 2
        y = (root.winfo_screenheight() - h) // 3
        root.geometry(f"{w}x{h}+{x}+{y}")
        root.minsize(520, 360)

        st = ttk.Style(root)
        if "vista" in st.theme_names():
            st.theme_use("vista")
        st.configure("TFrame", background=BG)
        st.configure("TLabel", background=BG)
        st.configure("Go.TButton", font=("Segoe UI", 11, "bold"), padding=(18, 8))

        box = ttk.Frame(root)
        box.place(relx=0.5, rely=0.47, anchor="center")
        ttk.Label(box, text="Picus", font=("Segoe UI", 44, "bold"),
                  foreground=NAVY).pack(pady=(0, 26))

        ttk.Label(box, text="Simülasyon", font=("Segoe UI", 9, "bold"),
                  foreground=NAVY).pack(anchor="w")
        self.combo = ttk.Combobox(box, state="disabled", width=62, font=("Segoe UI", 10))
        self.combo.set("Simülasyonlar yükleniyor...")
        self.combo.pack(pady=(2, 18), ipady=3)
        self.combo.bind("<<ComboboxSelected>>", lambda e: self._on_sim())

        # yalnizca vendor imzali modullerde gosterilir
        self.dev_frame = ttk.Frame(box)
        ttk.Label(self.dev_frame, text="Güvenlik cihazları (vendor imzaları)",
                  font=("Segoe UI", 9, "bold"), foreground=NAVY).pack(anchor="w")
        self.dev_btn = ttk.Button(self.dev_frame, text="", command=self.pick_devices,
                                  state="disabled", width=64)
        self.dev_btn.pack(pady=(2, 18), anchor="w")
        self._dev_label()

        self.btn = ttk.Button(box, text="Dökümanı Çıkart", style="Go.TButton",
                              command=self.export, state="disabled")
        self.btn.pack()

        self.bar = ttk.Progressbar(box, length=420, mode="determinate")
        self.bar.pack(pady=(20, 4))
        self.status = ttk.Label(box, text="", font=("Segoe UI", 9), foreground=GREY,
                                wraplength=480, justify="center")
        self.status.pack()
        self.pre_lbl = ttk.Label(box, text="", font=("Segoe UI", 8), foreground=GREY,
                                 wraplength=480, justify="center")
        self.pre_lbl.pack(pady=(4, 0))

        root.after(100, self._poll)
        root.after(150, self.connect)

    # --------------------------------------------------------------- ekran
    def _say(self, text):
        self.status.config(text=text)

    def _on_sim(self):
        """Secilen simulasyonun modulleri arka planda bulunur; cihaz alani ona gore acilir."""
        self._refresh_button()
        self._show_devices(False)
        sid = self.sims[self.combo.current()]["simulation_id"]
        self._preload()
        if sid in self.mods:
            return self._show_devices(self._needs_devices(sid))
        self._say("Simülasyonun modülleri kontrol ediliyor...")
        self._bg(self._mods, sid)

    # --------------------------------------------------------------- on yukleme
    def _sel_devices(self):
        return [d for d in self.devices if d[0] in self.dev_sel] or list(self.devices)

    def _preload(self):
        """Secili simulasyonun son run'i ve (gerekiyorsa) vendor imzalari arka planda
        alinir. Imzalar onbellege yazildigi icin 'Dokumani Cikart' kaldigi yerden devam eder;
        yarida birakilan on yukleme de bosa gitmez."""
        if self.busy or not self.client or self.combo.current() < 0:
            return
        sid = self.sims[self.combo.current()]["simulation_id"]
        key = (sid, tuple(d[0] for d in self._sel_devices()))
        if self.pre and self.pre["key"] == key and self.pre["thread"].is_alive():
            return
        self._stop_preload()
        stop = threading.Event()
        t = threading.Thread(target=self._preload_run, args=(sid, self._sel_devices(), stop),
                             daemon=True)
        self.pre = {"key": key, "stop": stop, "thread": t}
        t.start()

    def _stop_preload(self):
        """On yuklemeyi durdurur; thread'i dondurur (rapor thread'i bitmesini bekler ki
        ayni cihaza iki koldan istek gitmesin)."""
        p, self.pre = self.pre, None
        if not p:
            return None
        p["stop"].set()
        return p["thread"]

    def _pre_say(self, stop, text):
        if not stop.is_set():
            self.q.put(("progress", self._pre_text, (stop, text)))

    def _pre_text(self, stop, text):
        if not stop.is_set() and not self.busy:
            self.pre_lbl.config(text=text)

    def _preload_run(self, sid, devs, stop):
        def check():
            if stop.is_set():
                raise core.Cancelled()
        try:
            detail = self.client.get(f"/v1/simulations/{sid}")
            run = core.pick_run(detail)
            if not run:
                return self._pre_say(stop, "")
            rkey = (sid, run["id"])
            data = self.pre_rows.get(rkey)
            if data is None:
                def prog(i, n, label):
                    check()
                    self._pre_say(stop, f"Arka planda hazırlanıyor: aksiyonlar {i}/{n}")
                data = core.rows_from_api(self.client, sid, run["id"], progress=prog,
                                          cancel=stop)
                check()
                if run.get("status") == "COMPLETED":     # suren run'in sonucu degisebilir
                    self.pre_rows = {rkey: data}
            rows = data[0]
            if devs and any(core.is_sig_module(r) for r in rows):
                info = {}

                def left():
                    return (f" · kalan {core.fmt_duration(info['eta_s'])}"
                            if info.get("eta_s") is not None else "")

                def sprog(i, n, label):
                    check()
                    self._pre_say(stop, f"Arka planda hazırlanıyor: vendor imzaları "
                                        f"{i}/{n}{left()}")

                def sstatus(text):
                    check()
                    self._pre_say(stop, "Arka planda hazırlanıyor (vendor imzaları)" + left())
                core.fetch_signatures(self.client, rows, devs, progress=sprog,
                                      cache_path=SIG_CACHE, status=sstatus, info=info)
            check()
            self._pre_say(stop, "Rapor verisi hazır ✓ (Dökümanı Çıkart hemen sonuç verir)")
        except core.Cancelled:
            pass
        except Exception as e:                             # on yukleme sessizce vazgecer
            self._pre_say(stop, f"Ön yükleme yapılamadı ({type(e).__name__}); rapor "
                                f"çıkarılırken tekrar denenecek.")

    def _mods(self, sid):
        return sid, core.detect_modules(self.client, sid)

    def _mods_ok(self, val):
        sid, mods = val
        self.mods[sid] = mods
        cur = self.sims[self.combo.current()]["simulation_id"] if self.combo.current() >= 0 else None
        if sid == cur and not self.busy:
            self._say("Modül: " + (", ".join(sorted(core.MODULE_TITLES.get(i, n or str(i))
                                                    for i, n in mods.items()))
                                   or "bilinmiyor (run yok / boş)"))
            self._show_devices(self._needs_devices(sid))

    def _mods_err(self, e):
        if not self.busy:
            self._say("")

    def _needs_devices(self, sid):
        """Modul tespit edilemediyse de alan gosterilir (secim yapilabilsin)."""
        mods = set(self.mods.get(sid, {}))
        return bool(self.devices) and (not mods or 0 in mods or
                                       bool(mods & set(core.SIG_MODULE_IDS)))

    def _show_devices(self, show):
        self.dev_frame.pack_forget()
        if show:
            self.dev_frame.pack(before=self.btn, anchor="w")

    def _dev_label(self):
        names = [n for i, n in self.devices if i in self.dev_sel]
        txt = ", ".join(names) if names else "Seçilmedi: tüm vendor'lara bakılır"
        self.dev_btn.config(text=(txt if len(txt) < 70 else txt[:67] + "...") + "  ▾")

    def pick_devices(self):
        """Ortamdaki cihazlar; 'imza yok' onerileri bunlara gore yazilir."""
        win = tk.Toplevel(self.root)
        win.title("Güvenlik cihazları")
        win.configure(bg=BG)
        win.transient(self.root)
        win.grab_set()
        ttk.Label(win, text="Ortamda kullanılan güvenlik cihazlarını seçin.\n"
                            "Seçilmezse tüm vendor'ların imzalarına bakılır.",
                  font=("Segoe UI", 9)).pack(padx=16, pady=(14, 8), anchor="w")
        vars_ = {}
        for i, n in self.devices:
            v = tk.BooleanVar(value=i in self.dev_sel)
            ttk.Checkbutton(win, text=n, variable=v).pack(padx=22, anchor="w")
            vars_[i] = v

        def ok():
            self.dev_sel = {i for i, v in vars_.items() if v.get()}
            save_settings({**load_settings(), "devices": sorted(self.dev_sel)})
            self._dev_label()
            win.destroy()
            self._preload()
        ttk.Button(win, text="Tamam", command=ok).pack(pady=14)
        win.update_idletasks()
        win.geometry(f"+{self.root.winfo_rootx() + 160}+{self.root.winfo_rooty() + 40}")

    def _refresh_button(self):
        ok = not self.busy and self.combo.current() >= 0
        self.btn.config(state="normal" if ok else "disabled")

    def _bg(self, fn, *a):
        """fn arka planda calisir; sonuc fn adi + _ok / _err metoduna iletilir."""
        def run():
            try:
                self.q.put(("ok", fn, fn(*a)))
            except Exception as e:
                self.q.put(("err", fn, e))
        threading.Thread(target=run, daemon=True).start()

    def _poll(self):
        try:
            while True:
                kind, fn, val = self.q.get_nowait()
                if kind == "progress":
                    fn(*val)
                else:
                    getattr(self, f"{fn.__name__}_{kind}")(val)
        except queue.Empty:
            pass
        finally:
            self.root.after(100, self._poll)

    # --------------------------------------------------------------- baglanti
    def connect(self, ask=False, ask_url=False, reuse=False):
        load_env()
        if (ask_url or reuse) and getattr(self, "_token", ""):
            token = self._token                        # ayni token ile yeniden deneniyor
        else:
            token = "" if ask else (os.getenv("PICUS_REFRESH_TOKEN") or core.PICUS_API_TOKEN
                                    or "").strip()
        if not token:
            token = simpledialog.askstring(
                "Picus API Token", "Picus panelinde 'Generate Token' ile üretilen\n"
                "API token'ı yapıştırın:", show="•", parent=self.root) or ""
            token = token.strip()
            if token.lower().startswith("bearer "):
                token = token[7:].strip()
            if not token:
                self._say("Token girilmedi. Pencereyi kapatıp tekrar açın.")
                self.combo.set("Bağlantı yok")
                return
        base = (os.getenv("PICUS_BASE_URL") or core.PICUS_API_URL
                or load_settings().get("api_url") or "").strip()
        if not base or ask_url:
            base = (simpledialog.askstring(
                "Picus API Adresi", "Picus API adresini girin\n(örnek: https://api....):",
                initialvalue=base, parent=self.root) or "").strip().rstrip("/")
            if not base:
                self._say("API adresi girilmedi. Pencereyi kapatıp tekrar açın.")
                self.combo.set("Bağlantı yok")
                return
            save_settings({**load_settings(), "api_url": base})
        self._token = token
        self._say(f"Picus API'ye bağlanılıyor ({base})...")
        self.bar.config(mode="indeterminate")
        self.bar.start(12)
        self._bg(self._load, base, token)

    def _load(self, base, token):
        c = PicusClient(base, token, max_rps=MAX_RPS)
        c.authenticate()
        sims = core.list_simulations(c)
        sims.sort(key=lambda s: s.get("updated_at") or 0, reverse=True)
        devices, dev_err = self._fetch_devices(c)
        return c, sims, devices, dev_err

    @staticmethod
    def _fetch_devices(c, tries=2):
        """Cihaz listesi; alinamazsa ([], hata metni). Rapor imzasiz devam eder."""
        err = ""
        for n in range(tries):
            try:
                return core.list_devices(c), ""
            except Exception as e:
                err = str(e)
                if n + 1 < tries:
                    time.sleep(3)
        return [], err

    def _load_ok(self, val):
        self.bar.stop()
        self.bar.config(mode="determinate", value=0)
        self.client, self.sims, self.devices, self.dev_err = val
        ids = {i for i, _ in self.devices}
        self.dev_sel &= ids
        self.dev_btn.config(state="normal" if self.devices else "disabled")
        self._dev_label()
        if not self.sims:
            self.combo.set("Bu hesapta simülasyon yok")
            self._say("")
            return
        self.combo.config(state="readonly", values=[
            f'{s.get("simulation_name", "")}   ({STATUS_TR.get(s.get("status"), s.get("status", ""))})'
            for s in self.sims])
        self.combo.set("Simülasyon seçin")
        msg = f"{len(self.sims)} simülasyon bulundu."
        if self.dev_err:
            msg += ("\nUyarı: güvenlik cihazı listesi alınamadı; rapor çıkarılırken "
                    "tekrar denenecek.")
        elif not self.devices:
            msg += "\nUyarı: hesapta güvenlik cihazı (vendor) tanımlı görünmüyor."
        self._say(msg)

    def _load_err(self, e):
        self.bar.stop()
        self.bar.config(mode="determinate", value=0)
        self.combo.set("Bağlantı yok")
        if isinstance(e, PicusError) and e.status in (401, 403, 422):
            messagebox.showerror("Picus", "Token geçersiz ya da süresi dolmuş.\n"
                                          "Yeni token girmeniz istenecek.")
            return self.connect(ask=True)
        self._say("")
        if is_ssl_error(e):
            if messagebox.askretrycancel("Picus", f"{SSL_HELP}\n\nSertifikayı ekledikten sonra "
                                                  f"Yeniden Dene'ye basın.\n\n{e}"):
                self.connect(reuse=True)
            return
        if messagebox.askretrycancel("Picus", f"Picus API'ye bağlanılamadı:\n{e}\n\n"
                                              "API adresini kontrol edip tekrar deneyin."):
            self.connect(ask_url=True)

    # --------------------------------------------------------------- rapor
    def export(self):
        sim = self.sims[self.combo.current()]
        name = sim.get("simulation_name") or str(sim["simulation_id"])
        mods = set(self.mods.get(sim["simulation_id"], {}))
        if (self.devices and not self.dev_sel and len(self.devices) > 3
                and mods & set(core.SIG_MODULE_IDS)):
            ans = messagebox.askyesnocancel(
                "Picus", f"Güvenlik cihazı seçilmedi: {len(self.devices)} vendor'un hepsinin "
                         f"imzaları sorgulanacak.\n\nPicus imza servisi cihaz başına 5 dakikada "
                         f"~100 sorguya izin verdiği için, imzası çok olan vendor varsa ilk "
                         f"seferde 10-15 dakika sürebilir (simülasyon seçildiğinde arka planda "
                         f"başladı). Sonuçlar 7 gün saklanır; sonraki raporlar hızlı çıkar."
                         f"\n\nEvet: tüm vendor'larla devam et\n"
                         f"Hayır: önce ortamdaki cihazları seç", parent=self.root)
            if ans is None:
                return
            if ans is False:
                return self.pick_devices()
        safe = re.sub(r'[\\/:*?"<>|]+', "_", name).strip()[:80]
        out = filedialog.asksaveasfilename(
            parent=self.root, title="Raporu kaydet", defaultextension=".xlsx",
            initialdir=HERE, initialfile=f"Picus_{safe}.xlsx",
            filetypes=[("Excel", "*.xlsx")])
        if not out:
            return
        self.busy = True
        self.cancel_ev = threading.Event()
        self.btn.config(text="İptal", command=self.cancel, state="normal")
        self.combo.config(state="disabled")
        self.dev_btn.config(state="disabled")
        self.bar.config(value=0)
        self._say(f"{name}: run bilgisi alınıyor...")
        self.pre_lbl.config(text="")
        self._bg(self._export, sim, out, self._stop_preload())

    def cancel(self):
        if self.busy and not self.cancel_ev.is_set():
            self.cancel_ev.set()
            self.btn.config(state="disabled")
            self._say("İptal ediliyor (devam eden istek bitince duracak)...")

    def _check_cancel(self):
        if self.cancel_ev.is_set():
            raise core.Cancelled()

    _power_req = None

    @classmethod
    def _keep_awake(cls, on):
        """Uzun rapor sirasinda Windows'un bosta uykuya (Modern Standby dahil) gecmesini
        engeller; kapak kapatma / elle uyku engellenmez. Bitince eski haline doner.
        PowerSetRequest(ExecutionRequired) Modern Standby'da da calisir;
        SetThreadExecutionState eski sistemler icin."""
        if sys.platform != "win32":
            return
        try:
            import ctypes
            from ctypes import wintypes
            k32 = ctypes.windll.kernel32
            ES_CONTINUOUS, ES_SYSTEM_REQUIRED = 0x80000000, 0x00000001
            k32.SetThreadExecutionState(ES_CONTINUOUS | (ES_SYSTEM_REQUIRED if on else 0))

            class REASON(ctypes.Structure):
                _fields_ = [("Version", wintypes.ULONG), ("Flags", wintypes.DWORD),
                            ("Reason", wintypes.LPWSTR)]
            SYSTEM, EXECUTION = 1, 3
            k32.PowerCreateRequest.restype = wintypes.HANDLE
            if on and cls._power_req is None:
                ctx = REASON(0, 1, "Picus raporu hazırlanıyor")   # SIMPLE_STRING
                h = k32.PowerCreateRequest(ctypes.byref(ctx))
                if h and h != wintypes.HANDLE(-1).value:
                    for t in (SYSTEM, EXECUTION):
                        k32.PowerSetRequest(wintypes.HANDLE(h), t)
                    cls._power_req = h
            elif not on and cls._power_req is not None:
                h = wintypes.HANDLE(cls._power_req)
                for t in (SYSTEM, EXECUTION):
                    k32.PowerClearRequest(h, t)
                k32.CloseHandle(h)
                cls._power_req = None
        except Exception:
            pass

    def _export(self, sim, out, pre_thread=None):
        self._keep_awake(True)
        try:
            if pre_thread is not None:
                pre_thread.join(timeout=60)            # devam eden istegi bitirip durur
            return self._export_inner(sim, out)
        finally:
            self._keep_awake(False)

    def _export_inner(self, sim, out):
        sid = sim["simulation_id"]
        sim_detail = self.client.get(f"/v1/simulations/{sid}")
        run = core.pick_run(sim_detail)
        if not run:
            raise RuntimeError("Bu simülasyonun henüz çalıştırılmış bir run'ı yok.")
        t0 = time.time()

        def prog(i, n, label):
            self._check_cancel()
            eta = (time.time() - t0) / i * (n - i)
            self.q.put(("progress", self._progress,
                        (i, n, f'Run {run["id"]}: aksiyon {i}/{n}  ·  kalan ~{int(eta)} sn\n'
                               f'{label}')))

        ready = self.pre_rows.get((sid, run["id"]))   # on yuklemede alindiysa tekrar cekilmez
        if ready is not None:
            rows, hashes, errors, detail, unknown_prev = copy.deepcopy(ready)
        else:
            rows, hashes, errors, detail, unknown_prev = core.rows_from_api(
                self.client, sid, run["id"], progress=prog, cancel=self.cancel_ev)
            if run.get("status") == "COMPLETED":
                self.pre_rows = {(sid, run["id"]): copy.deepcopy(
                    (rows, hashes, errors, detail, unknown_prev))}
        if not rows:
            raise RuntimeError("Run'da aksiyon bulunamadı.")
        started = core.fmt_utc(run.get("started_at"))
        notes = []
        if errors:
            notes.append(("Uyarı", f"{len(errors)} aksiyonun detayı API'den alınamadı "
                                   f"(Aksiyonlar sayfasında işaretli)."))
        if unknown_prev:
            notes.append(("Uyarı", "Tanınmayan sonuç değerleri 'Çalışmadı' sayıldı: " +
                          ", ".join(f"{k} ({v})" for k, v in unknown_prev.items())))
        meta = {"run": f'Simulation {sid} / Run {run["id"]}  ({started} UTC)',
                "agent": (detail.get("agent") or {}).get("name", ""),
                "source": f'Picus API - {detail.get("simulation_name", "")}',
                "notes": notes}

        # onceki tamamlanan run ile karsilastirma (yalniz sonuc listesi; hizli)
        compare, prev = None, core.previous_run(sim_detail, run)
        if prev:
            self._check_cancel()
            self.q.put(("progress", self._progress,
                        (0, 1, f'Önceki run ({prev["id"]}) ile karşılaştırılıyor...')))
            try:
                compare = (core.light_results(self.client, sid, prev["id"]),
                           f'Run {prev["id"]}  ({core.fmt_utc(prev.get("started_at"))} UTC)')
            except core.Cancelled:
                raise
            except Exception as e:
                notes.append(("Uyarı", f"Önceki run ile karşılaştırılamadı: {e}"))
        sigs, devs, sig_blocked, sig_err, sig_note, sig_info = {}, [], False, [], "", {}
        need_sigs = any(core.is_sig_module(r) for r in rows)
        if need_sigs and not self.devices:
            # acilista alinamadiysa (gecici hata / bot korumasi) bir kez daha denenir
            self.q.put(("progress", self._progress, (0, 1, "Güvenlik cihazı listesi alınıyor...")))
            self.devices, self.dev_err = self._fetch_devices(self.client)
            if self.dev_err:
                sig_note = ("Güvenlik cihazı listesi Picus'tan alınamadı → imza bilgisi yok. "
                            "Birkaç dakika sonra raporu tekrar çıkartın.")
            elif not self.devices:
                sig_note = "Hesapta güvenlik cihazı (vendor) tanımlı değil → imza bilgisi yok."
        if self.devices and need_sigs:
            devs = [d for d in self.devices if d[0] in self.dev_sel] or list(self.devices)
            t1, sig_info = time.time(), {}

            def tbar():
                """Cubuk sureye gore: sinir beklemesinde de ilerler, %90'da takilmaz."""
                el, left = time.time() - t1, sig_info.get("eta_s")
                if left is None:
                    return None
                return int(1000 * el / max(1.0, el + left)), 1000, core.fmt_duration(left)

            def sprog(i, n, label):
                self._check_cancel()
                b = tbar()
                v, m, left = b if b else (i, n, core.fmt_duration(
                    (time.time() - t1) / i * (n - i)))
                self.q.put(("progress", self._progress,
                            (v, m, f"Vendor imzaları sorgulanıyor {i}/{n}  ·  kalan {left}\n"
                                   f"{label}")))

            def sstatus(text):
                self._check_cancel()
                b = tbar()
                if b:
                    self.q.put(("progress", self._progress, (b[0], b[1], text)))
                else:
                    self.q.put(("progress", self._progress_text, (text,)))

            sigs, sig_err = core.fetch_signatures(self.client, rows, devs, progress=sprog,
                                                  cache_path=SIG_CACHE, status=sstatus,
                                                  info=sig_info)
            sig_blocked = sig_info.get("gave_up", False)
        self._check_cancel()
        self.q.put(("progress", self._progress, (1, 1, "Excel yazılıyor...")))
        stats = core.generate_report(rows, hashes, meta, out, sigs=sigs, devices=devs,
                                     devices_selected=bool(self.dev_sel & {d[0] for d in devs}),
                                     sig_note=sig_note, compare=compare)
        stats["sig_blocked"] = sig_blocked
        stats["sig_info"] = sig_info
        stats["sig_errors"] = len(sig_err)
        stats["dev_err"] = self.dev_err if need_sigs else ""
        stats["no_devices"] = need_sigs and not self.devices
        stats["unknown_prev"] = unknown_prev
        dev_err = self.dev_err if need_sigs else ""
        if dev_err or sig_err or errors or unknown_prev:
            write_error_log(dev_err, sig_err, errors, unknown_prev)
        else:
            try:                                       # eski kayit yaniltmasin
                os.remove(ERROR_LOG)
            except OSError:
                pass
        return out, stats, errors

    def _progress(self, i, n, text):
        if not self.busy or self.cancel_ev.is_set():
            return
        self.bar.config(maximum=n, value=i)
        self._say(text)

    def _progress_text(self, text):
        if self.busy and not self.cancel_ev.is_set():
            self._say(text)

    def _export_ok(self, val):
        out, s, errors = val
        self._done()
        self._say(f"Hazır: {os.path.basename(out)}")
        msg = (f"Rapor oluşturuldu.\n\n"
               f"Aksiyon:  Not Blocked {s['act_nb']}  ·  Blocked {s['act_b']}\n"
               f"Endpoint process (Execution Details):  {s['proc']}  "
               f"(Not Blocked {s['proc_nb']}, Blocked {s['proc_b']})\n"
               f"Zararlı dosya:  {s['files']}  (Not Blocked {s['file_nb']}, "
               f"hash'li {s['hashed']}, masquerade {s['masq']})\n")
        for x in s.get("pages") or []:
            if x["title"] == "Karşılaştırma":
                msg += (f"Önceki run'a göre:  yeni Not Blocked {x['nb']}, "
                        f"kapanan {x['closed']}\n")
                continue
            msg += f"{x['title']}:  {x['n']} aksiyon, Not Blocked {x['nb']}"
            if "nosig" in x:
                msg += (f"  (imza yok → vendor case {x['nosig']}, imza var ama engellenmedi "
                        f"{x['sig_nb']})")
            msg += "\n"
        if s.get("unknown_prev"):
            msg += ("\nUyarı: Picus'tan tanınmayan sonuç değerleri geldi, 'Çalışmadı' sayıldı: "
                    + ", ".join(s["unknown_prev"]) + f"\n(ayrıntı: {os.path.basename(ERROR_LOG)})\n")
        if s.get("dev_err"):
            msg += ("\nUyarı: Güvenlik cihazı listesi Picus'tan alınamadı; vendor imzaları "
                    "rapora eklenmedi.\nBirkaç dakika sonra tekrar deneyin. Ayrıntı: "
                    f"{os.path.basename(ERROR_LOG)}\n")
        elif s.get("no_devices"):
            msg += "\nUyarı: Hesapta güvenlik cihazı (vendor) tanımlı değil; imza bilgisi yok.\n"
        si = s.get("sig_info") or {}
        if si.get("requests"):
            msg += (f"\nVendor imzaları: {si['requests']} sorgu, ~{max(1, si.get('seconds', 0) // 60)} dk"
                    + (f" (önbellekten {si['cached']})" if si.get("cached") else "") + "\n")
        if si.get("blocks") and not s.get("sig_blocked"):
            msg += (f"Not: Picus imza servisi {si['blocks']} kez yoğun istek koruması uyguladı; "
                    f"beklenip tüm imzalar alındı.\n")
        if s.get("sig_blocked"):
            msg += ("\nUyarı: Picus imza servisinin koruması kalkmadı; şu cihazların kalan "
                    "imzaları alınamadı: " + ", ".join(si.get("gave_up_devices") or []) + ".\n"
                    "Alınanlar kaydedildi. Birkaç dakika sonra raporu tekrar çıkarttığınızda "
                    "yalnızca eksikler sorulur.\n")
        elif s.get("sig_errors"):
            msg += (f"\nUyarı: {s['sig_errors']} imza sorgusu hata verdi "
                    f"(ayrıntı: {os.path.basename(ERROR_LOG)}).\n")
        if errors:
            msg += f"\n{len(errors)} aksiyonun detayı API'den alınamadı.\n"
        if core.EXCEL_PASSWORD:
            msg += (f"\nExcel parolası:  {core.EXCEL_PASSWORD}\n"
                    f"(Dosya şifreli.)\n")
        if messagebox.askyesno("Picus", msg + "\nDosya açılsın mı?"):
            try:
                os.startfile(out)
            except AttributeError:
                import subprocess
                subprocess.Popen(["open" if sys.platform == "darwin" else "xdg-open", out])

    def _export_err(self, e):
        self._done()
        self._say("")
        if isinstance(e, core.Cancelled):
            self._say("İptal edildi.")
            return
        if isinstance(e, PermissionError):
            e = f"{e}\n\nDosya Excel'de açık olabilir; kapatıp tekrar deneyin."
        elif is_ssl_error(e):
            e = f"{SSL_HELP}\n\n{e}"
        messagebox.showerror("Picus", f"Rapor oluşturulamadı:\n{e}")

    def _done(self):
        self.busy = False
        self.btn.config(text="Dökümanı Çıkart", command=self.export)
        self.combo.config(state="readonly")
        self.dev_btn.config(state="normal" if self.devices else "disabled")
        self.bar.config(value=0)
        self._refresh_button()


def run_gui():
    if sys.platform == "win32":
        try:                                           # yuksek DPI'da net gorunum
            import ctypes
            ctypes.windll.shcore.SetProcessDpiAwareness(1)
        except Exception:
            pass
    root = tk.Tk()
    App(root)
    root.mainloop()


if __name__ == "__main__":
    run_gui()
