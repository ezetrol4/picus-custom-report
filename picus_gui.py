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

import json
import os
import queue
import re
import sys
import threading
import time
import tkinter as tk
from tkinter import filedialog, messagebox, simpledialog, ttk

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import picus_edr_ioc as core                                   # noqa: E402
from picus_payload_export import PicusClient, PicusError, load_env  # noqa: E402

NAVY, GREY, BG = "#1F3864", "#6B7280", "#FFFFFF"
STATUS_TR = {"COMPLETED": "Tamamlandı", "RUNNING": "Çalışıyor", "STOPPED": "Durduruldu",
             "NOT STARTED": "Başlamadı", "SCHEDULED": "Zamanlandı",
             "WAITING FOR THE FIRST RUN": "İlk run bekleniyor"}
MAX_RPS = 5.0
SETTINGS = os.path.join(HERE, "picus_ayarlar.json")          # secili cihazlar
SIG_CACHE = os.path.join(HERE, "picus_imza_onbellek.json")    # imza onbellegi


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
        self.dev_sel = set(load_settings().get("devices") or [])
        self.mods = {}                                     # sim_id -> {modul id: ad}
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
        if sid in self.mods:
            return self._show_devices(self._needs_devices(sid))
        self._say("Simülasyonun modülleri kontrol ediliyor...")
        self._bg(self._mods, sid)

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
        return bool(self.devices) and bool(set(self.mods.get(sid, {})) & set(core.SIG_MODULE_IDS))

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
    def connect(self, ask=False, ask_url=False):
        load_env()
        if ask_url and getattr(self, "_token", ""):
            token = self._token                        # yalniz adres yeniden soruluyor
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
        try:
            devices = core.list_devices(c)
        except Exception:
            devices = []                               # imzalar olmadan devam edilir
        return c, sims, devices

    def _load_ok(self, val):
        self.bar.stop()
        self.bar.config(mode="determinate", value=0)
        self.client, self.sims, self.devices = val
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
        self._say(f"{len(self.sims)} simülasyon bulundu.")

    def _load_err(self, e):
        self.bar.stop()
        self.bar.config(mode="determinate", value=0)
        self.combo.set("Bağlantı yok")
        if isinstance(e, PicusError) and e.status in (401, 403, 422):
            messagebox.showerror("Picus", "Token geçersiz ya da süresi dolmuş.\n"
                                          "Yeni token girmeniz istenecek.")
            return self.connect(ask=True)
        self._say("")
        if messagebox.askretrycancel("Picus", f"Picus API'ye bağlanılamadı:\n{e}\n\n"
                                              "API adresini kontrol edip tekrar deneyin."):
            self.connect(ask_url=True)

    # --------------------------------------------------------------- rapor
    def export(self):
        sim = self.sims[self.combo.current()]
        name = sim.get("simulation_name") or str(sim["simulation_id"])
        safe = re.sub(r'[\\/:*?"<>|]+', "_", name).strip()[:80]
        out = filedialog.asksaveasfilename(
            parent=self.root, title="Raporu kaydet", defaultextension=".xlsx",
            initialdir=HERE, initialfile=f"Picus_{safe}.xlsx",
            filetypes=[("Excel", "*.xlsx")])
        if not out:
            return
        self.busy = True
        self._refresh_button()
        self.combo.config(state="disabled")
        self.dev_btn.config(state="disabled")
        self.bar.config(value=0)
        self._say(f"{name}: run bilgisi alınıyor...")
        self._bg(self._export, sim, out)

    def _export(self, sim, out):
        sid = sim["simulation_id"]
        run = core.pick_run(self.client.get(f"/v1/simulations/{sid}"))
        if not run:
            raise RuntimeError("Bu simülasyonun henüz çalıştırılmış bir run'ı yok.")
        t0 = time.time()

        def prog(i, n, label):
            eta = (time.time() - t0) / i * (n - i)
            self.q.put(("progress", self._progress,
                        (i, n, f'Run {run["id"]}: aksiyon {i}/{n}  ·  kalan ~{int(eta)} sn\n'
                               f'{label}')))

        rows, hashes, errors, detail = core.rows_from_api(self.client, sid, run["id"],
                                                         progress=prog)
        if not rows:
            raise RuntimeError("Run'da aksiyon bulunamadı.")
        started = core.fmt_utc(run.get("started_at"))
        meta = {"run": f'Simulation {sid} / Run {run["id"]}  ({started} UTC)',
                "agent": (detail.get("agent") or {}).get("name", ""),
                "source": f'Picus API - {detail.get("simulation_name", "")}'}
        sigs, devs, sig_blocked = {}, [], False
        if self.devices and any(core.is_sig_module(r) for r in rows):
            devs = [d for d in self.devices if d[0] in self.dev_sel] or list(self.devices)
            t1 = time.time()

            def sprog(i, n, label):
                eta = (time.time() - t1) / i * (n - i)
                self.q.put(("progress", self._progress,
                            (i, n, f"Vendor imzaları sorgulanıyor {i}/{n}  ·  kalan ~{int(eta)} sn\n"
                                   f"{label}")))
            sigs, sig_err = core.fetch_signatures(self.client, rows, devs, progress=sprog,
                                                  cache_path=SIG_CACHE)
            sig_blocked = core.sig_blocked(sig_err)
        stats = core.generate_report(rows, hashes, meta, out, sigs=sigs, devices=devs,
                                     devices_selected=bool(self.dev_sel))
        stats["sig_blocked"] = sig_blocked
        return out, stats, errors

    def _progress(self, i, n, text):
        self.bar.config(maximum=n, value=i)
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
            msg += f"{x['title']}:  {x['n']} aksiyon, Not Blocked {x['nb']}"
            if "nosig" in x:
                msg += (f"  (imza yok → vendor case {x['nosig']}, imza var ama engellenmedi "
                        f"{x['sig_nb']})")
            msg += "\n"
        if s.get("sig_blocked"):
            msg += ("\nUyarı: Picus imza servisi istekleri geçici olarak engelledi.\n"
                    "İmza kolonlarında 'Sorgulanamadı' yazanlar için birkaç dakika sonra raporu "
                    "tekrar çıkartın.\n")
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
        if isinstance(e, PermissionError):
            e = f"{e}\n\nDosya Excel'de açık olabilir; kapatıp tekrar deneyin."
        messagebox.showerror("Picus", f"Rapor oluşturulamadı:\n{e}")

    def _done(self):
        self.busy = False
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
