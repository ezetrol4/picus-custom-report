"""Rapor ekranı."""
import os
import queue
import re
import threading
import time
import tkinter as tk
from tkinter import filedialog, messagebox, simpledialog, ttk
from types import SimpleNamespace

from . import __version__, api
from .client import SSL_HELP, PicusClient, PicusError, is_ssl_error
from .config import (ERROR_LOG, HERE, SETTINGS, SIG_CACHE, clean_token, env, read_json,
                     write_json)
from .power import keep_awake
from .report import generate_report
from .signatures import fetch_signatures

TITLE, FONT = "Picus Custom Report", ("Segoe UI", 9)
# İznik çinisi renkleri
COBALT, TURQUOISE, CORAL = "#1B3F8B", "#1FA3A8", "#C8412B"
GREEN, AMBER, GREY = "#2F7D5B", "#B45309", "#5B6475"
BG, PALE, LINE = "#FFFFFF", "#F2F6F9", "#CBD5E1"
PATTERN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "nicea.png")
STATUS = {"COMPLETED": "Tamamlandı", "RUNNING": "Çalışıyor", "STOPPED": "Durduruldu",
          "NOT STARTED": "Başlamadı", "SCHEDULED": "Zamanlandı",
          "WAITING FOR THE FIRST RUN": "İlk run bekleniyor"}
MAX_RPS = 5.0
EXPORT = "Rapor Oluştur"


def duration(sec):
    return f"~{max(5, int(sec) // 5 * 5)} sn" if sec < 90 else f"~{round(sec / 60)} dk"


class App:
    def __init__(self, root):
        self.root, self.queue = root, queue.Queue()
        self.client, self.sims, self.busy = None, [], False
        self.devices, self.device_error = [], ""
        self.selected = set(read_json(SETTINGS).get("devices") or [])
        self.modules = {}                  # sim id -> {modül id: ad}
        self.run_cache = {}                # (sim id, run id) -> satırlar
        self.cancel = threading.Event()
        self.preload = None                # (anahtar, durdurma event'i, thread)
        self._build()
        root.after(100, self._poll)
        root.after(150, self.connect)

    def _build(self):
        root = self.root
        root.title(TITLE)
        root.configure(bg=BG)
        scale = root.winfo_fpixels("1i") / 96        # Windows ekran ölçeği
        w, h = int(600 * scale), int(470 * scale)
        root.geometry(f"{w}x{h}+{(root.winfo_screenwidth() - w) // 2}"
                      f"+{(root.winfo_screenheight() - h) // 3}")
        root.minsize(w, h)
        style = ttk.Style(root)
        style.theme_use("clam")
        style.configure(".", background=BG, bordercolor=LINE, lightcolor=BG, darkcolor=BG)
        style.configure("TFrame", background=BG)
        style.configure("TLabel", background=BG, foreground=GREY, font=FONT)
        style.configure("Head.TLabel", foreground=COBALT, font=(*FONT, "bold"))
        style.configure("TCheckbutton", font=FONT)
        style.configure("TCombobox", arrowcolor=COBALT, padding=5)
        style.map("TCombobox", fieldbackground=[("disabled", PALE), ("readonly", "white")],
                  selectbackground=[("readonly", "white")], selectforeground=[("readonly", "black")],
                  bordercolor=[("focus", TURQUOISE)])
        style.configure("TButton", background="white", foreground=COBALT, font=FONT, padding=5)
        style.map("TButton", background=[("active", PALE)], bordercolor=[("active", TURQUOISE)])
        style.configure("TProgressbar", background=TURQUOISE, troughcolor=PALE, thickness=8)

        height = int(84 * scale)
        header = tk.Canvas(root, bg=COBALT, height=height, highlightthickness=0)
        header.pack(fill="x")
        self.pattern = tk.PhotoImage(file=PATTERN, master=root)
        pattern = header.create_image(w, height // 2, image=self.pattern, anchor="e")
        header.bind("<Configure>", lambda e: header.coords(pattern, e.width, height // 2))
        header.create_text(28, height * 0.38, text=TITLE, fill="white", anchor="w",
                           font=("Segoe UI", 15, "bold"))
        header.create_text(29, height * 0.70, text="Simülasyon sonuçlarından Excel raporu",
                           fill="#D5E3F0", anchor="w", font=FONT)

        footer = tk.Frame(root, bg=PALE, padx=28, pady=6)
        footer.pack(side="bottom", fill="x")
        self.connection = tk.Label(footer, bg=PALE, font=FONT)
        self.connection.pack(side="left")
        tk.Label(footer, text=f"Nicea  ·  v{__version__}", bg=PALE, fg=COBALT, font=FONT).pack(
            side="right")

        box = ttk.Frame(root, padding=(28, 20))
        box.pack(fill="both", expand=True)
        ttk.Label(box, text="Simülasyon", style="Head.TLabel").pack(anchor="w")
        self.combo = ttk.Combobox(box, state="disabled", font=("Segoe UI", 10))
        self.combo.pack(fill="x", pady=(4, 14), ipady=3)
        self.combo.bind("<<ComboboxSelected>>", lambda e: self._on_select())

        self.device_frame = ttk.Frame(box)
        ttk.Label(self.device_frame, text="Güvenlik cihazları", style="Head.TLabel").pack(anchor="w")
        self.device_btn = ttk.Button(self.device_frame, command=self.pick_devices)
        self.device_btn.pack(fill="x", pady=(4, 14), ipady=2)

        self.button = tk.Button(box, relief="flat", fg=BG, disabledforeground=GREY,
                                activebackground=TURQUOISE, activeforeground=BG, cursor="hand2",
                                font=("Segoe UI", 10, "bold"), pady=7, borderwidth=0)
        self.button.pack(fill="x")
        self._set_button(EXPORT, self.export, False)
        self.bar = ttk.Progressbar(box)
        self.bar.pack(fill="x", pady=(18, 8))
        self.status = ttk.Label(box, wraplength=w - 60)
        self.status.pack(anchor="w")
        self.preload_label = ttk.Label(box, font=("Segoe UI", 8), wraplength=w - 60)
        self.preload_label.pack(anchor="w", pady=(4, 0))

    def _set_button(self, text, command, enabled):
        self.button.config(text=text, command=command, bg=COBALT if enabled else LINE,
                           state="normal" if enabled else "disabled")

    def _set_connection(self, text, color):
        self.connection.config(text=f"● {text}", fg=color)

    # Arka plan işleri sonucu kuyruğa bırakır; ekranı yalnızca _poll günceller.
    def _bg(self, work, done, failed):
        def run():
            try:
                result, handler = work(), done
            except Exception as e:
                result, handler = e, failed
            self.queue.put((handler, result))
        thread = threading.Thread(target=run, daemon=True)
        thread.start()
        return thread

    def _poll(self):
        try:
            while True:
                handler, args = self.queue.get_nowait()
                handler(args)
        except queue.Empty:
            pass
        finally:
            self.root.after(100, self._poll)

    def _say(self, text):
        self.status.config(text=text)

    # Bağlantı
    def connect(self, new_token=False, new_url=False):
        settings = read_json(SETTINGS)
        token = "" if new_token else getattr(self, "token", "") or clean_token(
            env("PICUS_REFRESH_TOKEN"))
        if not token:
            token = clean_token(simpledialog.askstring(
                "Picus API Token", "Picus panelinde 'Generate Token' ile üretilen token:",
                show="•", parent=self.root))
        base = env("PICUS_BASE_URL") or settings.get("api_url") or ""
        if token and (not base or new_url):
            base = (simpledialog.askstring("Picus API Adresi", "Picus API adresi:",
                                           initialvalue=base, parent=self.root) or "").strip()
            if base:
                write_json(SETTINGS, {**settings, "api_url": base})
        if not (token and base):
            self._set_connection("Bağlı değil", CORAL)
            self.combo.set("")
            self._say("Token ya da API adresi girilmedi. Pencereyi kapatıp tekrar açın.")
            return
        self.token, self.base = token, base
        self._set_connection("Bağlanıyor", AMBER)
        self.combo.set("Simülasyonlar yükleniyor...")
        self._say("")
        self.bar.config(mode="indeterminate")
        self.bar.start(12)
        self._bg(self._load, self._loaded, self._load_failed)

    def _load(self):
        client = PicusClient(self.base, self.token, max_rps=MAX_RPS)
        client.authenticate()
        sims = api.list_simulations(client)
        sims.sort(key=lambda s: s.get("updated_at") or 0, reverse=True)
        self._load_devices(client)
        return client, sims

    def _load_devices(self, client):
        for attempt in range(2):
            try:
                self.devices, self.device_error = api.list_devices(client), ""
                return
            except Exception as e:
                self.device_error = str(e)
                time.sleep(0 if attempt else 3)

    def _stop_bar(self):
        self.bar.stop()
        self.bar.config(mode="determinate", value=0)

    def _loaded(self, result):
        self._stop_bar()
        self._set_connection("Bağlı", GREEN)
        self.client, self.sims = result
        self._device_label()
        if not self.sims:
            self.combo.set("Bu hesapta simülasyon yok")
            return self._say("")
        self.combo.config(state="readonly", values=[
            f'{s.get("simulation_name", "")}   ({STATUS.get(s.get("status"), s.get("status", ""))})'
            for s in self.sims])
        self.combo.set("Simülasyon seçin")
        warning = ("\nUyarı: güvenlik cihazı listesi alınamadı, rapor sırasında tekrar denenecek."
                   if self.device_error else "")
        self._say(f"{len(self.sims)} simülasyon bulundu.{warning}")

    def _load_failed(self, e):
        self._stop_bar()
        self._set_connection("Bağlı değil", CORAL)
        self.combo.set("")
        self._say("")
        if isinstance(e, PicusError) and e.status in (401, 403, 422):
            messagebox.showerror("Picus", "Token geçersiz ya da süresi dolmuş.")
            return self.connect(new_token=True)
        ssl_error = is_ssl_error(e)
        text = SSL_HELP if ssl_error else "Picus API'ye bağlanılamadı. API adresini kontrol edin."
        if messagebox.askretrycancel("Picus", f"{text}\n\n{e}"):
            self.connect(new_url=not ssl_error)

    # Simülasyon ve cihaz seçimi
    def _sim_id(self):
        i = self.combo.current()
        return self.sims[i]["simulation_id"] if i >= 0 else None

    def _chosen(self):
        """(sorgulanacak cihazlar, kullanıcı mı seçti)"""
        chosen = [d for d in self.devices if d[0] in self.selected]
        return chosen or list(self.devices), bool(chosen)

    def _on_select(self):
        self._set_button(EXPORT, self.export, True)
        self.device_frame.pack_forget()
        sid = self._sim_id()
        self._start_preload()
        if sid in self.modules:
            return self._show_modules(sid)
        self._say("Simülasyonun modülleri kontrol ediliyor...")

        def done(mods):
            self.modules[sid] = mods
            self._show_modules(sid)
        self._bg(lambda: api.detect_modules(self.client, sid), done,
                 lambda e: None if self.busy else self._say(""))

    def _show_modules(self, sid):
        if self.busy or sid != self._sim_id():
            return
        mods = self.modules[sid]
        names = sorted(api.MODULE_TITLES.get(i, name or str(i)) for i, name in mods.items())
        self._say("Modül: " + (", ".join(names) or "bilinmiyor (tamamlanmış run yok)"))
        if self.devices and (not mods or set(mods) & {0, *api.SIG_MODULES}):
            self.device_frame.pack(before=self.button, fill="x")

    def _device_label(self):
        chosen, by_user = self._chosen()
        text = ", ".join(n for _, n in chosen) if by_user else "Seçilmedi: tüm vendor'lara bakılır"
        self.device_btn.config(text=(text if len(text) < 70 else text[:67] + "...") + "  ▾",
                               state="normal" if self.devices else "disabled")

    def pick_devices(self):
        win = tk.Toplevel(self.root, bg=BG)
        win.title("Güvenlik cihazları")
        win.transient(self.root)
        win.grab_set()
        ttk.Label(win, text="Ortamda kullanılan güvenlik cihazlarını seçin.\n"
                            "Seçilmezse tüm vendor'ların imzalarına bakılır.").pack(
            padx=16, pady=(14, 8), anchor="w")
        checks = {}
        for dev, name in self.devices:
            checks[dev] = tk.BooleanVar(win, value=dev in self.selected)
            ttk.Checkbutton(win, text=name, variable=checks[dev]).pack(padx=22, anchor="w")

        def ok():
            self.selected = {dev for dev, var in checks.items() if var.get()}
            write_json(SETTINGS, {**read_json(SETTINGS), "devices": sorted(self.selected)})
            self._device_label()
            win.destroy()
            self._start_preload()
        ttk.Button(win, text="Tamam", command=ok).pack(pady=14)
        win.geometry(f"+{self.root.winfo_rootx() + 160}+{self.root.winfo_rooty() + 40}")

    # Veri toplama: ön yükleme ve rapor aynı yolu kullanır
    def _collect(self, sid, cancel, say):
        """say(değer, en_çok, metin) ilerlemeyi gösterir."""
        def tick(value, maximum, text):
            if cancel.is_set():
                raise api.Cancelled()
            say(value, maximum, text)

        run, prev = api.last_runs(self.client.get(f"/v1/simulations/{sid}"))
        if not run:
            raise RuntimeError("Bu simülasyonun tamamlanmış bir run'ı yok.")
        key, start = (sid, run["id"]), time.time()
        data = self.run_cache.get(key)
        if data is None:
            data = api.rows_from_api(self.client, *key, progress=lambda i, n, name: tick(
                i, n, f"Aksiyonlar {i}/{n}  ·  kalan "
                      f"{duration((time.time() - start) / i * (n - i))}\n{name}"))
            self.run_cache = {key: data}
        out = SimpleNamespace(run=run, prev=prev, data=data, sigs={}, devices=[], selected=False,
                              sig_errors=[], sig_info={}, note="")
        if not any(api.module_id(r) in api.SIG_MODULES for r in data.rows):
            return out
        if not self.devices:
            tick(0, 1, "Güvenlik cihazı listesi alınıyor...")
            self._load_devices(self.client)
            out.note = ("Güvenlik cihazı listesi Picus'tan alınamadı, raporu tekrar çıkartın."
                        if self.device_error else "Hesapta güvenlik cihazı tanımlı değil.")
        out.devices, out.selected = self._chosen()
        start = time.time()

        def progress(done, total, text, left):
            spent = time.time() - start
            tick(spent, max(1, spent + left),
                 f"Vendor imzaları {done}/{total}  ·  kalan {duration(left)}\n{text}")
        if out.devices:
            out.sigs, out.sig_errors, out.sig_info = fetch_signatures(
                self.client, data.rows, out.devices, SIG_CACHE, progress)
        return out

    def _start_preload(self):
        sid = self._sim_id()
        if self.busy or sid is None:
            return
        key = (sid, [d[0] for d in self._chosen()[0]])
        if self.preload and self.preload[0] == key and self.preload[2].is_alive():
            return
        previous = self._stop_preload()
        stop = threading.Event()

        def show(text):
            if not stop.is_set() and not self.busy:
                self.preload_label.config(text=text)

        def say(value, maximum, text):
            self.queue.put((show, "Arka planda hazırlanıyor: " + text.split("\n")[0]))

        def work():
            if previous:
                previous.join(60)
            return self._collect(sid, stop, say)
        thread = self._bg(work, lambda _: show("Rapor verisi hazır ✓"),
                          lambda e: show("" if isinstance(e, api.Cancelled) else str(e)[:200]))
        self.preload = (key, stop, thread)

    def _stop_preload(self):
        """Thread'i döndürür: yeni iş bitmesini bekler ki aynı cihaza çift istek gitmesin."""
        if not self.preload:
            return None
        _, stop, thread = self.preload
        self.preload = None
        stop.set()
        return thread

    # Rapor
    def export(self):
        sim = self.sims[self.combo.current()]
        sid = sim["simulation_id"]
        name = sim.get("simulation_name") or str(sid)
        needs_sigs = set(self.modules.get(sid, {})) & set(api.SIG_MODULES)
        if needs_sigs and len(self.devices) > 3 and not self._chosen()[1]:
            answer = messagebox.askyesnocancel(
                "Picus", f"Cihaz seçilmedi: {len(self.devices)} vendor'un hepsi sorgulanacak, "
                         "ilk rapor 10-15 dakika sürebilir.\n\n"
                         "Evet: tüm vendor'larla devam et\nHayır: önce cihazları seç")
            if answer is None:
                return
            if not answer:
                return self.pick_devices()
        safe = re.sub(r'[\\/:*?"<>|]+', "_", name).strip()[:80]
        out = filedialog.asksaveasfilename(
            parent=self.root, title="Raporu kaydet", defaultextension=".xlsx", initialdir=HERE,
            initialfile=f"Picus_{safe}.xlsx", filetypes=[("Excel", "*.xlsx")])
        if not out:
            return
        self.busy, self.cancel = True, threading.Event()
        preload = self._stop_preload()
        self._set_button("İptal", self._cancel, True)
        self.combo.config(state="disabled")
        self.device_btn.config(state="disabled")
        self.preload_label.config(text="")
        self._say(f"{name}: run bilgisi alınıyor...")
        self._bg(lambda: self._export(sid, out, preload), self._exported, self._export_failed)

    def _cancel(self):
        self.cancel.set()
        self._set_button("İptal", self._cancel, False)
        self._say("İptal ediliyor (devam eden istek bitince duracak)...")

    def _show_progress(self, args):
        if self.busy and not self.cancel.is_set():
            value, maximum, text = args
            self.bar.config(maximum=maximum, value=value)
            self._say(text)

    def _export(self, sid, out, preload):
        def say(*args):
            self.queue.put((self._show_progress, args))

        with keep_awake():
            if preload:
                preload.join(60)
            c = self._collect(sid, self.cancel, say)
            if not c.data.rows:
                raise RuntimeError("Run'da aksiyon bulunamadı.")
            started = api.fmt_utc(c.run.get("started_at"))
            info = [("Simülasyon / Run", f'{c.data.sim.get("simulation_name", "")}  '
                                         f'({sid} / {c.run["id"]}, {started} UTC)'),
                    ("Agent", api.as_dict(c.data.sim.get("agent")).get("name", ""))]
            warnings, compare = self._warnings(c), None
            if c.prev:
                say(0, 1, "Önceki run ile karşılaştırılıyor...")
                label = f'Run {c.prev["id"]}  ({api.fmt_utc(c.prev.get("started_at"))} UTC)'
                try:
                    compare = api.run_results(self.client, sid, c.prev["id"]), label
                except Exception as e:
                    warnings.append(f"Önceki run ile karşılaştırılamadı: {e}")
            if self.cancel.is_set():
                raise api.Cancelled()
            say(1, 1, "Excel yazılıyor...")
            stats = generate_report(
                c.data.rows, info + [("Uyarı", w) for w in warnings], out, c.sigs, c.devices,
                c.selected, c.note, compare, env("EXCEL_PASSWORD"))
        self._log_errors(c)
        return out, stats, warnings

    @staticmethod
    def _warnings(c):
        out = [c.note] if c.note else []
        if c.data.errors:
            out.append(f"{len(c.data.errors)} aksiyonun detayı alınamadı.")
        if c.data.unknown:
            out.append("Tanınmayan sonuç değerleri 'Çalışmadı' sayıldı: " + ", ".join(c.data.unknown))
        if c.sig_info.get("gave_up"):
            out.append("İmza servisi şu cihazlar için yanıt vermedi, raporu tekrar çıkartınca "
                       "yalnızca eksikler sorulur: " + ", ".join(c.sig_info["gave_up"]))
        elif c.sig_errors:
            out.append(f"{len(c.sig_errors)} imza sorgusu hata verdi.")
        return out

    def _log_errors(self, c):
        log = {"cihaz_listesi_hatasi": self.device_error if c.note else "",
               "imza_hatalari": c.sig_errors[:100], "aksiyon_detay_hatalari": c.data.errors[:100],
               "taninmayan_sonuc_degerleri": c.data.unknown}
        if any(log.values()):
            write_json(ERROR_LOG, {"zaman": time.strftime("%Y-%m-%d %H:%M:%S"), **log})
        elif os.path.exists(ERROR_LOG):
            os.remove(ERROR_LOG)

    def _finish(self, text):
        self.busy = False
        self._set_button(EXPORT, self.export, True)
        self.combo.config(state="readonly")
        self._device_label()
        self.bar.config(value=0)
        self._say(text)

    def _exported(self, result):
        out, st, warnings = result
        self._finish(f"Hazır: {os.path.basename(out)}")
        lines = [f"Aksiyon: Not Blocked {st['actions']['Not Blocked']}, "
                 f"Blocked {st['actions']['Blocked']}",
                 f"Zararlı dosya: {sum(st['files'].values())} (hash'li {st['hashed']}, "
                 f"masquerade {st['masquerade']})"]
        for p in st["pages"]:
            if "closed" in p:
                lines.append(f"Önceki run'a göre: yeni Not Blocked {p['nb']}, "
                             f"kapanan {p['closed']}")
                continue
            line = f"{p['title']}: {p['n']} aksiyon, Not Blocked {p['nb']}"
            if "nosig" in p:
                line += f" (eşleşen imza yok {p['nosig']}, imza öneriliyor {p['sig_nb']})"
            lines.append(line)
        lines += [f"\nUyarı: {w}" for w in warnings]
        if messagebox.askyesno("Picus", "\n".join(lines) + "\n\nDosya açılsın mı?"):
            os.startfile(out)

    def _export_failed(self, e):
        if isinstance(e, api.Cancelled):
            return self._finish("İptal edildi.")
        self._finish("")
        hint = ("Dosya Excel'de açık olabilir.\n\n" if isinstance(e, PermissionError) else
                SSL_HELP + "\n\n" if is_ssl_error(e) else "")
        messagebox.showerror("Picus", f"Rapor oluşturulamadı.\n{hint}{e}")


def run_gui():
    try:
        import ctypes
        ctypes.windll.shcore.SetProcessDpiAwareness(1)
    except (AttributeError, OSError):
        pass
    root = tk.Tk()
    App(root)
    root.mainloop()
