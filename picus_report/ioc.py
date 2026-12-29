"""Komutlardan ve API yanıtlarından dosya adı / hash çıkarma."""
import collections
import re

FILE_TYPES = {
    "Çalıştırılabilir": "exe dll sys scr cpl ocx bin com drv",
    "Script": "ps1 psm1 psd1 bat cmd vbs vbe js jse hta sct wsf wsh py reg inf au3",
    "Doküman / Arşiv / Kısayol": "doc docm docx xls xlsm xlsx zip 7z rar iso img cab lnk jar "
                                 "msi vhd vhdx gz bz2 zst",
    "Artefakt (not / çıktı / dump)": "txt csv xml json dmp kirbi dat tmp ini pfx key log",
}
EXT_TYPE = {ext: t for t, exts in FILE_TYPES.items() for ext in exts.split()}
TYPE_ORDER = {t: i for i, t in enumerate(FILE_TYPES)}

# Windows ile gelen dosyalar: EDR'da bloklanırsa sistem çalışmaz, listeye alınmaz.
BUILTIN = set("""
cmd.exe powershell.exe pwsh.exe reg.exe regedit.exe notepad.exe net.exe net1.exe
winver.exe rundll32.exe schtasks.exe calc.exe win32calc.exe calculator.exe
calculatorapp.exe mspaint.exe tasklist.exe taskkill.exe cscript.exe wscript.exe
vssadmin.exe sc.exe mshta.exe ipconfig.exe wevtutil.exe certutil.exe systeminfo.exe
wmic.exe msbuild.exe nltest.exe wbadmin.exe narrator.exe stordiag.exe regsvr32.exe
netstat.exe netsh.exe curl.exe bitsadmin.exe nslookup.exe svchost.exe taskmgr.exe
dism.exe getmac.exe whoami.exe expand.exe msinfo32.exe dialer.exe explorer.exe
fsutil.exe lsass.exe wermgr.exe wsmprovhost.exe control.exe deviceeject.exe
wmpnetwk.exe wmpshare.exe hostname.exe quser.exe query.exe qwinsta.exe arp.exe
route.exe ping.exe tracert.exe findstr.exe find.exe more.com attrib.exe icacls.exe
takeown.exe bcdedit.exe wusa.exe msiexec.exe installutil.exe regasm.exe regsvcs.exe
csc.exe jsc.exe vbc.exe odbcconf.exe forfiles.exe pcalua.exe conhost.exe dllhost.exe
mmc.exe eventvwr.exe fodhelper.exe computerdefaults.exe sdclt.exe slui.exe
cmstp.exe at.exe timeout.exe xcopy.exe robocopy.exe makecab.exe extrac32.exe
esentutl.exe ntdsutil.exe diskshadow.exe vds.exe winrm.cmd winrs.exe mstsc.exe
klist.exe setspn.exe dsquery.exe gpresult.exe gpupdate.exe auditpol.exe
cipher.exe compact.exe sort.exe chcp.com mode.com tar.exe ftp.exe tftp.exe
comsvcs.dll scrobj.dll url.dll advpack.dll ieadvpack.dll shell32.dll zipfldr.dll
pcwutl.dll setupapi.dll syssetup.dll mshtml.dll ieframe.dll shdocvw.dll
kernel32.dll ntdll.dll user32.dll advapi32.dll userenv.dll winbio.dll dbghelp.dll
dbgcore.dll version.dll wininet.dll sspicli.dll secur32.dll amsi.dll
""".split())
# Yerleşik adlı dosya bu klasörlerdeyse masquerade sayılır.
SUSPICIOUS_DIR = re.compile(
    r"\\temp\\|%te?mp%|\\appdata\\|%appdata%|%localappdata%|\\programdata\\|%programdata%|"
    r"%allusersprofile%|\\users\\public\\|%public%|\\prefetch\\|\\downloads\\|\\desktop\\|^\.\\",
    re.I)

LINK_RE = re.compile(r"/simulation/(\d+)/(?:overview/)?run/(\d+)/threat/(\d+)/display/(\d+)"
                     r"/action/(\d+)/node/(\d+)/tab/")
TOKEN_RE = re.compile(r"""[\s'"`;,|<>()=]+""")
PROCESS_RE = re.compile(r"Process \d+:\s*")
HASHES = ("sha256", "sha1", "md5")
RESULT_RANK = {"Not Blocked": 0, "Blocked": 1, "Not Tested": 2, "N/A": 3}


def base_name(path):
    return re.split(r"[\\/]", path or "")[-1]


def extract_files(command):
    """Komuttaki (yol, dosya adı) çiftleri."""
    out = []
    for token in TOKEN_RE.split(command or ""):
        token = token.strip().rstrip(".")
        name = base_name(token)
        stem, _, ext = name.rpartition(".")
        if stem and len(name) >= 5 and not re.search(r"[*:]", name) and ext.lower() in EXT_TYPE:
            out.append((token, name))
    return out


def split_processes(payload):
    return [p.strip() for p in PROCESS_RE.split(payload or "") if p.strip()]


def find_hashes(node):
    """JSON içindeki hash taşıyan objeler: [{name, sha256, sha1, md5}]."""
    out = []
    if isinstance(node, dict):
        hashes = {}
        for k, v in node.items():
            kind = k.lower().replace("_", "")
            if kind in HASHES and isinstance(v, str) and v.strip():
                hashes[kind] = v
        if hashes:
            names = (node.get(k) for k in ("file_name", "filename", "fileName", "name"))
            out.append({"name": next((n for n in names if n and isinstance(n, str)), ""), **hashes})
        node = list(node.values())
    if isinstance(node, list):
        for v in node:
            out += find_hashes(v)
    return out


def file_records(rows):
    """Rapordaki Zararlılar sayfası: dosya başına bir kayıt."""
    files = {}

    def slot(name, r):
        f = files.setdefault(name, {
            "paths": {}, "threats": {}, "actions": {}, "mitre": {}, "results": collections.Counter(),
            "command": "", "rank": 9, "link": "", "masquerade": False, **{h: set() for h in HASHES}})
        f["threats"][f'{r["threatId"]} - {r["threatName"]}'] = None
        f["actions"][f'{r["actionId"]} - {r["actionName"]}'] = None
        f["link"] = f["link"] or r["actionPayloadOutputTabLink"]
        return f

    for r in rows:
        result = r["actionPreventionResult"] or "N/A"
        rank, seen = RESULT_RANK.get(result, 8), set()
        for command in split_processes(r["actionPayload"]):
            for path, name in extract_files(command):
                key = name.lower()
                builtin = key in BUILTIN
                if builtin and not SUSPICIOUS_DIR.search(path.replace("/", "\\")):
                    continue
                f = slot(key, r)
                f["masquerade"] |= builtin
                if path != name:
                    f["paths"][path] = None
                if r.get("actionMitreTechnique"):
                    f["mitre"][r["actionMitreTechnique"]] = None
                if key not in seen:
                    seen.add(key)
                    f["results"][result] += 1
                if rank < f["rank"]:       # örnek komut en kritik sonuçtan
                    f["command"], f["rank"] = command, rank
                    f["link"] = r["actionPayloadOutputTabLink"]
        for h in r.get("_hashes") or []:
            f = slot(base_name(h["name"]).lower() or f'(isimsiz) action {r["actionId"]}', r)
            for kind in HASHES:
                if h.get(kind):
                    f[kind].add(h[kind].lower())
            if not f["results"]:
                f["results"][result] += 1

    recs = [_file_record(name, f) for name, f in files.items()]
    recs.sort(key=lambda r: (RESULT_RANK.get(r["Sonuç"], 2), not r["Masquerade"],
                             TYPE_ORDER.get(r["Tür"], 9), -r["Not Blocked Aksiyon"],
                             -r["Blocked Aksiyon"], r["Dosya Adı"]))
    return recs


def _file_record(name, f):
    ext = name.rpartition(".")[2] if "." in name else ""
    nb, blocked = f["results"]["Not Blocked"], f["results"]["Blocked"]
    return {
        "Sonuç": "Not Blocked" if nb else "Blocked" if blocked else "Çalışmadı",
        "Dosya Adı": name, "Uzantı": ext, "Tür": EXT_TYPE.get(ext, "Diğer"),
        "Masquerade": "Evet" if f["masquerade"] else "",
        "Not Blocked Aksiyon": nb, "Blocked Aksiyon": blocked,
        "Görülen Yollar": " | ".join(list(f["paths"])[:10]),
        "SHA256": "\n".join(sorted(f["sha256"])), "SHA1": "\n".join(sorted(f["sha1"])),
        "MD5": "\n".join(sorted(f["md5"])),
        "Threat Sayısı": len(f["threats"]), "Threatler": " | ".join(f["threats"]),
        "Aksiyonlar": " | ".join(f["actions"]), "MITRE Teknikleri": " | ".join(f["mitre"]),
        "Örnek Komut": f["command"], "Picus Linki": f["link"],
    }
