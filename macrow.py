#!/usr/bin/env python3
import os
import re
import csv
import html
import sys
import shutil
import threading
from collections import defaultdict
from datetime import datetime
import tkinter as tk
from tkinter import ttk, filedialog, messagebox

from netmiko import ConnectHandler
from netmiko.exceptions import NetmikoAuthenticationException, NetmikoTimeoutException
from mac_vendor_lookup import MacLookup, BaseMacLookup, VendorNotFoundError

__version__ = "1.0.0"


def resource_path(relative_path):
    """Chemin valide en script normal ET dans l'exe PyInstaller."""
    base = getattr(sys, "_MEIPASS", os.path.abspath(os.path.dirname(__file__)))
    return os.path.join(base, relative_path)


def default_output_dir():
    """Dossier de sortie par défaut.
    Script Python : dossier courant. Exécutable : Documents\\MACRow
    (le dossier de l'exe peut être en lecture seule, ex. Program Files)."""
    if not getattr(sys, "frozen", False):
        return "."
    docs = os.path.join(os.path.expanduser("~"), "Documents")
    try:
        import ctypes
        buf = ctypes.create_unicode_buffer(260)
        # CSIDL_PERSONAL = 5 (suit les redirections OneDrive / profil)
        if ctypes.windll.shell32.SHGetFolderPathW(None, 5, None, 0, buf) == 0 and buf.value:
            docs = buf.value
    except Exception:
        pass
    return os.path.join(docs, "MACRow")


PLATFORMS = {
    "aruba_osswitch": "show mac-address",
    "hp_procurve": "show mac-address",
    "aruba_aoscx": "show mac-address-table",
    "cisco_ios": "show mac address-table",
}

# (clé, libellé de la case à cocher, libellé court dans les rapports)
OPTIONAL_FIELDS = [
    ("vendor", "Constructeur (Vendor)", "Constructeur"),
    ("vlan", "VLAN", "VLAN"),
    ("type", "Type d'entrée (dynamic / static)", "Type"),
    ("oui", "OUI (préfixe constructeur)", "OUI"),
    ("addr_kind", "Nature (locale / universelle, unicast / multicast)", "Nature"),
]

# Interfaces non physiques : SVI VLAN, CPU / routeur interne, loopback, tunnel, mgmt
NON_PHYSICAL_RE = re.compile(
    r"^(vlan|vl\d|svi|cpu|router|loopback|lo\d|tunnel|tu\d|mgmt|null)", re.I
)
# Agrégats (interfaces logiques) : exclus par défaut, activables dans l'interface
LAG_RE = re.compile(
    r"^(trk|po\d|port-channel|lag|bridge-aggregation|bagg|eth-trunk)", re.I
)

MAC_RE = re.compile(
    r"^(?:[0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}$"
    r"|^[0-9a-fA-F]{6}-[0-9a-fA-F]{6}$"
    r"|^(?:[0-9a-fA-F]{4}\.){2}[0-9a-fA-F]{4}$"
)

def setup_vendor_db():
    """Exe PyInstaller : la base OUI embarquée est copiée dans %LOCALAPPDATA%\\MACRow
    (dossier inscriptible, conservé entre deux lancements) et devient le cache
    utilisé par mac_vendor_lookup. La mise à jour en ligne y écrit aussi."""
    if not getattr(sys, "frozen", False):
        return
    try:
        base = os.environ.get("LOCALAPPDATA") or os.path.expanduser("~")
        folder = os.path.join(base, "MACRow")
        os.makedirs(folder, exist_ok=True)
        target = os.path.join(folder, "mac-vendors.txt")
        bundled = resource_path("mac-vendors.txt")
        if os.path.exists(bundled) and (not os.path.exists(target)
                                        or os.path.getsize(target) == 0):
            shutil.copyfile(bundled, target)
        BaseMacLookup.cache_path = target
    except Exception:
        pass  # on garde le comportement par défaut de la bibliothèque


# Initialisation du système de lookup MAC
setup_vendor_db()
mac_lookup = MacLookup()


def get_vendor(mac: str) -> str:
    """Retourne le constructeur de la MAC ou 'Inconnu'."""
    try:
        return mac_lookup.lookup(mac)
    except Exception:
        return "Inconnu"


def normalize_mac(mac: str) -> str:
    raw = re.sub(r"[^0-9a-fA-F]", "", mac).lower()
    return ":".join(raw[i:i + 2] for i in range(0, 12, 2))


def is_physical_port(port: str, include_lag: bool = False) -> bool:
    """True si le port est une interface physique (ni VLAN/SVI, ni interne, ni LAG par défaut)."""
    if NON_PHYSICAL_RE.match(port):
        return False
    if not include_lag and LAG_RE.match(port):
        return False
    return True


def mac_details(mac: str):
    """Retourne (OUI, nature de l'adresse) à partir d'une MAC normalisée."""
    first = int(mac[:2], 16)
    scope = "Locale (randomisée)" if first & 0x02 else "Universelle (OUI)"
    cast = "multicast" if first & 0x01 else "unicast"
    return mac[:8].upper(), f"{scope}, {cast}"


def parse_mac_table(device_type: str, output: str, with_vendor: bool = True,
                    include_lag: bool = False):
    entries = []
    for line in output.splitlines():
        tok = line.split()
        if len(tok) < 3:
            continue
        try:
            if device_type in ("aruba_osswitch", "hp_procurve"):
                mac, port, vlan = tok[0], tok[1], tok[2]
                etype = "dynamic"
            elif device_type == "aruba_aoscx":
                mac, vlan, etype, port = tok[0], tok[1], tok[2], tok[3]
            else:
                vlan, mac, etype, port = tok[0], tok[1], tok[2], tok[-1]
        except IndexError:
            continue
        if not MAC_RE.match(mac):
            continue
        # On ne garde que les ports physiques (pas les interfaces VLAN)
        if not is_physical_port(port, include_lag):
            continue
        norm_mac = normalize_mac(mac)
        oui, addr_kind = mac_details(norm_mac)
        entries.append({
            "mac": norm_mac,
            "port": port,
            "vlan": vlan,
            "type": etype,
            "vendor": get_vendor(norm_mac) if with_vendor else "",
            "oui": oui,
            "addr_kind": addr_kind,
        })
    return entries


def collect(host, args_type, args_user, password, args_port, args_secret,
            with_vendor=True, include_lag=False):
    params = {
        "device_type": args_type,
        "host": host,
        "username": args_user,
        "password": password,
        "port": args_port,
        "timeout": 30,
    }
    if args_secret:
        params["secret"] = password
    with ConnectHandler(**params) as conn:
        if args_secret:
            conn.enable()
        if args_type in ("aruba_osswitch", "hp_procurve"):
            conn.send_command_timing("terminal length 1000")
        out = conn.send_command(PLATFORMS[args_type], read_timeout=60)
        hostname = conn.base_prompt
    return hostname, parse_mac_table(args_type, out, with_vendor, include_lag)


def group_by_port(entries):
    ports = defaultdict(list)
    for e in entries:
        ports[e["port"]].append(e)

    def sort_key(p):
        return [int(x) if x.isdigit() else x for x in re.split(r"(\d+)", p)]

    return {p: ports[p] for p in sorted(ports, key=sort_key)}


def write_csv(path, rows, fields):
    fieldnames = ["switch", "ip", "port", "mac"] + list(fields)
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=fieldnames, delimiter=";", extrasaction="ignore")
        w.writeheader()
        w.writerows(rows)


def write_html(path, results, threshold, fields):
    labels = {k: short for k, _, short in OPTIONAL_FIELDS}
    detail_head = ", ".join(["MAC"] + [labels[k] for k in fields])
    parts = [
        "<!doctype html><html lang='fr'><head><meta charset='utf-8'>",
        "<title>MACRow</title><style>",
        "body{font-family:sans-serif;margin:2rem;color:#14233A}h1,h2{color:#0B1F3A}"
        "table{border-collapse:collapse;margin-bottom:2rem;width:100%}"
        "th,td{border:1px solid #D5E1EF;padding:6px 10px;text-align:left}"
        "th{background:#DCE9F7;color:#0B1F3A}.warn{background:#fff3cd}",
        "</style></head><body>",
        f"<h1>MACRow - Rapport des adresses MAC par ports</h1><p>Généré le {datetime.now():%d/%m/%Y %H:%M}</p>",
    ]
    for host, hostname, ports in results:
        total = sum(len(v) for v in ports.values())
        parts.append(f"<h2>{html.escape(hostname)} ({html.escape(host)}) - {total} MAC / {len(ports)} ports</h2>")
        parts.append(f"<table><tr><th>Port</th><th>Nb MAC</th><th>Détail ({html.escape(detail_head)})</th></tr>")
        for port, items in ports.items():
            cls = " class='warn'" if len(items) >= threshold else ""
            lines = []
            for i in items:
                extras = " | ".join(
                    f"{labels[k]} : {html.escape(str(i[k]))}" for k in fields
                )
                lines.append(f"<b>{i['mac']}</b>" + (f" - <i>{extras}</i>" if extras else ""))
            macs = "<br>".join(lines)
            parts.append(f"<tr{cls}><td>{html.escape(port)}</td><td>{len(items)}</td><td>{macs}</td></tr>")
        parts.append("</table>")
    parts.append("</body></html>")
    with open(path, "w", encoding="utf-8") as f:
        f.write("\n".join(parts))


# ---------------------------------------------------------------------------
#  THÈME  (palette « network blue »)
# ---------------------------------------------------------------------------
class Theme:
    PRIMARY = "#1B6FC2"        # network blue
    PRIMARY_HOVER = "#3585D6"  # survol
    PRIMARY_PRESSED = "#10508F"  # appui / ombre
    HEADER_BG = "#0B1F3A"      # bleu marine profond
    HEADER_SUB = "#A9C4E4"     # bleu pastel grisé
    BG = "#F2F6FB"             # fond bleu très clair
    CARD = "#FFFFFF"
    BORDER = "#D5E1EF"
    TEXT = "#14233A"
    MUTED = "#5E7089"
    DISABLED = "#B5C6DA"
    LOG_BG = "#0E1A2B"
    LOG_FG = "#D9E5F4"
    OK = "#6FD6A5"             # vert menthe doux
    ERR = "#FF9A9A"            # corail clair (erreurs : garde une teinte d'alerte)
    WARN = "#F5C26B"           # ambre
    INFO = "#5CC8F0"           # cyan réseau
    READY = "#3FB984"          # voyant « Prêt »

    FONT = ("Segoe UI", 10)
    FONT_BOLD = ("Segoe UI", 10, "bold")
    FONT_TITLE = ("Segoe UI", 18, "bold")
    FONT_SUB = ("Segoe UI", 9)
    FONT_CARD = ("Segoe UI", 11, "bold")
    FONT_MONO = ("Consolas", 10)


def apply_style(root):
    T = Theme
    style = ttk.Style(root)
    style.theme_use("clam")

    root.configure(bg=T.BG)
    style.configure(".", font=T.FONT, background=T.BG, foreground=T.TEXT)

    # Cartes
    style.configure("Card.TFrame", background=T.CARD, bordercolor=T.BORDER,
                    lightcolor=T.BORDER, darkcolor=T.BORDER, relief="solid", borderwidth=1)
    style.configure("CardInner.TFrame", background=T.CARD)
    style.configure("CardTitle.TLabel", background=T.CARD, foreground=T.TEXT, font=T.FONT_CARD)
    style.configure("Card.TLabel", background=T.CARD, foreground=T.TEXT)
    style.configure("Muted.TLabel", background=T.CARD, foreground=T.MUTED, font=T.FONT_SUB)
    style.configure("Accent.TSeparator", background=T.PRIMARY)
    style.configure("Card.TSeparator", background=T.BORDER)

    # Champs de saisie
    style.configure("TEntry", fieldbackground="#FFFFFF", foreground=T.TEXT,
                    bordercolor=T.BORDER, lightcolor=T.BORDER, darkcolor=T.BORDER,
                    padding=6, insertcolor=T.TEXT)
    style.map("TEntry",
              bordercolor=[("focus", T.PRIMARY)],
              lightcolor=[("focus", T.PRIMARY)],
              darkcolor=[("focus", T.PRIMARY)])

    style.configure("TCombobox", fieldbackground="#FFFFFF", background="#FFFFFF",
                    foreground=T.TEXT, bordercolor=T.BORDER, lightcolor=T.BORDER,
                    darkcolor=T.BORDER, arrowcolor=T.MUTED, padding=6)
    style.map("TCombobox",
              bordercolor=[("focus", T.PRIMARY)],
              fieldbackground=[("readonly", "#FFFFFF")],
              foreground=[("readonly", T.TEXT)],
              arrowcolor=[("hover", T.PRIMARY)])
    root.option_add("*TCombobox*Listbox.background", "#FFFFFF")
    root.option_add("*TCombobox*Listbox.foreground", T.TEXT)
    root.option_add("*TCombobox*Listbox.selectBackground", T.PRIMARY)
    root.option_add("*TCombobox*Listbox.selectForeground", "#FFFFFF")
    root.option_add("*TCombobox*Listbox.font", T.FONT)

    # Cases à cocher
    style.configure("Card.TCheckbutton", background=T.CARD, foreground=T.TEXT, focuscolor=T.CARD)
    style.map("Card.TCheckbutton",
              background=[("active", T.CARD)],
              indicatorcolor=[("selected", T.PRIMARY), ("!selected", "#FFFFFF")],
              indicatorbackground=[("selected", T.PRIMARY), ("!selected", "#FFFFFF")])

    # Grosses cases à cocher (zone de clic agrandie)
    style.configure("Big.TCheckbutton", background=T.CARD, foreground=T.TEXT,
                    focuscolor=T.CARD, font=("Segoe UI", 11),
                    indicatorsize=22, indicatormargin=(2, 2, 10, 2), padding=(4, 8))
    style.map("Big.TCheckbutton",
              background=[("active", "#EEF4FB")],
              indicatorcolor=[("selected", T.PRIMARY), ("!selected", "#FFFFFF")],
              indicatorbackground=[("selected", T.PRIMARY), ("!selected", "#FFFFFF")])

    # Bouton principal (network blue)
    style.configure("Primary.TButton", background=T.PRIMARY, foreground="#FFFFFF",
                    font=T.FONT_BOLD, borderwidth=0, focusthickness=0, focuscolor=T.PRIMARY,
                    padding=(22, 10))
    style.map("Primary.TButton",
              background=[("disabled", T.DISABLED), ("pressed", T.PRIMARY_PRESSED),
                          ("active", T.PRIMARY_HOVER)],
              foreground=[("disabled", "#FFFFFF")])

    # Bouton secondaire (contour)
    style.configure("Secondary.TButton", background="#FFFFFF", foreground=T.TEXT,
                    font=T.FONT, bordercolor=T.BORDER, lightcolor="#FFFFFF",
                    darkcolor="#FFFFFF", focusthickness=0, focuscolor="#FFFFFF",
                    padding=(14, 6))
    style.map("Secondary.TButton",
              background=[("pressed", "#DCE9F7"), ("active", "#EEF4FB")],
              bordercolor=[("active", T.PRIMARY)],
              foreground=[("active", T.PRIMARY_PRESSED)])

    # Barre de progression
    style.configure("Aruba.Horizontal.TProgressbar", troughcolor="#DCE6F2",
                    background=T.PRIMARY, bordercolor="#DCE6F2",
                    lightcolor=T.PRIMARY, darkcolor=T.PRIMARY, thickness=6)

    # Scrollbar
    style.configure("Vertical.TScrollbar", background="#2A4163", troughcolor=T.LOG_BG,
                    bordercolor=T.LOG_BG, arrowcolor=T.LOG_FG, lightcolor="#2A4163",
                    darkcolor="#2A4163")
    style.map("Vertical.TScrollbar", background=[("active", "#38557F")])

    # Scrollbar de la fenêtre principale (claire)
    style.configure("Main.Vertical.TScrollbar", background="#B5C6DA", troughcolor=T.BG,
                    bordercolor=T.BG, arrowcolor=T.TEXT, lightcolor="#B5C6DA",
                    darkcolor="#B5C6DA")
    style.map("Main.Vertical.TScrollbar", background=[("active", T.PRIMARY)])

    # Barre d'état
    style.configure("Status.TLabel", background=T.BG, foreground=T.MUTED, font=T.FONT_SUB)


class App:
    def __init__(self, root):
        self.root = root
        self.root.title(f"MACRow {__version__} - Rapport MAC Switch & Vendors")
        height = min(960, max(600, self.root.winfo_screenheight() - 100))
        self.root.geometry(f"820x{height}")
        self.root.minsize(760, 480)

        apply_style(self.root)

        # Icône de la fenêtre (compatible script et exe PyInstaller)
        try:
            self.root.iconbitmap(resource_path("logo.ico"))
        except Exception:
            pass  # Ignore si l'icône n'est pas trouvée

        self.hosts_var = tk.StringVar()
        self.user_var = tk.StringVar()
        self.pass_var = tk.StringVar()
        self.type_var = tk.StringVar(value="aruba_osswitch")
        self.port_var = tk.StringVar(value="22")
        self.outdir_var = tk.StringVar(value=default_output_dir())
        self.secret_var = tk.BooleanVar(value=False)
        self.threshold_var = tk.StringVar(value="10")
        self.show_pass_var = tk.BooleanVar(value=False)
        self.status_var = tk.StringVar(value="Prêt")
        self.field_vars = {k: tk.BooleanVar(value=True) for k, _, _ in OPTIONAL_FIELDS}
        self.all_var = tk.BooleanVar(value=True)
        self.lag_var = tk.BooleanVar(value=False)

        self.create_widgets()

    # ------------------------------------------------------------------ UI
    def _card(self, parent, title, subtitle=None):
        """Crée une carte blanche avec titre et renvoie le conteneur interne."""
        card = ttk.Frame(parent, style="Card.TFrame")
        card.pack(fill="x", padx=20, pady=(0, 14))
        head = ttk.Frame(card, style="CardInner.TFrame")
        head.pack(fill="x", padx=18, pady=(14, 0))
        ttk.Label(head, text=title, style="CardTitle.TLabel").pack(side="left")
        if subtitle:
            ttk.Label(head, text=subtitle, style="Muted.TLabel").pack(side="left", padx=(10, 0), pady=(2, 0))
        ttk.Separator(card, style="Card.TSeparator").pack(fill="x", padx=18, pady=(10, 4))
        body = ttk.Frame(card, style="CardInner.TFrame")
        body.pack(fill="x", padx=18, pady=(4, 16))
        return body

    def _build_header(self):
        T = Theme
        header = tk.Frame(self.root, bg=T.HEADER_BG)
        header.pack(fill="x")

        inner = tk.Frame(header, bg=T.HEADER_BG)
        inner.pack(fill="x", padx=24, pady=(18, 16))

        # Pastille bleue façon logo
        badge = tk.Canvas(inner, width=64, height=44, bg=T.HEADER_BG, highlightthickness=0)
        badge.create_rectangle(0, 0, 64, 44, fill=T.PRIMARY, outline="")
        badge.create_text(32, 22, text="><)))>", fill="#FFFFFF", font=("Consolas", 12, "bold"))
        badge.pack(side="left", padx=(0, 14))

        txt = tk.Frame(inner, bg=T.HEADER_BG)
        txt.pack(side="left")
        tk.Label(txt, text="MACRow", bg=T.HEADER_BG, fg="#FFFFFF",
                 font=T.FONT_TITLE).pack(anchor="w")
        tk.Label(txt, text=f"by FRANGOULAKIS Dimitri - Release {__version__}",
                 bg=T.HEADER_BG, fg=T.HEADER_SUB, font=T.FONT_SUB).pack(anchor="w")

        # Liseré bleu sous l'en-tête
        tk.Frame(self.root, bg=T.PRIMARY, height=3).pack(fill="x")

    def create_widgets(self):
        T = Theme
        self._build_header()

        # Zone défilante : canvas + scrollbar, le contenu vit dans un cadre interne
        container = tk.Frame(self.root, bg=T.BG)
        container.pack(fill="both", expand=True, pady=(16, 0))
        self._scroll_container = container
        self._canvas = tk.Canvas(container, bg=T.BG, highlightthickness=0,
                                 borderwidth=0, yscrollincrement=20)
        vsb = ttk.Scrollbar(container, orient="vertical", style="Main.Vertical.TScrollbar",
                            command=self._canvas.yview)
        self._canvas.configure(yscrollcommand=vsb.set)
        vsb.pack(side="right", fill="y")
        self._canvas.pack(side="left", fill="both", expand=True)

        content = tk.Frame(self._canvas, bg=T.BG)
        win = self._canvas.create_window((0, 0), window=content, anchor="nw")
        content.bind("<Configure>",
                     lambda e: self._canvas.configure(scrollregion=self._canvas.bbox("all")))
        self._canvas.bind("<Configure>",
                          lambda e: self._canvas.itemconfigure(win, width=e.width))

        # ---- Carte : Équipements
        body = self._card(content, "Équipements", "Plusieurs IP séparées par un espace")
        body.columnconfigure(1, weight=1)
        ttk.Label(body, text="IP des switchs", style="Card.TLabel").grid(row=0, column=0, sticky="w", pady=6, padx=(0, 16))
        ttk.Entry(body, textvariable=self.hosts_var).grid(row=0, column=1, columnspan=3, sticky="ew", pady=6)

        ttk.Label(body, text="Type de matériel", style="Card.TLabel").grid(row=1, column=0, sticky="w", pady=6, padx=(0, 16))
        ttk.Combobox(body, textvariable=self.type_var, values=list(PLATFORMS.keys()),
                     state="readonly", width=24).grid(row=1, column=1, sticky="w", pady=6)

        ttk.Label(body, text="Port SSH", style="Card.TLabel").grid(row=1, column=2, sticky="e", pady=6, padx=(16, 10))
        ttk.Entry(body, textvariable=self.port_var, width=8).grid(row=1, column=3, sticky="w", pady=6)

        # ---- Carte : Authentification
        body = self._card(content, "Authentification SSH")
        body.columnconfigure(1, weight=1)
        ttk.Label(body, text="Utilisateur", style="Card.TLabel").grid(row=0, column=0, sticky="w", pady=6, padx=(0, 16))
        ttk.Entry(body, textvariable=self.user_var).grid(row=0, column=1, sticky="ew", pady=6)

        ttk.Label(body, text="Mot de passe", style="Card.TLabel").grid(row=1, column=0, sticky="w", pady=6, padx=(0, 16))
        self.pass_entry = ttk.Entry(body, textvariable=self.pass_var, show="•")
        self.pass_entry.grid(row=1, column=1, sticky="ew", pady=6)
        ttk.Checkbutton(body, text="Afficher", variable=self.show_pass_var, style="Card.TCheckbutton",
                        command=self.toggle_password).grid(row=1, column=2, padx=(12, 0))

        ttk.Checkbutton(body, text="Mode Enable (Cisco / Secret)", variable=self.secret_var,
                        style="Card.TCheckbutton").grid(row=2, column=1, sticky="w", pady=(6, 0))

        # ---- Carte : Rapport
        body = self._card(content, "Paramètres du rapport")
        body.columnconfigure(1, weight=1)
        ttk.Label(body, text="Seuil uplink (nb MAC)", style="Card.TLabel").grid(row=0, column=0, sticky="w", pady=6, padx=(0, 16))
        ttk.Entry(body, textvariable=self.threshold_var, width=8).grid(row=0, column=1, sticky="w", pady=6)
        ttk.Label(body, text="Les ports au-dessus du seuil sont surlignés dans le rapport HTML",
                  style="Muted.TLabel").grid(row=0, column=1, sticky="e")

        ttk.Label(body, text="Dossier de sortie", style="Card.TLabel").grid(row=1, column=0, sticky="w", pady=6, padx=(0, 16))
        out = ttk.Frame(body, style="CardInner.TFrame")
        out.grid(row=1, column=1, sticky="ew", pady=6)
        out.columnconfigure(0, weight=1)
        ttk.Entry(out, textvariable=self.outdir_var).grid(row=0, column=0, sticky="ew")
        ttk.Button(out, text="Parcourir…", style="Secondary.TButton",
                   command=self.browse_dir).grid(row=0, column=1, padx=(8, 0))

        ttk.Label(body, text="Interfaces scannées", style="Card.TLabel").grid(row=2, column=0, sticky="w", pady=6, padx=(0, 16))
        ttk.Checkbutton(body, text="Inclure aussi les agrégats (LAG / Trk / Port-channel)",
                        variable=self.lag_var, style="Card.TCheckbutton").grid(row=2, column=1, sticky="w", pady=6)
        ttk.Label(body, text="Ports physiques uniquement par défaut (interfaces VLAN exclues)",
                  style="Muted.TLabel").grid(row=3, column=1, sticky="w")

        # ---- Carte : Informations MAC
        body = self._card(content, "Informations sur les adresses MAC", "MAC et port toujours inclus")
        body.columnconfigure(0, weight=1)
        body.columnconfigure(1, weight=1)
        ttk.Checkbutton(body, text="Tout sélectionner", variable=self.all_var,
                        style="Big.TCheckbutton", command=self.toggle_all_fields
                        ).grid(row=0, column=0, columnspan=2, sticky="ew", pady=(0, 6))
        for i, (key, label, _short) in enumerate(OPTIONAL_FIELDS):
            ttk.Checkbutton(body, text=label, variable=self.field_vars[key],
                            style="Big.TCheckbutton", command=self.sync_all_var
                            ).grid(row=1 + i // 2, column=i % 2, sticky="ew", padx=(0, 12), pady=4)

        # ---- Action
        action = tk.Frame(content, bg=T.BG)
        action.pack(fill="x", padx=20, pady=(0, 10))
        self.run_btn = ttk.Button(action, text="Générer les rapports", style="Primary.TButton",
                                  command=self.start_thread)
        self.run_btn.pack(side="left")
        self.progress = ttk.Progressbar(action, mode="indeterminate", style="Aruba.Horizontal.TProgressbar")
        self.progress.pack(side="left", fill="x", expand=True, padx=(16, 0))

        # ---- Journal
        log_card = ttk.Frame(content, style="Card.TFrame")
        log_card.pack(fill="both", expand=True, padx=20, pady=(0, 8))
        head = ttk.Frame(log_card, style="CardInner.TFrame")
        head.pack(fill="x", padx=18, pady=(12, 0))
        ttk.Label(head, text="Journaux d'exécution", style="CardTitle.TLabel").pack(side="left")
        ttk.Button(head, text="Effacer", style="Secondary.TButton",
                   command=lambda: self.log_text.delete("1.0", "end")).pack(side="right")
        ttk.Separator(log_card, style="Card.TSeparator").pack(fill="x", padx=18, pady=(10, 8))

        wrap = tk.Frame(log_card, bg=T.LOG_BG)
        wrap.pack(fill="both", expand=True, padx=18, pady=(0, 16))
        self.log_text = tk.Text(wrap, wrap="word", height=8, bg=T.LOG_BG, fg=T.LOG_FG,
                                insertbackground="white", font=T.FONT_MONO, relief="flat",
                                borderwidth=0, padx=12, pady=10, selectbackground="#2C4A72")
        sb = ttk.Scrollbar(wrap, orient="vertical", command=self.log_text.yview)
        self.log_text.configure(yscrollcommand=sb.set)
        sb.pack(side="right", fill="y")
        self.log_text.pack(side="left", fill="both", expand=True)

        self.log_text.tag_configure("ok", foreground=T.OK)
        self.log_text.tag_configure("err", foreground=T.ERR)
        self.log_text.tag_configure("warn", foreground=T.WARN)
        self.log_text.tag_configure("info", foreground=T.INFO, font=("Consolas", 10, "bold"))

        # ---- Barre d'état
        status = tk.Frame(self.root, bg=T.BG)
        status.pack(fill="x", padx=20, pady=(0, 8), side="bottom", before=self._scroll_container)
        self.status_dot = tk.Canvas(status, width=10, height=10, bg=T.BG, highlightthickness=0)
        self.status_dot.pack(side="left", padx=(0, 6))
        self._dot = self.status_dot.create_oval(1, 1, 9, 9, fill=T.PRIMARY, outline="")
        ttk.Label(status, textvariable=self.status_var, style="Status.TLabel").pack(side="left")

        # Molette de la souris (Windows / macOS / Linux)
        self.root.bind_all("<MouseWheel>", self._on_mousewheel)
        self.root.bind_all("<Button-4>", self._on_mousewheel)
        self.root.bind_all("<Button-5>", self._on_mousewheel)

    # ------------------------------------------------------------- actions
    def toggle_password(self):
        self.pass_entry.configure(show="" if self.show_pass_var.get() else "•")

    def _on_mousewheel(self, event):
        try:
            widget = self.root.winfo_containing(event.x_root, event.y_root)
        except (KeyError, tk.TclError):
            widget = None
        if widget is self.log_text:      # le journal gère son propre défilement
            return
        if self._canvas.yview() == (0.0, 1.0):   # rien à faire défiler
            return
        if event.num == 4:
            step = -1
        elif event.num == 5:
            step = 1
        else:
            step = -1 if event.delta > 0 else 1
        self._canvas.yview_scroll(step * 3, "units")

    def toggle_all_fields(self):
        state = self.all_var.get()
        for var in self.field_vars.values():
            var.set(state)

    def sync_all_var(self):
        self.all_var.set(all(v.get() for v in self.field_vars.values()))

    def browse_dir(self):
        d = filedialog.askdirectory()
        if d:
            self.outdir_var.set(d)

    def _set_status(self, text, color=None):
        self.status_var.set(text)
        self.status_dot.itemconfigure(self._dot, fill=color or Theme.PRIMARY)

    def log(self, msg):
        """Thread-safe : peut être appelé depuis le thread de collecte."""
        def _write():
            stripped = msg.strip()
            if stripped.startswith("[!]"):
                tag = "err"
            elif stripped.startswith("->") or stripped.startswith("Rapports générés"):
                tag = "ok"
            elif stripped.startswith("---"):
                tag = "info"
            elif stripped.startswith("Utilisation"):
                tag = "warn"
            else:
                tag = None
            self.log_text.insert("end", msg + "\n", tag if tag else ())
            self.log_text.see("end")
        self.root.after(0, _write)

    def _ui(self, func, *args, **kwargs):
        """Exécute une action Tk (messagebox, etc.) depuis le thread principal."""
        self.root.after(0, lambda: func(*args, **kwargs))

    def start_thread(self):
        self.run_btn.state(["disabled"])
        self.progress.start(12)
        self._set_status("Collecte en cours…", Theme.WARN)
        threading.Thread(target=self._worker, daemon=True).start()

    def _worker(self):
        try:
            self.run_process()
        finally:
            def _done():
                self.progress.stop()
                self.run_btn.state(["!disabled"])
                if self.status_var.get().startswith("Collecte"):
                    self._set_status("Prêt")
            self.root.after(0, _done)

    # ------------------------------------------------------------ traitement
    def run_process(self):
        hosts = self.hosts_var.get().strip().split()
        user = self.user_var.get().strip()
        password = self.pass_var.get()
        dev_type = self.type_var.get()
        try:
            port = int(self.port_var.get().strip())
            threshold = int(self.threshold_var.get().strip())
        except ValueError:
            self._ui(messagebox.showerror, "Erreur", "Le port et le seuil doivent être des nombres entiers.")
            self.root.after(0, lambda: self._set_status("Paramètres invalides", Theme.ERR))
            return

        outdir = self.outdir_var.get().strip()
        secret = self.secret_var.get()
        fields = [k for k, _, _ in OPTIONAL_FIELDS if self.field_vars[k].get()]
        with_vendor = "vendor" in fields
        include_lag = self.lag_var.get()

        if not hosts:
            self._ui(messagebox.showerror, "Erreur", "Veuillez renseigner au moins une adresse IP.")
            self.root.after(0, lambda: self._set_status("Paramètres invalides", Theme.ERR))
            return
        if not user:
            self._ui(messagebox.showerror, "Erreur", "Veuillez renseigner un utilisateur.")
            self.root.after(0, lambda: self._set_status("Paramètres invalides", Theme.ERR))
            return

        if with_vendor:
            self.log("\n--- Mise à jour de la base MAC Vendor ---")
            try:
                mac_lookup.update_vendors()
                self.log("Base MAC locale mise à jour.")
            except Exception:
                self.log("Utilisation de la base MAC locale existante.")
        else:
            self.log("\n--- Recherche du constructeur désactivée ---")

        self.log("\n--- Début de la collecte ---")
        os.makedirs(outdir, exist_ok=True)

        results, csv_rows = [], []
        for host in hosts:
            self.log(f"Connexion à {host}...")
            try:
                hostname, entries = collect(host, dev_type, user, password, port, secret,
                                            with_vendor, include_lag)
            except NetmikoAuthenticationException:
                self.log(f"[!] {host} : échec d'authentification")
                continue
            except NetmikoTimeoutException:
                self.log(f"[!] {host} : délai dépassé / injoignable")
                continue
            except Exception as exc:
                self.log(f"[!] {host} : erreur ({exc})")
                continue

            ports = group_by_port(entries)
            results.append((host, hostname, ports))
            total = sum(len(v) for v in ports.values())
            self.log(f"-> Succès : {hostname} ({total} MAC trouvées sur {len(ports)} ports)")

            for port_name, items in ports.items():
                for e in items:
                    csv_rows.append({
                        "switch": hostname, "ip": host, "port": port_name, **e
                    })

        if not results:
            self.log("[!] Aucune donnée collectée.")
            self._ui(messagebox.showwarning, "Attention", "Aucune donnée n'a pu être collectée.")
            self.root.after(0, lambda: self._set_status("Aucune donnée collectée", Theme.ERR))
            return

        stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        csv_path = os.path.join(outdir, f"macrow_{stamp}.csv")
        html_path = os.path.join(outdir, f"macrow_{stamp}.html")

        write_csv(csv_path, csv_rows, fields)
        write_html(html_path, results, threshold, fields)

        self.log(f"\nRapports générés avec succès :\n  - {csv_path}\n  - {html_path}")
        self.root.after(0, lambda: self._set_status(f"Terminé · {len(results)} switch(s) traité(s)"))
        self._ui(messagebox.showinfo, "Terminé", "Les rapports MACRow ont été générés !")


def enable_dpi_awareness():
    """Évite une interface floue sur les écrans à mise à l'échelle > 100 %."""
    if sys.platform == "win32":
        try:
            import ctypes
            ctypes.windll.shcore.SetProcessDpiAwareness(1)
        except Exception:
            pass


if __name__ == "__main__":
    if "--version" in sys.argv:
        print(__version__)
        sys.exit(0)
    enable_dpi_awareness()
    root = tk.Tk()
    app = App(root)
    root.mainloop()
