import os
import sys
import json
import math
import queue
import webbrowser
import sqlite3
import threading
import tkinter as tk
from tkinter import ttk, filedialog, messagebox, simpledialog

if getattr(sys, "frozen", False):
    BASE_DIR = os.path.dirname(os.path.abspath(sys.executable))
else:
    BASE_DIR = os.path.dirname(os.path.abspath(__file__))
os.chdir(BASE_DIR)

try:
    import customtkinter as ctk
    HAS_CTK = True
except ImportError:
    ctk = None
    HAS_CTK = False

from db_manager import DatabaseManager
from analyzer import ContentAnalyzer, CATEGORY_PRIORITY
from telegram_scanner import TelegramMonitor, normalize_proxy_line, test_proxy_live
from dossier_exporter import export_employee_dossier_docx
from scanner import (
    load_config,
    is_excel_encrypted,
    run_vk_monitoring,
    quick_single_target_osint,
    save_evidence_bundle,
    export_findings_to_excel,
)


def enable_universal_clipboard(root):
    menu = tk.Menu(
        root, tearoff=0,
        bg="#1F2937", fg="#F9FAFB",
        activebackground="#3B82F6", activeforeground="#FFFFFF",
        bd=0, font=("Segoe UI", 9)
    )
    menu.add_command(label="  Вставить (Ctrl+V)", command=lambda: _do_paste(root.focus_get()))
    menu.add_command(label="  Копировать (Ctrl+C)", command=lambda: _do_copy(root.focus_get()))
    menu.add_command(label="  Вырезать (Ctrl+X)", command=lambda: _do_cut(root.focus_get()))
    menu.add_separator()
    menu.add_command(label="  Выделить всё (Ctrl+A)", command=lambda: _do_select_all(root.focus_get()))

    def _unwrap(widget):
        # CustomTkinter CTkTextbox / CTkEntry wraps internal _textbox / _entry
        if hasattr(widget, "_textbox"):
            return widget._textbox
        if hasattr(widget, "_entry"):
            return widget._entry
        return widget

    def _do_paste(widget):
        w = _unwrap(widget)
        if not w:
            return
        try:
            text = root.clipboard_get()
        except Exception:
            return
        if isinstance(w, tk.Text):
            try:
                w.delete(tk.SEL_FIRST, tk.SEL_LAST)
            except tk.TclError:
                pass
            w.insert(tk.INSERT, text)
        elif isinstance(w, (tk.Entry, ttk.Entry)):
            try:
                w.delete(tk.SEL_FIRST, tk.SEL_LAST)
            except tk.TclError:
                pass
            w.insert(tk.INSERT, text)

    def _do_copy(widget):
        w = _unwrap(widget)
        if not w:
            return
        try:
            sel = w.selection_get()
            root.clipboard_clear()
            root.clipboard_append(sel)
        except Exception:
            pass

    def _do_cut(widget):
        w = _unwrap(widget)
        if not w:
            return
        _do_copy(w)
        try:
            w.delete(tk.SEL_FIRST, tk.SEL_LAST)
        except Exception:
            pass

    def _do_select_all(widget):
        w = _unwrap(widget)
        if isinstance(w, tk.Text):
            w.tag_add(tk.SEL, "1.0", tk.END)
            w.mark_set(tk.INSERT, "1.0")
            w.see(tk.INSERT)
        elif isinstance(w, (tk.Entry, ttk.Entry)):
            w.select_range(0, tk.END)
            w.icursor(tk.END)

    def _on_key_press(event):
        if event.state & 0x4:
            w = _unwrap(event.widget)
            if isinstance(w, (tk.Text, tk.Entry, ttk.Entry)):
                if event.keycode == 86:
                    _do_paste(w)
                    return "break"
                elif event.keycode == 67:
                    _do_copy(w)
                    return "break"
                elif event.keycode == 88:
                    _do_cut(w)
                    return "break"
                elif event.keycode == 65:
                    _do_select_all(w)
                    return "break"

    def _on_right_click(event):
        w = _unwrap(event.widget)
        if isinstance(w, (tk.Text, tk.Entry, ttk.Entry)):
            w.focus_set()
            menu.tk_popup(event.x_root, event.y_root)

    root.bind_all("<KeyPress>", _on_key_press, add="+")
    root.bind_all("<Button-3>", _on_right_click, add="+")


class ModernMonitorApp:
    # Современная палитра (Obsidian Dark + Slate Cards + Electric Blue & Emerald Accents)
    C_BG = "#0B0F19"          # Основной фон окна
    C_SIDEBAR = "#111827"     # Боковая навигация
    C_CARD = "#161F30"        # Карточки и панели
    C_CARD_ALT = "#1E293B"    # Вторичные поверхности / инпуты
    C_BORDER = "#283548"      # Тонкие рамки карточек
    C_TEXT = "#F8FAFC"        # Основной светлый текст
    C_MUTED = "#94A3B8"       # Приглушенный текст
    C_ACCENT = "#3B82F6"      # Основной синий акцент
    C_ACCENT_HOVER = "#2563EB"
    C_CYAN = "#0EA5E9"
    C_CYAN_HOVER = "#0284C7"
    C_GREEN = "#10B981"
    C_GREEN_HOVER = "#059669"
    C_AMBER = "#F59E0B"
    C_AMBER_HOVER = "#D97706"
    C_RED = "#EF4444"
    C_RED_HOVER = "#DC2626"
    C_INDIGO = "#6366F1"
    C_INDIGO_HOVER = "#4F46E5"

    def __init__(self, root):
        self.root = root
        self.root.title("SENTINEL OSINT PRO v27 // Оперативно-аналитическая разведка (VK / Telegram / Граф связей)")
        self.root.geometry("1400x840")
        self.root.minsize(1200, 740)
        self.root.configure(bg=self.C_BG)

        self.config_path = os.path.join(BASE_DIR, "config.json")
        self.config = load_config(self.config_path)

        self.stop_event = threading.Event()
        self.switch_token_event = threading.Event()
        self.reload_tokens_event = threading.Event()
        self.worker_thread = None
        self.log_queue = queue.Queue()

        self.current_page = "findings"
        self.nav_buttons = {}
        self.pages = {}

        enable_universal_clipboard(self.root)
        self._configure_ttk_tables()
        self._build_layout()
        self._load_settings_to_ui()
        self.refresh_all_views()
        self.switch_page("findings")

        self.root.after(150, self._poll_log_queue)

    def _configure_ttk_tables(self):
        style = ttk.Style()
        try:
            style.theme_use("clam")
        except Exception:
            pass

        style.configure(
            "Modern.Treeview",
            background="#111827",
            foreground="#F1F5F9",
            fieldbackground="#111827",
            borderwidth=0,
            rowheight=32,
            font=("Segoe UI", 9)
        )
        style.map(
            "Modern.Treeview",
            background=[("selected", "#2563EB")],
            foreground=[("selected", "#FFFFFF")]
        )
        style.configure(
            "Modern.Treeview.Heading",
            background="#1E293B",
            foreground="#94A3B8",
            relief="flat",
            borderwidth=0,
            font=("Segoe UI", 9, "bold"),
            padding=(8, 8)
        )
        style.map("Modern.Treeview.Heading", background=[("active", "#283548")])

        style.configure(
            "Dark.Vertical.TScrollbar",
            background="#1E293B",
            troughcolor="#0B0F19",
            bordercolor="#0B0F19",
            arrowcolor="#94A3B8"
        )
        style.configure(
            "Dark.Horizontal.TScrollbar",
            background="#1E293B",
            troughcolor="#0B0F19",
            bordercolor="#0B0F19",
            arrowcolor="#94A3B8"
        )

    def _make_btn(self, parent, text, command, bg, hover, fg="#FFFFFF", width=None, height=34, font=("Segoe UI", 9, "bold")):
        if HAS_CTK:
            kw = dict(
                text=text, command=command,
                fg_color=bg, hover_color=hover, text_color=fg,
                corner_radius=8, height=height, font=font
            )
            if width:
                kw["width"] = width
            return ctk.CTkButton(parent, **kw)
        else:
            btn = tk.Button(
                parent, text=text, command=command,
                bg=bg, fg=fg, activebackground=hover, activeforeground=fg,
                relief=tk.FLAT, bd=0, padx=14, pady=6, cursor="hand2", font=font
            )
            btn.bind("<Enter>", lambda e: btn.config(bg=hover) if btn["state"] != tk.DISABLED else None)
            btn.bind("<Leave>", lambda e: btn.config(bg=bg) if btn["state"] != tk.DISABLED else None)
            return btn

    def _set_btn_enabled(self, btn, enabled: bool):
        if HAS_CTK:
            btn.configure(state="normal" if enabled else "disabled")
        else:
            btn.config(state=tk.NORMAL if enabled else tk.DISABLED)

    def _build_layout(self):
        # === ЛЕВАЯ БОКОВАЯ ПАНЕЛЬ НАВИГАЦИИ ===
        sidebar = tk.Frame(self.root, bg=self.C_SIDEBAR, width=240, highlightbackground=self.C_BORDER, highlightthickness=1)
        sidebar.pack(side=tk.LEFT, fill=tk.Y)
        sidebar.pack_propagate(False)

        # Логотип / Бренд
        brand_box = tk.Frame(sidebar, bg=self.C_SIDEBAR, padx=18, pady=20)
        brand_box.pack(fill=tk.X)

        logo_row = tk.Frame(brand_box, bg=self.C_SIDEBAR)
        logo_row.pack(anchor=tk.W)
        tk.Label(logo_row, text="◈", bg=self.C_SIDEBAR, fg=self.C_ACCENT, font=("Segoe UI", 18, "bold")).pack(side=tk.LEFT)
        tk.Label(logo_row, text=" SENTINEL", bg=self.C_SIDEBAR, fg=self.C_TEXT, font=("Segoe UI", 14, "bold")).pack(side=tk.LEFT)
        tk.Label(logo_row, text=" PRO", bg=self.C_SIDEBAR, fg=self.C_AMBER, font=("Segoe UI", 11, "bold")).pack(side=tk.LEFT, pady=(3, 0))

        tk.Label(
            brand_box, text="OSINT & SECURITY INTELLIGENCE",
            bg=self.C_SIDEBAR, fg=self.C_MUTED, font=("Segoe UI", 8, "bold")
        ).pack(anchor=tk.W, pady=(4, 0))

        tk.Frame(sidebar, bg=self.C_BORDER, height=1).pack(fill=tk.X, padx=14, pady=(0, 14))

        tk.Label(
            sidebar, text="НАВИГАЦИЯ", bg=self.C_SIDEBAR, fg="#64748B", font=("Segoe UI", 8, "bold")
        ).pack(anchor=tk.W, padx=20, pady=(0, 6))

        nav_items = [
            ("findings", "🛡   Выявленные угрозы"),
            ("dossier", "👤   Досье объектов"),
            ("graph", "🕸   Граф связей (Maltego)"),
            ("lookup", "🎯   Экспресс-пробив цели"),
            ("analytics", "📈   Оперативная сводка"),
            ("logs", "⌘   Журнал и трассировка"),
            ("settings", "⚙   Конфигурация и прокси"),
        ]
        nav_labels = dict(nav_items)

        for page_key, _ in nav_items:
            lbl_txt = nav_labels[page_key]
            btn = tk.Button(
                sidebar, text=lbl_txt, anchor=tk.W,
                bg=self.C_SIDEBAR, fg="#CBD5E1",
                activebackground="#1E293B", activeforeground="#FFFFFF",
                relief=tk.FLAT, bd=0, padx=18, pady=11, cursor="hand2",
                font=("Segoe UI", 10),
                command=lambda k=page_key: self.switch_page(k)
            )
            btn.pack(fill=tk.X, padx=10, pady=2)
            self.nav_buttons[page_key] = btn

        # Нижняя карточка статуса в сайдбаре
        bottom_card = tk.Frame(sidebar, bg=self.C_CARD, padx=14, pady=12, highlightbackground=self.C_BORDER, highlightthickness=1)
        bottom_card.pack(side=tk.BOTTOM, fill=tk.X, padx=12, pady=14)

        tk.Label(bottom_card, text="СОСТОЯНИЕ ЯДРА", bg=self.C_CARD, fg=self.C_MUTED, font=("Segoe UI", 8, "bold")).pack(anchor=tk.W)
        self.lbl_side_status = tk.Label(bottom_card, text="● Ожидание запуска", bg=self.C_CARD, fg=self.C_GREEN, font=("Segoe UI", 9, "bold"))
        self.lbl_side_status.pack(anchor=tk.W, pady=(4, 2))
        tk.Label(bottom_card, text="Версия сборки: v27.0 Enterprise", bg=self.C_CARD, fg="#64748B", font=("Segoe UI", 8)).pack(anchor=tk.W)

        # === ПРАВАЯ РАБОЧАЯ ОБЛАСТЬ ===
        main_area = tk.Frame(self.root, bg=self.C_BG)
        main_area.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)

        # 1. Верхняя панель управления (Action Toolbar)
        toolbar = tk.Frame(main_area, bg=self.C_SIDEBAR, padx=18, pady=12, highlightbackground=self.C_BORDER, highlightthickness=1)
        toolbar.pack(fill=tk.X, padx=14, pady=(12, 8))

        left_btns = tk.Frame(toolbar, bg=self.C_SIDEBAR)
        left_btns.pack(side=tk.LEFT)

        self.btn_scan_vk = self._make_btn(
            left_btns, "🌐  Скан ВК", lambda: self.start_monitoring("vk"),
            self.C_ACCENT, self.C_ACCENT_HOVER
        )
        self.btn_scan_vk.pack(side=tk.LEFT, padx=(0, 8))

        self.btn_scan_tg = self._make_btn(
            left_btns, "✈  Скан Telegram", lambda: self.start_monitoring("tg"),
            self.C_CYAN, self.C_CYAN_HOVER
        )
        self.btn_scan_tg.pack(side=tk.LEFT, padx=(0, 8))

        self.btn_start = self._make_btn(
            left_btns, "▶  Полный скан (ВК + TG)", lambda: self.start_monitoring("all"),
            self.C_GREEN, self.C_GREEN_HOVER
        )
        self.btn_start.pack(side=tk.LEFT, padx=(0, 8))

        self.btn_stop = self._make_btn(
            left_btns, "⏹  Остановить", self.stop_monitoring,
            self.C_RED, self.C_RED_HOVER
        )
        self.btn_stop.pack(side=tk.LEFT, padx=(0, 8))
        self._set_btn_enabled(self.btn_stop, False)

        right_btns = tk.Frame(toolbar, bg=self.C_SIDEBAR)
        right_btns.pack(side=tk.RIGHT)

        self.btn_switch_tok = self._make_btn(
            right_btns, "🔄  Сменить токен ВК", self.switch_vk_token_now,
            self.C_AMBER, self.C_AMBER_HOVER, fg="#0B0F19"
        )
        self.btn_switch_tok.pack(side=tk.LEFT, padx=(0, 8))

        self.btn_export = self._make_btn(
            right_btns, "📊  Отчет Excel", self.export_excel_manual,
            self.C_INDIGO, self.C_INDIGO_HOVER
        )
        self.btn_export.pack(side=tk.LEFT, padx=(0, 8))

        self.btn_open_folder = self._make_btn(
            right_btns, "📁  Архивы", self.open_evidence_folder,
            "#334155", "#475569"
        )
        self.btn_open_folder.pack(side=tk.LEFT)

        # 2. Ряд современных KPI-карточек (4 карточки)
        kpi_row = tk.Frame(main_area, bg=self.C_BG)
        kpi_row.pack(fill=tk.X, padx=14, pady=(0, 8))
        for col_i in range(4):
            kpi_row.columnconfigure(col_i, weight=1)

        self.kpi_vars = {
            "total": tk.StringVar(value="0"),
            "vk": tk.StringVar(value="0"),
            "tg": tk.StringVar(value="0"),
            "findings": tk.StringVar(value="0"),
        }
        kpi_specs = [
            ("total", "СОТРУДНИКОВ В БАЗЕ", "#38BDF8", "Загружено из списка"),
            ("vk", "ПРОФИЛЕЙ ВКОНТАКТЕ", "#3B82F6", "Привязано по ID / дате"),
            ("tg", "АККАУНТОВ TELEGRAM", "#10B981", "Кросс-склейка ВК ↔ TG"),
            ("findings", "ВЫЯВЛЕНО МАТЕРИАЛОВ", "#F59E0B", "Всего эпизодов в БД"),
        ]
        for idx, (k_key, k_title, accent_col, k_sub) in enumerate(kpi_specs):
            card = tk.Frame(kpi_row, bg=self.C_CARD, padx=16, pady=10, highlightbackground=self.C_BORDER, highlightthickness=1)
            card.grid(row=0, column=idx, sticky="ew", padx=(0 if idx == 0 else 6, 0 if idx == 3 else 6))

            top_k = tk.Frame(card, bg=self.C_CARD)
            top_k.pack(fill=tk.X)
            tk.Label(top_k, text=k_title, bg=self.C_CARD, fg=self.C_MUTED, font=("Segoe UI", 8, "bold")).pack(side=tk.LEFT)
            tk.Label(top_k, text="●", bg=self.C_CARD, fg=accent_col, font=("Segoe UI", 10)).pack(side=tk.RIGHT)

            tk.Label(card, textvariable=self.kpi_vars[k_key], bg=self.C_CARD, fg=self.C_TEXT, font=("Segoe UI", 20, "bold")).pack(anchor=tk.W, pady=(2, 0))
            tk.Label(card, text=k_sub, bg=self.C_CARD, fg="#64748B", font=("Segoe UI", 8)).pack(anchor=tk.W)

        # 3. Прогресс-бар
        prog_card = tk.Frame(main_area, bg=self.C_CARD, padx=14, pady=7, highlightbackground=self.C_BORDER, highlightthickness=1)
        prog_card.pack(fill=tk.X, padx=14, pady=(0, 8))

        self.lbl_status = tk.Label(
            prog_card, text="Готов к запуску. Выберите режим сканирования на верхней панели.",
            bg=self.C_CARD, fg="#CBD5E1", font=("Segoe UI", 9)
        )
        self.lbl_status.pack(side=tk.LEFT)

        if HAS_CTK:
            self.progress_bar = ctk.CTkProgressBar(prog_card, width=320, height=10, progress_color=self.C_GREEN, fg_color="#0B0F19")
            self.progress_bar.set(0)
            self.progress_bar.pack(side=tk.RIGHT)
        else:
            self.progress_var = tk.DoubleVar(value=0.0)
            self.progress_bar = ttk.Progressbar(prog_card, variable=self.progress_var, maximum=100, length=320)
            self.progress_bar.pack(side=tk.RIGHT)

        # 4. Контейнер страниц
        self.page_container = tk.Frame(main_area, bg=self.C_BG)
        self.page_container.pack(fill=tk.BOTH, expand=True, padx=14, pady=(0, 12))

        self._build_page_findings()
        self._build_page_dossier()
        self._build_page_graph()
        self._build_page_lookup()
        self._build_page_analytics()
        self._build_page_logs()
        self._build_page_settings()

    def switch_page(self, page_key: str):
        self.current_page = page_key
        for k, frame in self.pages.items():
            if k == page_key:
                frame.pack(fill=tk.BOTH, expand=True)
            else:
                frame.pack_forget()

        for k, btn in self.nav_buttons.items():
            if k == page_key:
                btn.config(bg="#1E293B", fg="#FFFFFF", font=("Segoe UI", 10, "bold"))
            else:
                btn.config(bg=self.C_SIDEBAR, fg="#94A3B8", font=("Segoe UI", 10))
        if page_key == "graph":
            self.refresh_graph_view()

    # --- СТРАНИЦА 1: ВЫЯВЛЕННЫЕ МАТЕРИАЛЫ ---
    def _build_page_findings(self):
        page = tk.Frame(self.page_container, bg=self.C_CARD, padx=12, pady=12, highlightbackground=self.C_BORDER, highlightthickness=1)
        self.pages["findings"] = page

        # Фильтры
        f_bar = tk.Frame(page, bg=self.C_CARD_ALT, padx=12, pady=8)
        f_bar.pack(fill=tk.X, pady=(0, 10))

        tk.Label(f_bar, text="Категория:", bg=self.C_CARD_ALT, fg=self.C_MUTED, font=("Segoe UI", 9, "bold")).pack(side=tk.LEFT, padx=(0, 6))
        self.var_filter_cat = tk.StringVar(value="Все категории")
        self.cmb_cat = ttk.Combobox(f_bar, textvariable=self.var_filter_cat, values=["Все категории"] + CATEGORY_PRIORITY, state="readonly", width=27)
        self.cmb_cat.pack(side=tk.LEFT, padx=(0, 10))
        self.cmb_cat.bind("<<ComboboxSelected>>", lambda e: self.refresh_findings_table())

        tk.Label(f_bar, text="Риск:", bg=self.C_CARD_ALT, fg=self.C_MUTED, font=("Segoe UI", 9, "bold")).pack(side=tk.LEFT, padx=(0, 6))
        self.var_filter_sev = tk.StringVar(value="Оперативные (Высокий+Средний)")
        self.cmb_sev = ttk.Combobox(f_bar, textvariable=self.var_filter_sev, values=["Оперативные (Высокий+Средний)", "Высокий", "Средний", "Информационный", "Все"], state="readonly", width=14)
        self.cmb_sev.pack(side=tk.LEFT, padx=(0, 10))
        self.cmb_sev.bind("<<ComboboxSelected>>", lambda e: self.refresh_findings_table())

        tk.Label(f_bar, text="Статус:", bg=self.C_CARD_ALT, fg=self.C_MUTED, font=("Segoe UI", 9, "bold")).pack(side=tk.LEFT, padx=(0, 6))
        self.var_filter_status = tk.StringVar(value="Все")
        self.cmb_status = ttk.Combobox(f_bar, textvariable=self.var_filter_status, values=["Все", "Новый", "В работе", "Подтверждено", "Ложное срабатывание"], state="readonly", width=18)
        self.cmb_status.pack(side=tk.LEFT, padx=(0, 10))
        self.cmb_status.bind("<<ComboboxSelected>>", lambda e: self.refresh_findings_table())

        tk.Label(f_bar, text="Поиск:", bg=self.C_CARD_ALT, fg=self.C_MUTED, font=("Segoe UI", 9, "bold")).pack(side=tk.LEFT, padx=(0, 6))
        self.var_search_q = tk.StringVar()
        ent_search = tk.Entry(f_bar, textvariable=self.var_search_q, bg="#0F172A", fg="#F8FAFC", insertbackground="#FFFFFF", relief=tk.FLAT, font=("Segoe UI", 9), width=22)
        ent_search.pack(side=tk.LEFT, padx=(0, 8), ipady=4)
        ent_search.bind("<KeyRelease>", lambda e: self.refresh_findings_table())

        self._make_btn(f_bar, "Сбросить", self._reset_filters, "#334155", "#475569", height=28, font=("Segoe UI", 8, "bold")).pack(side=tk.LEFT)

        # Таблица
        tbl_wrap = tk.Frame(page, bg=self.C_CARD)
        tbl_wrap.pack(fill=tk.BOTH, expand=True)

        cols = ("id", "category", "severity", "status", "fio", "bdate", "dept", "score", "source", "url", "text", "date")
        self.tree = ttk.Treeview(tbl_wrap, columns=cols, show="headings", selectmode="browse", style="Modern.Treeview")

        headers = {
            "id": ("№", 42),
            "category": ("Категория", 195),
            "severity": ("Риск", 90),
            "status": ("Статус", 125),
            "fio": ("ФИО сотрудника", 195),
            "bdate": ("Дата рожд.", 88),
            "dept": ("Учреждение", 115),
            "score": ("Совп.", 55),
            "source": ("Источник", 130),
            "url": ("Ссылка", 160),
            "text": ("Выявленный материал / маркеры", 310),
            "date": ("Дата фиксации", 130),
        }
        for col_id, (title, width) in headers.items():
            self.tree.heading(col_id, text=title)
            self.tree.column(col_id, width=width, anchor=tk.CENTER if col_id in ("id", "severity", "status", "bdate", "score", "date") else tk.W)

        self.tree.tag_configure("high_risk", background="#3B1822", foreground="#FECACA")
        self.tree.tag_configure("med_risk", background="#362A17", foreground="#FDE68A")
        self.tree.tag_configure("false_pos", foreground="#64748B")

        y_scroll = ttk.Scrollbar(tbl_wrap, orient=tk.VERTICAL, command=self.tree.yview, style="Dark.Vertical.TScrollbar")
        x_scroll = ttk.Scrollbar(tbl_wrap, orient=tk.HORIZONTAL, command=self.tree.xview, style="Dark.Horizontal.TScrollbar")
        self.tree.configure(yscrollcommand=y_scroll.set, xscrollcommand=x_scroll.set)

        self.tree.grid(row=0, column=0, sticky="nsew")
        y_scroll.grid(row=0, column=1, sticky="ns")
        x_scroll.grid(row=1, column=0, sticky="ew")
        tbl_wrap.rowconfigure(0, weight=1)
        tbl_wrap.columnconfigure(0, weight=1)
        self.tree.bind("<Double-1>", self._on_tree_double_click)

        self.tree.bind("<<TreeviewSelect>>", self._on_finding_select)
        self.tree.bind("<Button-3>", self._on_finding_right_click)

        self.tree_menu = tk.Menu(self.root, tearoff=0, bg="#1E293B", fg="#F8FAFC", activebackground="#2563EB", activeforeground="#FFFFFF")
        self.tree_menu.add_command(label="🌐  Открыть ссылку в браузере", command=self._open_selected_finding_url)
        self.tree_menu.add_command(label="📁  Открыть папку доказательств", command=self._on_tree_double_click)
        self.tree_menu.add_command(label="📋  Копировать ссылку", command=self._copy_selected_finding_url)
        self.tree_menu.add_separator()
        self.tree_menu.add_command(label="🚨  Статус: Подтверждено", command=lambda: self._set_selected_status("Подтверждено"))
        self.tree_menu.add_command(label="🔎  Статус: В работе", command=lambda: self._set_selected_status("В работе"))
        self.tree_menu.add_command(label="✖  Статус: Ложное срабатывание", command=lambda: self._set_selected_status("Ложное срабатывание"))
        self.tree_menu.add_separator()
        self.tree_menu.add_command(label="📄  Сформировать справку-досье (Word)", command=self._generate_docx_from_finding)

        # Нижний инспектор доказательств
        inspector = tk.Frame(page, bg=self.C_CARD_ALT, padx=10, pady=8, highlightbackground=self.C_BORDER, highlightthickness=1)
        inspector.pack(fill=tk.X, pady=(8, 0))

        insp_top = tk.Frame(inspector, bg=self.C_CARD_ALT)
        insp_top.pack(fill=tk.X)
        tk.Label(insp_top, text="ИНСПЕКТОР МАТЕРИАЛА:", bg=self.C_CARD_ALT, fg="#38BDF8", font=("Segoe UI", 8, "bold")).pack(side=tk.LEFT)
        self.lbl_insp_meta = tk.Label(insp_top, text="Выберите строку в таблице выше для просмотра полного текста и ссылки", bg=self.C_CARD_ALT, fg=self.C_MUTED, font=("Segoe UI", 8))
        self.lbl_insp_meta.pack(side=tk.LEFT, padx=(10, 0))

        self.txt_inspector = tk.Text(inspector, height=3, bg="#0B0F19", fg="#E2E8F0", font=("Consolas", 9), wrap=tk.WORD, relief=tk.FLAT, padx=8, pady=5, state=tk.DISABLED)
        self.txt_inspector.pack(fill=tk.X, pady=(5, 6))

        act_bar = tk.Frame(inspector, bg=self.C_CARD_ALT)
        act_bar.pack(fill=tk.X)

        for st_label, bg_col, hov_col in [
            ("В работе", self.C_CYAN, self.C_CYAN_HOVER),
            ("Подтверждено", self.C_RED, self.C_RED_HOVER),
            ("Ложное срабатывание", "#475569", "#64748B"),
            ("Новый", self.C_ACCENT, self.C_ACCENT_HOVER),
        ]:
            self._make_btn(
                act_bar, st_label, lambda s=st_label: self._set_selected_status(s),
                bg_col, hov_col, height=28, font=("Segoe UI", 8, "bold")
            ).pack(side=tk.LEFT, padx=(0, 6))

        self._make_btn(
            act_bar, "🧹 Удалить ложные из БД", self._purge_false_positives_ui,
            "#334155", "#475569", height=28, font=("Segoe UI", 8, "bold")
        ).pack(side=tk.LEFT, padx=(6, 6))

        self._make_btn(
            act_bar, "🌐 Открыть пост", self._open_selected_finding_url,
            self.C_ACCENT, self.C_ACCENT_HOVER, height=28, font=("Segoe UI", 8, "bold")
        ).pack(side=tk.LEFT, padx=(0, 6))

        self._make_btn(
            act_bar, "📄  Справка-досье по объекту (Word)", self._generate_docx_from_finding,
            self.C_AMBER, self.C_AMBER_HOVER, fg="#0B0F19", height=30, font=("Segoe UI", 8, "bold")
        ).pack(side=tk.RIGHT)

    # --- СТРАНИЦА 2: ДОСЬЕ ОБЪЕКТОВ ---
    def _build_page_dossier(self):
        page = tk.Frame(self.page_container, bg=self.C_CARD, padx=12, pady=12, highlightbackground=self.C_BORDER, highlightthickness=1)
        self.pages["dossier"] = page

        d_top = tk.Frame(page, bg=self.C_CARD_ALT, padx=12, pady=8)
        d_top.pack(fill=tk.X, pady=(0, 10))

        tk.Label(d_top, text="Поиск по ФИО:", bg=self.C_CARD_ALT, fg=self.C_MUTED, font=("Segoe UI", 9, "bold")).pack(side=tk.LEFT, padx=(0, 8))
        self.var_dossier_q = tk.StringVar()
        ent_dq = tk.Entry(d_top, textvariable=self.var_dossier_q, bg="#0F172A", fg="#F8FAFC", insertbackground="#FFFFFF", relief=tk.FLAT, font=("Segoe UI", 9), width=30)
        ent_dq.pack(side=tk.LEFT, padx=(0, 12), ipady=4)
        ent_dq.bind("<KeyRelease>", lambda e: self.refresh_dossier_table())

        self.var_only_risk = tk.BooleanVar(value=True)
        chk = tk.Checkbutton(
            d_top, text="Только объекты с риском или привязанными соцсетями",
            variable=self.var_only_risk, command=self.refresh_dossier_table,
            bg=self.C_CARD_ALT, fg=self.C_TEXT, selectcolor="#0F172A", activebackground=self.C_CARD_ALT, activeforeground=self.C_TEXT,
            font=("Segoe UI", 9)
        )
        chk.pack(side=tk.LEFT)

        self._make_btn(
            d_top, "📄  Справка-досье (DOCX)", self._generate_docx_from_dossier_tab,
            self.C_AMBER, self.C_AMBER_HOVER, fg="#0B0F19", height=30
        ).pack(side=tk.RIGHT)

        d_cols = ("emp_id", "risk_idx", "findings_cnt", "fio", "bdate", "dept", "vk", "closed", "last_seen", "tg", "status_vk")
        self.tree_dossier = ttk.Treeview(page, columns=d_cols, show="headings", selectmode="browse", style="Modern.Treeview")
        d_headers = {
            "emp_id": ("ID", 45),
            "risk_idx": ("Индекс риска", 95),
            "findings_cnt": ("Эпизодов", 75),
            "fio": ("ФИО сотрудника", 210),
            "bdate": ("Дата рожд.", 90),
            "dept": ("Учреждение", 130),
            "vk": ("Профиль ВК", 150),
            "closed": ("Доступ", 85),
            "last_seen": ("Был в сети ВК", 120),
            "tg": ("Telegram", 130),
            "status_vk": ("Статус / описание ВК", 240),
        }
        for cid, (ctitle, cw) in d_headers.items():
            self.tree_dossier.heading(cid, text=ctitle)
            self.tree_dossier.column(cid, width=cw, anchor=tk.CENTER if cid in ("emp_id", "risk_idx", "findings_cnt", "bdate", "closed", "last_seen") else tk.W)

        self.tree_dossier.tag_configure("high_risk", background="#3B1822", foreground="#FECACA")
        self.tree_dossier.pack(fill=tk.BOTH, expand=True)

    # --- СТРАНИЦА 3: АНАЛИТИКА ---
    def _build_page_analytics(self):
        page = tk.Frame(self.page_container, bg=self.C_CARD, padx=14, pady=14, highlightbackground=self.C_BORDER, highlightthickness=1)
        self.pages["analytics"] = page

        self.txt_analytics = tk.Text(
            page, bg="#0B0F19", fg="#E2E8F0", font=("Consolas", 10),
            wrap=tk.WORD, state=tk.DISABLED, relief=tk.FLAT, padx=16, pady=14
        )
        self.txt_analytics.pack(fill=tk.BOTH, expand=True)

    # --- СТРАНИЦА 4: ЖУРНАЛ ОПЕРАЦИЙ ---
    def _build_page_logs(self):
        page = tk.Frame(self.page_container, bg=self.C_CARD, padx=14, pady=14, highlightbackground=self.C_BORDER, highlightthickness=1)
        self.pages["logs"] = page

        wrap = tk.Frame(page, bg="#070A12")
        wrap.pack(fill=tk.BOTH, expand=True)

        self.txt_log = tk.Text(
            wrap, bg="#070A12", fg="#38BDF8", font=("Consolas", 9),
            wrap=tk.WORD, state=tk.DISABLED, relief=tk.FLAT, padx=12, pady=10
        )
        log_scroll = ttk.Scrollbar(wrap, orient=tk.VERTICAL, command=self.txt_log.yview, style="Dark.Vertical.TScrollbar")
        self.txt_log.configure(yscrollcommand=log_scroll.set)
        self.txt_log.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        log_scroll.pack(side=tk.RIGHT, fill=tk.Y)

    # --- СТРАНИЦА 5: НАСТРОЙКИ ---
    def _build_page_settings(self):
        outer = tk.Frame(self.page_container, bg=self.C_CARD, padx=12, pady=12, highlightbackground=self.C_BORDER, highlightthickness=1)
        self.pages["settings"] = outer

        canvas = tk.Canvas(outer, bg=self.C_CARD, highlightthickness=0)
        v_scroll = ttk.Scrollbar(outer, orient=tk.VERTICAL, command=canvas.yview, style="Dark.Vertical.TScrollbar")
        page = tk.Frame(canvas, bg=self.C_CARD)

        page.bind("<Configure>", lambda e: canvas.configure(scrollregion=canvas.bbox("all")))
        canvas.create_window((0, 0), window=page, anchor="nw")
        canvas.configure(yscrollcommand=v_scroll.set)

        canvas.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        v_scroll.pack(side=tk.RIGHT, fill=tk.Y)

        def make_section(parent, title_txt):
            sec = tk.Frame(parent, bg=self.C_CARD_ALT, padx=14, pady=10, highlightbackground=self.C_BORDER, highlightthickness=1)
            sec.pack(fill=tk.X, pady=(0, 10))
            tk.Label(sec, text=title_txt, bg=self.C_CARD_ALT, fg="#38BDF8", font=("Segoe UI", 9, "bold")).pack(anchor=tk.W, pady=(0, 6))
            body = tk.Frame(sec, bg=self.C_CARD_ALT)
            body.pack(fill=tk.X)
            return body

        def styled_entry(parent, var, width=65):
            return tk.Entry(
                parent, textvariable=var, width=width,
                bg="#0F172A", fg="#F8FAFC", insertbackground="#FFFFFF",
                relief=tk.FLAT, font=("Consolas", 9)
            )

        # 1. Excel
        b_ex = make_section(page, "1. БАЗА СОТРУДНИКОВ (EXCEL)")
        self.var_excel_path = tk.StringVar()
        tk.Label(b_ex, text="Файл списка:", bg=self.C_CARD_ALT, fg=self.C_MUTED, font=("Segoe UI", 9)).grid(row=0, column=0, sticky=tk.W, padx=(0, 10))
        styled_entry(b_ex, self.var_excel_path, width=68).grid(row=0, column=1, sticky=tk.W, padx=(0, 10), ipady=4)
        self._make_btn(b_ex, "Выбрать файл...", self._browse_excel, self.C_ACCENT, self.C_ACCENT_HOVER, height=28, font=("Segoe UI", 8, "bold")).grid(row=0, column=2)

        # 2. VK
        b_vk = make_section(page, "2. НАСТРОЙКИ ВКОНТАКТЕ (ТОКЕНЫ, ГРУППЫ, ГРАФ ДРУЗЕЙ)")
        tok_left = tk.Frame(b_vk, bg=self.C_CARD_ALT)
        tok_left.grid(row=0, column=0, sticky=tk.NW, padx=(0, 10))
        tk.Label(tok_left, text="Токен(ы) ВК:", bg=self.C_CARD_ALT, fg=self.C_MUTED, font=("Segoe UI", 9)).pack(anchor=tk.W)
        self._make_btn(tok_left, "📋 Вставить из буфера", self._paste_vk_tokens_from_clipboard, self.C_ACCENT, self.C_ACCENT_HOVER, height=26, font=("Segoe UI", 8, "bold")).pack(anchor=tk.W, pady=(4, 3))
        self._make_btn(tok_left, "🧹 Очистить", lambda: self.txt_vk_tokens.delete("1.0", tk.END), "#475569", "#64748B", height=24, font=("Segoe UI", 8)).pack(anchor=tk.W)

        self.txt_vk_tokens = tk.Text(b_vk, width=82, height=3, font=("Consolas", 9), bg="#0F172A", fg="#F8FAFC", insertbackground="#FFFFFF", relief=tk.FLAT)
        self.txt_vk_tokens.grid(row=0, column=1, sticky=tk.W, pady=(0, 6))

        tk.Label(b_vk, text="ID групп учреждений:", bg=self.C_CARD_ALT, fg=self.C_MUTED, font=("Segoe UI", 9)).grid(row=1, column=0, sticky=tk.W, padx=(0, 10))
        self.var_inst_groups = tk.StringVar()
        styled_entry(b_vk, self.var_inst_groups, width=82).grid(row=1, column=1, sticky=tk.W, pady=(0, 5), ipady=3)

        tk.Label(b_vk, text="ID неблагонадежных лиц:", bg=self.C_CARD_ALT, fg=self.C_MUTED, font=("Segoe UI", 9)).grid(row=2, column=0, sticky=tk.W, padx=(0, 10))
        self.var_toxic_ids = tk.StringVar()
        styled_entry(b_vk, self.var_toxic_ids, width=82).grid(row=2, column=1, sticky=tk.W, pady=(0, 5), ipady=3)

        tk.Label(b_vk, text="ID пабликов (комментарии):", bg=self.C_CARD_ALT, fg=self.C_MUTED, font=("Segoe UI", 9)).grid(row=3, column=0, sticky=tk.W, padx=(0, 10))
        self.var_comment_groups = tk.StringVar()
        styled_entry(b_vk, self.var_comment_groups, width=82).grid(row=3, column=1, sticky=tk.W, pady=(0, 5), ipady=3)

        tk.Label(b_vk, text="Лимит / Порог веса:", bg=self.C_CARD_ALT, fg=self.C_MUTED, font=("Segoe UI", 9)).grid(row=4, column=0, sticky=tk.W, padx=(0, 10))
        sub_vk = tk.Frame(b_vk, bg=self.C_CARD_ALT)
        sub_vk.grid(row=4, column=1, sticky=tk.W)
        self.var_max_search = tk.IntVar(value=150)
        self.var_min_weight = tk.IntVar(value=12)
        self.var_use_ocr = tk.BooleanVar(value=False)
        styled_entry(sub_vk, self.var_max_search, width=8).pack(side=tk.LEFT, padx=(0, 12), ipady=3)
        tk.Label(sub_vk, text="Мин. вес:", bg=self.C_CARD_ALT, fg=self.C_MUTED, font=("Segoe UI", 9)).pack(side=tk.LEFT, padx=(0, 6))
        styled_entry(sub_vk, self.var_min_weight, width=6).pack(side=tk.LEFT, padx=(0, 14), ipady=3)
        tk.Checkbutton(
            sub_vk, text="OCR распознавание текста на фото", variable=self.var_use_ocr,
            bg=self.C_CARD_ALT, fg=self.C_TEXT, selectcolor="#0F172A", activebackground=self.C_CARD_ALT, activeforeground=self.C_TEXT
        ).pack(side=tk.LEFT)

        # 3. Telegram & Proxy
        b_tg = make_section(page, "3. НАСТРОЙКИ TELEGRAM И ПРОКСИ-СЕРВЕРОВ")
        self.var_tg_enabled = tk.BooleanVar(value=True)
        tk.Checkbutton(
            b_tg, text="Включить модуль Telegram (посты, негативные комментарии, упоминания и кросс-склейка)",
            variable=self.var_tg_enabled, bg=self.C_CARD_ALT, fg=self.C_TEXT, selectcolor="#0F172A",
            activebackground=self.C_CARD_ALT, activeforeground=self.C_TEXT
        ).grid(row=0, column=0, columnspan=2, sticky=tk.W, pady=(0, 4))

        tk.Label(b_tg, text="API ID / API Hash:", bg=self.C_CARD_ALT, fg=self.C_MUTED, font=("Segoe UI", 9)).grid(row=1, column=0, sticky=tk.W, padx=(0, 10))
        tg_r1 = tk.Frame(b_tg, bg=self.C_CARD_ALT)
        tg_r1.grid(row=1, column=1, sticky=tk.W, pady=(0, 5))
        self.var_tg_api_id = tk.StringVar()
        self.var_tg_api_hash = tk.StringVar()
        styled_entry(tg_r1, self.var_tg_api_id, width=16).pack(side=tk.LEFT, padx=(0, 12), ipady=3)
        styled_entry(tg_r1, self.var_tg_api_hash, width=52).pack(side=tk.LEFT, ipady=3)

        tk.Label(b_tg, text="Каналы и чаты:", bg=self.C_CARD_ALT, fg=self.C_MUTED, font=("Segoe UI", 9)).grid(row=2, column=0, sticky=tk.NW, padx=(0, 10))
        self.txt_tg_channels = tk.Text(b_tg, width=82, height=2, font=("Consolas", 9), bg="#0F172A", fg="#F8FAFC", insertbackground="#FFFFFF", relief=tk.FLAT)
        self.txt_tg_channels.grid(row=2, column=1, sticky=tk.W, pady=(0, 5))

        prx_left = tk.Frame(b_tg, bg=self.C_CARD_ALT)
        prx_left.grid(row=3, column=0, sticky=tk.NW, padx=(0, 10))
        tk.Label(prx_left, text="Прокси для TG:", bg=self.C_CARD_ALT, fg=self.C_MUTED, font=("Segoe UI", 9)).pack(anchor=tk.W)
        self._make_btn(prx_left, "📋 Вставить прокси", self._paste_proxies_from_clipboard, self.C_CYAN, self.C_CYAN_HOVER, height=26, font=("Segoe UI", 8, "bold")).pack(anchor=tk.W, pady=(4, 3))
        self._make_btn(prx_left, "⚡ Проверить прокси", self._test_paid_proxies_ui, self.C_GREEN, self.C_GREEN_HOVER, height=26, font=("Segoe UI", 8, "bold")).pack(anchor=tk.W, pady=(0, 3))
        self._make_btn(prx_left, "🧹 Очистить", lambda: self.txt_tg_proxies.delete("1.0", tk.END), "#475569", "#64748B", height=24, font=("Segoe UI", 8)).pack(anchor=tk.W)

        prx_right = tk.Frame(b_tg, bg=self.C_CARD_ALT)
        prx_right.grid(row=3, column=1, sticky=tk.W)
        self.txt_tg_proxies = tk.Text(prx_right, width=82, height=3, font=("Consolas", 9), bg="#0F172A", fg="#F8FAFC", insertbackground="#FFFFFF", relief=tk.FLAT)
        self.txt_tg_proxies.pack(anchor=tk.W)

        self.var_only_private_proxies = tk.BooleanVar(value=False)
        tk.Checkbutton(
            prx_right, text="Использовать ТОЛЬКО мои платные прокси из поля выше (отключить бесплатные списки)",
            variable=self.var_only_private_proxies, bg=self.C_CARD_ALT, fg=self.C_TEXT, selectcolor="#0F172A",
            activebackground=self.C_CARD_ALT, activeforeground=self.C_TEXT
        ).pack(anchor=tk.W, pady=(3, 0))

        # Кнопки сохранения
        btm = tk.Frame(page, bg=self.C_CARD)
        btm.pack(fill=tk.X, pady=(4, 0))

        self._make_btn(btm, "💾  Сохранить настройки", self._save_settings_from_ui, self.C_GREEN, self.C_GREEN_HOVER, height=34).pack(side=tk.LEFT, padx=(0, 10))
        self._make_btn(btm, "📝  База деструктивных каналов", self._open_destructive_channels_file, self.C_ACCENT, self.C_ACCENT_HOVER, height=34).pack(side=tk.LEFT, padx=(0, 10))
        self._make_btn(btm, "🌐  Файл пула прокси (proxies.txt)", self._open_proxies_file, self.C_CYAN, self.C_CYAN_HOVER, height=34).pack(side=tk.LEFT)

    # --- СТРАНИЦА 3: ГРАФ СВЯЗЕЙ OSINT (MALTEGO STYLE) ---
    def _build_page_graph(self):
        page = tk.Frame(self.page_container, bg=self.C_CARD, padx=12, pady=12, highlightbackground=self.C_BORDER, highlightthickness=1)
        self.pages["graph"] = page

        g_top = tk.Frame(page, bg=self.C_CARD_ALT, padx=12, pady=8)
        g_top.pack(fill=tk.X, pady=(0, 8))

        tk.Label(g_top, text="🕸 ВИЗУАЛИЗАЦИЯ И РЕЕСТР СВЯЗЕЙ (СУБЪЕКТ ↔ ПРОФИЛЬ ↔ ДЕСТРУКТИВНЫЙ РЕСУРС / КОНТАКТ)", bg=self.C_CARD_ALT, fg="#38BDF8", font=("Segoe UI", 9, "bold")).pack(side=tk.LEFT)
        self._make_btn(g_top, "🔄 Обновить граф", self.refresh_graph_view, self.C_ACCENT, self.C_ACCENT_HOVER, height=28, font=("Segoe UI", 8, "bold")).pack(side=tk.RIGHT)

        split = tk.Frame(page, bg=self.C_CARD)
        split.pack(fill=tk.BOTH, expand=True)
        split.columnconfigure(0, weight=3)
        split.columnconfigure(1, weight=2)
        split.rowconfigure(0, weight=1)

        self.graph_canvas = tk.Canvas(split, bg="#0B0F19", highlightthickness=1, highlightbackground=self.C_BORDER)
        self.graph_canvas.grid(row=0, column=0, sticky="nsew", padx=(0, 8))

        g_cols = ("subj", "rel", "target", "sev")
        self.tree_graph = ttk.Treeview(split, columns=g_cols, show="headings", style="Modern.Treeview")
        self.tree_graph.heading("subj", text="Субъект")
        self.tree_graph.heading("rel", text="Тип связи")
        self.tree_graph.heading("target", text="Связанный узел / ресурс")
        self.tree_graph.heading("sev", text="Риск")
        self.tree_graph.column("subj", width=165)
        self.tree_graph.column("rel", width=155)
        self.tree_graph.column("target", width=180)
        self.tree_graph.column("sev", width=75, anchor=tk.CENTER)
        self.tree_graph.tag_configure("high_risk", background="#3B1822", foreground="#FECACA")
        self.tree_graph.grid(row=0, column=1, sticky="nsew")

    def refresh_graph_view(self):
        if not os.path.exists("monitor_state.db"):
            return
        db = DatabaseManager("monitor_state.db")
        edges = db.get_graph_edges(limit=120)
        db.close()

        for row in self.tree_graph.get_children():
            self.tree_graph.delete(row)

        for subj, rel, target, sev, w in edges:
            tags = ("high_risk",) if sev == "Высокий" else ()
            self.tree_graph.insert("", tk.END, values=(subj, rel, target, sev), tags=tags)

        c = self.graph_canvas
        c.delete("all")
        self.root.update_idletasks()
        cw = max(c.winfo_width(), 560)
        ch = max(c.winfo_height(), 420)

        risk_edges = [e for e in edges if e[3] in ("Высокий", "Средний")][:22]
        if not risk_edges:
            risk_edges = edges[:18]
        if not risk_edges:
            c.create_text(cw // 2, ch // 2, text="Связи появятся после привязки профилей ВК/TG или выявления эпизодов", fill="#64748B", font=("Segoe UI", 10))
            return

        subjects = list(dict.fromkeys(e[0] for e in risk_edges))[:8]
        targets = list(dict.fromkeys(e[2] for e in risk_edges if e[0] in subjects))[:16]

        subj_coords = {}
        for i, s in enumerate(subjects):
            x = int(cw * 0.24)
            y = int((ch / (len(subjects) + 1)) * (i + 1))
            subj_coords[s] = (x, y)

        targ_coords = {}
        for j, t in enumerate(targets):
            x = int(cw * 0.74)
            y = int((ch / (len(targets) + 1)) * (j + 1))
            targ_coords[t] = (x, y)

        for subj, rel, target, sev, _ in risk_edges:
            if subj in subj_coords and target in targ_coords:
                x1, y1 = subj_coords[subj]
                x2, y2 = targ_coords[target]
                line_col = "#EF4444" if sev == "Высокий" else ("#F59E0B" if sev == "Средний" else "#3B82F6")
                c.create_line(x1, y1, x2, y2, fill=line_col, width=1.6, smooth=True)

        for s, (x, y) in subj_coords.items():
            c.create_oval(x - 10, y - 10, x + 10, y + 10, fill="#2563EB", outline="#93C5FD", width=2)
            short_s = s[:26] + "..." if len(s) > 26 else s
            c.create_text(x - 14, y, text=short_s, anchor=tk.E, fill="#F8FAFC", font=("Segoe UI", 8, "bold"))

        for t, (x, y) in targ_coords.items():
            c.create_rectangle(x - 8, y - 8, x + 8, y + 8, fill="#DC2626", outline="#FCA5A5", width=1.5)
            short_t = t[:30] + "..." if len(t) > 30 else t
            c.create_text(x + 14, y, text=short_t, anchor=tk.W, fill="#CBD5E1", font=("Consolas", 8))

    # --- СТРАНИЦА 4: ЭКСПРЕСС-ПРОБИВ ОДНОЙ ЦЕЛИ ---
    def _build_page_lookup(self):
        page = tk.Frame(self.page_container, bg=self.C_CARD, padx=16, pady=16, highlightbackground=self.C_BORDER, highlightthickness=1)
        self.pages["lookup"] = page

        tk.Label(page, text="🎯 ЭКСПРЕСС-РАЗВЕДКА ПО ОДНОМУ ОБЪЕКТУ (ВК + АНАЛИЗ СТЕНЫ И ПОДПИСОК)", bg=self.C_CARD, fg="#38BDF8", font=("Segoe UI", 11, "bold")).pack(anchor=tk.W)
        tk.Label(page, text="Введите ФИО (например: Иванов Иван), ссылку vk.com/username или числовой ID ВКонтакте для мгновенной проверки:", bg=self.C_CARD, fg=self.C_MUTED, font=("Segoe UI", 9)).pack(anchor=tk.W, pady=(4, 12))

        bar = tk.Frame(page, bg=self.C_CARD_ALT, padx=12, pady=10)
        bar.pack(fill=tk.X, pady=(0, 12))

        self.var_lookup_query = tk.StringVar()
        ent = tk.Entry(bar, textvariable=self.var_lookup_query, bg="#0B0F19", fg="#F8FAFC", insertbackground="#FFFFFF", relief=tk.FLAT, font=("Segoe UI", 10), width=48)
        ent.pack(side=tk.LEFT, padx=(0, 10), ipady=5)
        ent.bind("<Return>", lambda e: self.run_express_lookup())

        self._make_btn(bar, "🔍  Проверить объект", self.run_express_lookup, self.C_GREEN, self.C_GREEN_HOVER, height=34).pack(side=tk.LEFT)

        self.txt_lookup_out = tk.Text(page, bg="#0B0F19", fg="#E2E8F0", font=("Consolas", 10), wrap=tk.WORD, relief=tk.FLAT, padx=14, pady=12)
        self.txt_lookup_out.pack(fill=tk.BOTH, expand=True)

    def run_express_lookup(self):
        q = self.var_lookup_query.get().strip()
        if not q:
            messagebox.showinfo("Экспресс-пробив", "Введите ФИО, ссылку ВК или ID пользователя.")
            return
        self._save_settings_from_ui()
        self.txt_lookup_out.delete("1.0", tk.END)
        self.txt_lookup_out.insert(tk.END, f"[*] Запуск экспресс-разведки по цели: {q}...\n")

        def worker():
            analyzer = ContentAnalyzer(
                set(self.config.get("lemma_markers", [])),
                self.config.get("regex_markers", []),
                dict_paths=self.config.get("dictionaries", {}),
                use_ocr=False
            )
            res = quick_single_target_osint(q, self.config, analyzer, log_fn=self.log_message)
            lines = [f"=== РЕЗУЛЬТАТ ЭКСПРЕСС-ПРОВЕРКИ: {q} ===\n"]
            vk_u = res.get("vk")
            if vk_u:
                lines.append(f"• Профиль ВК: {vk_u.get('first_name')} {vk_u.get('last_name')} (https://vk.com/id{vk_u.get('id')})")
                lines.append(f"• Домен: {vk_u.get('domain', '—')} | Дата рожд.: {vk_u.get('bdate', '—')} | Закрыт: {'Да' if vk_u.get('is_closed') else 'Нет'}")
                lines.append(f"• Статус: {vk_u.get('status', '—')}\n")
            else:
                lines.append("• Профиль ВКонтакте не найден или не указан токен ВК.\n")

            if res["findings"]:
                lines.append(f"🚨 ВЫЯВЛЕНО ДЕСТРУКТИВНЫХ ПРИЗНАКОВ: {len(res['findings'])}")
                for src, cat, sev, url, desc in res["findings"]:
                    lines.append(f"  - [{sev}] {cat} ({src}): {url}\n    {desc}")
            else:
                lines.append("✅ Деструктивных публикаций и подписок на открытой части профиля не выявлено.")

            out_text = "\n".join(lines)
            self.root.after(0, lambda: (self.txt_lookup_out.delete("1.0", tk.END), self.txt_lookup_out.insert("1.0", out_text)))

        threading.Thread(target=worker, daemon=True).start()

    def _on_finding_select(self, event):
        selected = self.tree.selection()
        if not selected:
            return
        vals = self.tree.item(selected[0], "values")
        tags = self.tree.item(selected[0], "tags")
        ev_dir = tags[0] if tags else ""
        self.lbl_insp_meta.config(text=f"Объект: {vals[4]} | Категория: {vals[1]} | Источник: {vals[8]} | {vals[9]}")

        full_text = vals[10]
        if ev_dir and os.path.isdir(ev_dir):
            jf = os.path.join(ev_dir, "api_dump.json")
            if os.path.exists(jf):
                try:
                    with open(jf, "r", encoding="utf-8") as f:
                        d = json.load(f)
                    if isinstance(d, dict) and d.get("text"):
                        full_text = f"{vals[10]}\n--- Полный текст из дампа ---\n{d.get('text')}"
                except Exception:
                    pass

        self.txt_inspector.configure(state=tk.NORMAL)
        self.txt_inspector.delete("1.0", tk.END)
        self.txt_inspector.insert("1.0", full_text)
        self.txt_inspector.configure(state=tk.DISABLED)

    def _on_finding_right_click(self, event):
        row_id = self.tree.identify_row(event.y)
        if row_id:
            self.tree.selection_set(row_id)
            self.tree_menu.tk_popup(event.x_root, event.y_root)

    def _open_selected_finding_url(self):
        selected = self.tree.selection()
        if not selected:
            return
        url_val = str(self.tree.item(selected[0], "values")[9] or "").split(" -> ")[-1].strip()
        if url_val.startswith("http"):
            webbrowser.open(url_val)

    def _copy_selected_finding_url(self):
        selected = self.tree.selection()
        if not selected:
            return
        url_val = str(self.tree.item(selected[0], "values")[9] or "").strip()
        if url_val:
            self.root.clipboard_clear()
            self.root.clipboard_append(url_val)

    def _purge_false_positives_ui(self):
        if not os.path.exists("monitor_state.db"):
            return
        db = DatabaseManager("monitor_state.db")
        deleted = db.purge_false_positives()
        db.close()
        self.refresh_all_views()
        messagebox.showinfo("Очистка завершена", f"Удалено записей со статусом 'Ложное срабатывание': {deleted}.\nИндексы риска пересчитаны.")

    def refresh_all_views(self):
        self.refresh_findings_table()
        self.refresh_dossier_table()
        self.refresh_analytics_dashboard()
        self.refresh_stats()

    def _reset_filters(self):
        self.var_filter_cat.set("Все категории")
        self.var_filter_sev.set("Все")
        self.var_filter_status.set("Все")
        self.var_search_q.set("")
        self.refresh_findings_table()

    def _set_selected_status(self, new_status: str):
        selected = self.tree.selection()
        if not selected:
            messagebox.showinfo("Выбор записи", "Сначала выделите нужную строку в таблице.")
            return
        finding_id = int(self.tree.item(selected[0], "values")[0])
        db = DatabaseManager("monitor_state.db")
        db.update_finding_status(finding_id, new_status)
        db.close()
        self.refresh_all_views()

    def _generate_docx_from_finding(self):
        selected = self.tree.selection()
        if not selected:
            messagebox.showinfo("Выбор записи", "Выделите строку сотрудника в таблице для формирования справки-досье.")
            return
        finding_id = int(self.tree.item(selected[0], "values")[0])
        db = DatabaseManager("monitor_state.db")
        row = db.conn.cursor().execute("SELECT employee_id FROM findings WHERE id = ?", (finding_id,)).fetchone()
        if not row:
            db.close()
            return
        dossier = db.get_employee_full_dossier(row[0])
        db.close()
        path = export_employee_dossier_docx(dossier)
        if path and os.path.exists(path):
            messagebox.showinfo("Справка сформирована", f"Справка-досье Word сохранена:\n{path}")
            os.startfile(path)

    def _generate_docx_from_dossier_tab(self):
        selected = self.tree_dossier.selection()
        if not selected:
            messagebox.showinfo("Выбор объекта", "Выделите сотрудника в таблице досье.")
            return
        emp_id = int(self.tree_dossier.item(selected[0], "values")[0])
        db = DatabaseManager("monitor_state.db")
        dossier = db.get_employee_full_dossier(emp_id)
        db.close()
        path = export_employee_dossier_docx(dossier)
        if path and os.path.exists(path):
            messagebox.showinfo("Справка сформирована", f"Справка-досье Word сохранена:\n{path}")
            os.startfile(path)

    def _load_settings_to_ui(self):
        self.var_excel_path.set(self.config.get("staff_excel_path", "vygruzka_kadr.xlsx"))

        acc_lines = []
        for acc in self.config.get("accounts", []):
            tok = (acc.get("token") or "").strip()
            prx = (acc.get("proxy") or "").strip()
            if tok and "ВСТАВЬТЕ" not in tok:
                acc_lines.append(f"{tok}|{prx}" if prx else tok)
        if not acc_lines:
            for t in self.config.get("vk_tokens", []):
                if t and "ВСТАВЬТЕ" not in t:
                    acc_lines.append(t.strip())
        self.txt_vk_tokens.delete("1.0", tk.END)
        self.txt_vk_tokens.insert("1.0", "\n".join(acc_lines))

        self.var_inst_groups.set(", ".join(str(g) for g in self.config.get("institution_group_ids", [])))
        self.var_toxic_ids.set(", ".join(str(x) for x in self.config.get("toxic_vk_ids", [])))
        self.var_comment_groups.set(", ".join(str(x) for x in self.config.get("monitor_vk_comments_groups", [])))
        self.var_max_search.set(self.config.get("max_search_per_run", 150))
        self.var_min_weight.set(self.config.get("min_trigger_weight", 12))
        self.var_use_ocr.set(self.config.get("use_ocr", False))

        tg = self.config.get("telegram", {})
        self.var_tg_enabled.set(tg.get("enabled", True))
        self.var_tg_api_id.set(str(tg.get("api_id", 2040)))
        self.var_tg_api_hash.set(tg.get("api_hash", ""))
        self.txt_tg_channels.delete("1.0", tk.END)
        self.txt_tg_channels.insert("1.0", ", ".join(tg.get("monitor_channels", [])))
        self.txt_tg_proxies.delete("1.0", tk.END)
        self.txt_tg_proxies.insert("1.0", "\n".join(tg.get("proxies", [])))
        self.var_only_private_proxies.set(bool(tg.get("use_only_private_proxies", False)))

    def _save_settings_from_ui(self):
        self.config["staff_excel_path"] = self.var_excel_path.get().strip()

        raw_blob = self.txt_vk_tokens.get("1.0", tk.END)
        parts = [p.strip().strip('"').strip("'") for p in raw_blob.replace(",", "\n").replace(";", "\n").splitlines() if p.strip()]
        parsed_accounts = []
        for item in parts:
            if "|" in item:
                t_part, p_part = item.split("|", 1)
                if t_part.strip():
                    parsed_accounts.append({"token": t_part.strip(), "proxy": p_part.strip()})
            else:
                if item:
                    parsed_accounts.append({"token": item, "proxy": ""})
        self.config["accounts"] = parsed_accounts

        self.config["institution_group_ids"] = [int(x.strip()) for x in self.var_inst_groups.get().split(",") if x.strip().isdigit()]
        self.config["toxic_vk_ids"] = [int(x.strip()) for x in self.var_toxic_ids.get().split(",") if x.strip().isdigit()]
        self.config["monitor_vk_comments_groups"] = [int(x.strip()) for x in self.var_comment_groups.get().split(",") if x.strip().isdigit()]
        self.config["max_search_per_run"] = int(self.var_max_search.get())
        self.config["min_trigger_weight"] = int(self.var_min_weight.get())
        self.config["use_ocr"] = bool(self.var_use_ocr.get())

        tg = self.config.setdefault("telegram", {})
        tg["enabled"] = bool(self.var_tg_enabled.get())
        try:
            tg["api_id"] = int(self.var_tg_api_id.get().strip() or 2040)
        except ValueError:
            tg["api_id"] = 2040
        tg["api_hash"] = self.var_tg_api_hash.get().strip()
        tg["min_trigger_weight"] = self.config["min_trigger_weight"]
        tg["monitor_channels"] = [c.strip() for c in self.txt_tg_channels.get("1.0", tk.END).split(",") if c.strip()]
        raw_prx = self.txt_tg_proxies.get("1.0", tk.END)
        raw_items = [p.strip() for p in raw_prx.replace(",", "\n").replace(";", "\n").splitlines() if p.strip()]
        prx_list = []
        for item in raw_items:
            norm = normalize_proxy_line(item)
            if norm and norm not in prx_list:
                prx_list.append(norm)
        tg["proxies"] = prx_list
        tg["use_only_private_proxies"] = bool(self.var_only_private_proxies.get())
        self.txt_tg_proxies.delete("1.0", tk.END)
        self.txt_tg_proxies.insert("1.0", "\n".join(prx_list))

        with open(self.config_path, "w", encoding="utf-8") as f:
            json.dump(self.config, f, ensure_ascii=False, indent=2)

        self.reload_tokens_event.set()

    def _paste_vk_tokens_from_clipboard(self):
        try:
            clip = self.root.clipboard_get().strip()
        except Exception:
            messagebox.showwarning("Буфер обмена", "Буфер обмена пуст или не содержит текста.")
            return
        if not clip:
            return
        existing = self.txt_vk_tokens.get("1.0", tk.END).strip()
        self.txt_vk_tokens.insert(tk.END, ("\n" + clip) if existing else clip)

    def _test_paid_proxies_ui(self):
        raw_prx = self.txt_tg_proxies.get("1.0", tk.END)
        items = [p.strip() for p in raw_prx.replace(",", "\n").replace(";", "\n").splitlines() if p.strip()]
        if not items:
            messagebox.showinfo("Проверка прокси", "Вставьте хотя бы один прокси в поле справа (например, ip:port:login:password или socks5://login:password@ip:port).")
            return

        def worker():
            results = []
            for raw in items[:10]:
                norm = normalize_proxy_line(raw)
                ok, msg = test_proxy_live(norm, timeout=6.0)
                status_icon = "✅" if ok else "❌"
                results.append(f"{status_icon} {norm} -> {msg}")
            summary = "\n".join(results)
            self.root.after(0, lambda: messagebox.showinfo("Результат проверки прокси", summary))

        threading.Thread(target=worker, daemon=True).start()

    def _paste_proxies_from_clipboard(self):
        try:
            clip = self.root.clipboard_get().strip()
        except Exception:
            messagebox.showwarning("Буфер обмена", "Буфер обмена пуст или не содержит текста.")
            return
        if not clip:
            return
        existing = self.txt_tg_proxies.get("1.0", tk.END).strip()
        self.txt_tg_proxies.insert(tk.END, ("\n" + clip) if existing else clip)

    def switch_vk_token_now(self):
        accounts = [a for a in self.config.get("accounts", []) if a.get("token") and "ВСТАВЬТЕ" not in a.get("token")]
        if len(accounts) < 2:
            messagebox.showinfo(
                "Смена токена ВК",
                "Сейчас в настройках сохранен только 1 рабочий токен.\n\n"
                "Добавьте еще токены во вкладке 'Настройки системы' через кнопку '📋 Вставить из буфера' и сохраните."
            )
            return

        if self.worker_thread and self.worker_thread.is_alive():
            self.switch_token_event.set()
            self.log_message("[!] Запрос на смену токена ВК отправлен...")
        else:
            rotated = accounts[1:] + accounts[:1]
            self.config["accounts"] = rotated
            with open(self.config_path, "w", encoding="utf-8") as f:
                json.dump(self.config, f, ensure_ascii=False, indent=2)
            self._load_settings_to_ui()
            masked = rotated[0]["token"][:12] + "..."
            self.log_message(f"[VK-Токены] Активный стартовый токен переключен на: {masked}")
            messagebox.showinfo("Токен переключен", f"Следующий поиск начнется с токена:\n{masked}")

    def _browse_excel(self):
        path = filedialog.askopenfilename(
            title="Выберите Excel-файл со списком сотрудников",
            filetypes=[("Excel файлы", "*.xlsx *.xls"), ("Все файлы", "*.*")]
        )
        if path:
            self.var_excel_path.set(path)

    def _open_destructive_channels_file(self):
        os.makedirs("dictionaries", exist_ok=True)
        path = os.path.abspath("dictionaries/destructive_channels.txt")
        if not os.path.exists(path):
            with open(path, "w", encoding="utf-8") as f:
                f.write("# Список деструктивных каналов (VK / Telegram)\n")
        os.startfile(path)

    def _open_proxies_file(self):
        os.makedirs("dictionaries", exist_ok=True)
        path = os.path.abspath("dictionaries/proxies.txt")
        if not os.path.exists(path):
            with open(path, "w", encoding="utf-8") as f:
                f.write("# Список прокси для Telegram\n")
        os.startfile(path)

    def open_evidence_folder(self):
        os.makedirs("evidence", exist_ok=True)
        os.startfile(os.path.abspath("evidence"))

    def log_message(self, msg: str):
        self.log_queue.put(("log", str(msg)))

    def update_progress(self, current: int, total: int, status_text: str):
        ratio = (current / total) if total > 0 else 0.0
        self.log_queue.put(("progress", (ratio, f"{status_text} ({current}/{total})")))

    def notify_new_finding(self):
        self.log_queue.put(("finding", None))

    def _ask_user_input_from_thread(self, prompt_text: str) -> str:
        result_holder = []
        ev = threading.Event()

        def ask():
            ans = simpledialog.askstring("Авторизация Telegram", prompt_text, parent=self.root)
            result_holder.append(ans or "")
            ev.set()

        self.root.after(0, ask)
        ev.wait()
        return result_holder[0]

    def _poll_log_queue(self):
        try:
            while True:
                kind, payload = self.log_queue.get_nowait()
                if kind == "log":
                    self.txt_log.configure(state=tk.NORMAL)
                    self.txt_log.insert(tk.END, payload + "\n")
                    self.txt_log.see(tk.END)
                    self.txt_log.configure(state=tk.DISABLED)
                elif kind == "progress":
                    ratio, text = payload
                    if HAS_CTK:
                        self.progress_bar.set(max(0.0, min(1.0, ratio)))
                    else:
                        self.progress_var.set(ratio * 100.0)
                    self.lbl_status.config(text=text)
                elif kind == "finding":
                    self.refresh_all_views()
                elif kind == "done":
                    self._on_worker_finished(payload)
        except queue.Empty:
            pass
        self.root.after(150, self._poll_log_queue)

    def refresh_stats(self):
        if not os.path.exists("monitor_state.db"):
            return
        try:
            conn = sqlite3.connect("monitor_state.db")
            c = conn.cursor()
            total_emp = c.execute("SELECT COUNT(*) FROM employees").fetchone()[0]
            linked_vk = c.execute("SELECT COUNT(*) FROM employees WHERE vk_user_id IS NOT NULL").fetchone()[0]
            linked_tg = c.execute("SELECT COUNT(*) FROM employees WHERE tg_username IS NOT NULL OR tg_user_id IS NOT NULL").fetchone()[0]
            findings_cnt = c.execute("SELECT COUNT(*) FROM findings").fetchone()[0]
            conn.close()
            self.kpi_vars["total"].set(str(total_emp))
            self.kpi_vars["vk"].set(str(linked_vk))
            self.kpi_vars["tg"].set(str(linked_tg))
            self.kpi_vars["findings"].set(str(findings_cnt))
        except Exception:
            pass

    def refresh_findings_table(self):
        for row in self.tree.get_children():
            self.tree.delete(row)

        if not os.path.exists("monitor_state.db"):
            return

        sel_cat = self.var_filter_cat.get()
        sel_sev = self.var_filter_sev.get()
        sel_status = self.var_filter_status.get()
        search_q = self.var_search_q.get().strip().lower()

        try:
            conn = sqlite3.connect("monitor_state.db")
            c = conn.cursor()
            c.execute("""
                SELECT f.id, COALESCE(f.category, 'Прочие маркеры'), COALESCE(f.severity, 'Средний'),
                       COALESCE(f.status, 'Новый'), e.last_name, e.first_name, e.middle_name,
                       e.birth_date, e.department, f.risk_score,
                       f.source_type, f.source_url, f.matched_text, f.detected_at, f.evidence_path
                FROM findings f
                JOIN employees e ON f.employee_id = e.id
                ORDER BY f.detected_at DESC, f.id DESC
            """)
            rows = c.fetchall()
            conn.close()

            for r in rows:
                cat_val, sev_val, st_val = r[1], r[2], r[3]
                fio = f"{r[4]} {r[5]} {r[6]}".strip().title()
                dept = r[8] or ""

                if sel_cat != "Все категории" and cat_val != sel_cat:
                    continue
                if sel_sev == "Оперативные (Высокий+Средний)":
                    if sev_val not in ("Высокий", "Средний"):
                        continue
                elif sel_sev != "Все" and sev_val != sel_sev:
                    continue
                if sel_status != "Все" and st_val != sel_status:
                    continue
                if search_q and search_q not in fio.lower() and search_q not in dept.lower() and search_q not in (r[12] or "").lower():
                    continue

                row_tags = [r[14] or ""]
                if st_val == "Ложное срабатывание":
                    row_tags.append("false_pos")
                elif sev_val == "Высокий":
                    row_tags.append("high_risk")
                elif sev_val == "Средний":
                    row_tags.append("med_risk")

                self.tree.insert("", tk.END, values=(
                    r[0], cat_val, sev_val, st_val, fio, r[7], dept, f"{r[9]}%", r[10], r[11], r[12], r[13]
                ), tags=tuple(row_tags))
        except Exception:
            pass

    def refresh_dossier_table(self):
        for row in self.tree_dossier.get_children():
            self.tree_dossier.delete(row)

        if not os.path.exists("monitor_state.db"):
            return

        q = self.var_dossier_q.get().strip().lower()
        only_risk = self.var_only_risk.get()

        try:
            conn = sqlite3.connect("monitor_state.db")
            c = conn.cursor()
            c.execute("""
                SELECT e.id, COALESCE(e.total_risk_index, 0),
                       (SELECT COUNT(*) FROM findings f WHERE f.employee_id = e.id),
                       e.full_name, e.birth_date, e.department,
                       e.vk_user_id, e.vk_domain, e.vk_is_closed, e.vk_last_seen,
                       e.tg_username, e.vk_status_text
                FROM employees e
                ORDER BY COALESCE(e.total_risk_index, 0) DESC, e.vk_user_id DESC NULLS LAST, e.full_name ASC
            """)
            rows = c.fetchall()
            conn.close()

            for r in rows:
                emp_id, r_idx, f_cnt, full_name, bdate, dept, vk_id, vk_dom, is_cl, l_seen, tg_u, st_vk = r
                if only_risk and r_idx == 0 and not vk_id and not tg_u:
                    continue
                if q and q not in (full_name or "").lower() and q not in (dept or "").lower():
                    continue

                vk_str = f"vk.com/{vk_dom}" if vk_dom else (f"vk.com/id{vk_id}" if vk_id else "—")
                cl_str = "Закрыт" if is_cl else ("Открыт" if vk_id else "—")
                tg_str = f"@{tg_u}" if tg_u else "—"
                tags = ("high_risk",) if r_idx >= 15 else ()

                self.tree_dossier.insert("", tk.END, values=(
                    emp_id, r_idx, f_cnt, (full_name or "").title(), bdate or "", dept or "",
                    vk_str, cl_str, l_seen or "—", tg_str, st_vk or ""
                ), tags=tags)
        except Exception:
            pass

    def refresh_analytics_dashboard(self):
        if not os.path.exists("monitor_state.db"):
            return
        try:
            conn = sqlite3.connect("monitor_state.db")
            c = conn.cursor()
            total_emp = c.execute("SELECT COUNT(*) FROM employees").fetchone()[0]
            linked_vk = c.execute("SELECT COUNT(*) FROM employees WHERE vk_user_id IS NOT NULL").fetchone()[0]
            linked_tg = c.execute("SELECT COUNT(*) FROM employees WHERE tg_username IS NOT NULL OR tg_user_id IS NOT NULL").fetchone()[0]
            total_f = c.execute("SELECT COUNT(*) FROM findings").fetchone()[0]

            by_cat = c.execute("""
                SELECT COALESCE(category, 'Прочие маркеры'), COUNT(*), COUNT(DISTINCT employee_id)
                FROM findings GROUP BY category ORDER BY COUNT(*) DESC
            """).fetchall()

            by_dept = c.execute("""
                SELECT COALESCE(e.department, 'Не указано'), COUNT(*), COUNT(DISTINCT f.employee_id)
                FROM findings f JOIN employees e ON f.employee_id = e.id
                GROUP BY e.department ORDER BY COUNT(*) DESC LIMIT 20
            """).fetchall()

            top_emp = c.execute("""
                SELECT full_name, department, total_risk_index
                FROM employees WHERE total_risk_index > 0
                ORDER BY total_risk_index DESC LIMIT 15
            """).fetchall()
            conn.close()

            lines = [
                "==========================================================================",
                "  SENTINEL OSINT PRO — СВОДНАЯ АНАЛИТИКА И ОПЕРАТИВНАЯ ОБСТАНОВКА",
                "==========================================================================",
                f"  Всего сотрудников в базе:           {total_emp}",
                f"  Установлено профилей ВКонтакте:     {linked_vk}",
                f"  Склеено аккаунтов Telegram:         {linked_tg}",
                f"  Всего зафиксировано эпизодов:       {total_f}",
                "",
                "--- РАСПРЕДЕЛЕНИЕ ПО КАТЕГОРИЯМ УГРОЗЫ ---",
            ]
            for cat, cnt, u_emp in by_cat:
                lines.append(f"  • {cat:<38} | Эпизодов: {cnt:<5} | Сотрудников: {u_emp}")

            lines.append("")
            lines.append("--- РАСПРЕДЕЛЕНИЕ ПО УЧРЕЖДЕНИЯМ / ПОДРАЗДЕЛЕНИЯМ ---")
            for dept, cnt, u_emp in by_dept:
                lines.append(f"  • {str(dept):<38} | Эпизодов: {cnt:<5} | Сотрудников: {u_emp}")

            lines.append("")
            lines.append("--- ТОП-15 ОБЪЕКТОВ ПО СОВОКУПНОМУ ИНДЕКСУ РИСКА ---")
            for fname, dept, r_idx in top_emp:
                lines.append(f"  • {str(fname).title():<32} ({dept or '—':<15}) | Индекс риска: {r_idx}")

            self.txt_analytics.configure(state=tk.NORMAL)
            self.txt_analytics.delete("1.0", tk.END)
            self.txt_analytics.insert("1.0", "\n".join(lines))
            self.txt_analytics.configure(state=tk.DISABLED)
        except Exception:
            pass

    def _on_tree_double_click(self, event):
        selected = self.tree.selection()
        if not selected:
            return
        item = self.tree.item(selected[0])
        tags = item.get("tags", ())
        if tags and tags[0] and os.path.exists(tags[0]):
            os.startfile(tags[0])

    def start_monitoring(self, mode: str = "all"):
        if self.worker_thread and self.worker_thread.is_alive():
            messagebox.showinfo("Поиск уже идет", "Дождитесь завершения текущего сканирования или нажмите 'Остановить'.")
            return

        self._save_settings_from_ui()
        staff_path = self.config.get("staff_excel_path", "vygruzka_kadr.xlsx")
        if not os.path.exists(staff_path):
            messagebox.showerror("Ошибка", f"Файл списка сотрудников '{staff_path}' не найден!")
            return

        excel_password = None
        if is_excel_encrypted(staff_path):
            excel_password = simpledialog.askstring(
                "Зашифрованный файл",
                f"Файл '{os.path.basename(staff_path)}' защищен паролем.\nВведите пароль (расшифровка только в RAM):",
                show="*",
                parent=self.root
            )
            if not excel_password:
                return

        self.stop_event.clear()
        self._set_btn_enabled(self.btn_scan_vk, False)
        self._set_btn_enabled(self.btn_scan_tg, False)
        self._set_btn_enabled(self.btn_start, False)
        self._set_btn_enabled(self.btn_stop, True)
        if HAS_CTK:
            self.progress_bar.set(0)
        else:
            self.progress_var.set(0)

        mode_names = {"vk": "СКАН ВК", "tg": "СКАН TELEGRAM", "all": "ПОЛНЫЙ СКАН (ВК + TELEGRAM)"}
        self.lbl_status.config(text=f"Запуск модуля [{mode_names.get(mode, mode)}]...")
        self.lbl_side_status.config(text=f"● {mode_names.get(mode, mode)}", fg="#38BDF8")
        self.log_message(f"=== ЗАПУСК: {mode_names.get(mode, mode)} ===")

        self.worker_thread = threading.Thread(
            target=self._run_worker,
            args=(staff_path, excel_password, mode),
            daemon=True
        )
        self.worker_thread.start()

    def stop_monitoring(self):
        if self.worker_thread and self.worker_thread.is_alive():
            self.stop_event.set()
            self._set_btn_enabled(self.btn_stop, False)
            self.lbl_status.config(text="Остановка поиска по запросу пользователя...")
            self.lbl_side_status.config(text="● Остановка...", fg=self.C_AMBER)
            self.log_message("[!] Получена команда ОСТАНОВИТЬ. Завершаю текущую операцию...")

    def _run_worker(self, staff_path: str, excel_password: str, mode: str):
        db = DatabaseManager("monitor_state.db")
        try:
            count = db.sync_staff_from_excel(
                staff_path,
                col_map=self.config.get("excel_columns", {}),
                sheet_name=self.config.get("excel_sheet_name", 0),
                password=excel_password
            )
            excel_password = None
            self.log_message(f"Синхронизировано записей из Excel: {count}")
            self.notify_new_finding()

            analyzer = ContentAnalyzer(
                set(self.config.get("lemma_markers", [])),
                self.config.get("regex_markers", []),
                dict_paths=self.config.get("dictionaries", {}),
                use_ocr=self.config.get("use_ocr", False)
            )

            if mode in ("vk", "all") and not self.stop_event.is_set():
                run_vk_monitoring(
                    db, analyzer, self.config,
                    stop_event=self.stop_event,
                    switch_token_event=self.switch_token_event,
                    reload_tokens_event=self.reload_tokens_event,
                    log_fn=self.log_message,
                    progress_fn=self.update_progress,
                    finding_fn=self.notify_new_finding
                )

            if mode in ("tg", "all") and not self.stop_event.is_set():
                tg_cfg = dict(self.config.get("telegram", {"enabled": True}))
                tg_cfg["enabled"] = True
                cursor = db.conn.cursor()
                cursor.execute("SELECT id, first_name, last_name, full_name, birth_date FROM employees")
                all_staff = cursor.fetchall()
                self.update_progress(1, 1, "Telegram: сканирование каналов и комментариев")
                tg_monitor = TelegramMonitor(
                    tg_cfg, analyzer, db, save_evidence_bundle,
                    stop_event=self.stop_event,
                    log_fn=self.log_message,
                    code_prompt_fn=self._ask_user_input_from_thread
                )
                tg_monitor.run(all_staff)

            was_stopped = self.stop_event.is_set()
            self.log_queue.put(("done", was_stopped))
        except Exception as e:
            self.log_message(f"[ОШИБКА] {e}")
            self.log_queue.put(("done", True))
        finally:
            db.close()

    def _on_worker_finished(self, was_stopped: bool):
        self._set_btn_enabled(self.btn_scan_vk, True)
        self._set_btn_enabled(self.btn_scan_tg, True)
        self._set_btn_enabled(self.btn_start, True)
        self._set_btn_enabled(self.btn_stop, False)
        self.refresh_all_views()
        if was_stopped:
            self.lbl_status.config(text="Поиск остановлен пользователем. Прогресс сохранен.")
            self.lbl_side_status.config(text="● Остановлено", fg=self.C_AMBER)
            self.log_message("=== ПОИСК ОСТАНОВЛЕН ПОЛЬЗОВАТЕЛЕМ ===")
        else:
            if HAS_CTK:
                self.progress_bar.set(1.0)
            else:
                self.progress_var.set(100)
            self.lbl_status.config(text="Проверка успешно завершена.")
            self.lbl_side_status.config(text="● Готов к работе", fg=self.C_GREEN)
            self.log_message("=== ПРОВЕРКА ЗАВЕРШЕНА ===")

    def export_excel_manual(self):
        self.lbl_status.config(text="Формирование детализированного Excel-отчета в фоне...")

        def worker():
            report_path = export_findings_to_excel("monitor_state.db", log_fn=self.log_message)
            def done_ui():
                self.lbl_status.config(text="Готов к работе.")
                if report_path and os.path.exists(report_path):
                    messagebox.showinfo("Отчет готов", f"Детализированный Excel-отчет сформирован:\n{os.path.abspath(report_path)}")
                    os.startfile(os.path.abspath(report_path))
                else:
                    messagebox.showinfo("Нет данных", "В базе пока нет зафиксированных находок для выгрузки.")
            self.root.after(0, done_ui)

        threading.Thread(target=worker, daemon=True).start()


if __name__ == "__main__":
    if HAS_CTK:
        ctk.set_appearance_mode("dark")
        ctk.set_default_color_theme("blue")
        root = ctk.CTk()
    else:
        root = tk.Tk()
    app = ModernMonitorApp(root)
    root.mainloop()
