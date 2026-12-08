import os
import re
import socket
import asyncio
import ipaddress
import requests
from concurrent.futures import ThreadPoolExecutor, as_completed
from urllib.parse import quote, unquote, urlparse
from datetime import datetime, timedelta
from bs4 import BeautifulSoup
from telethon import TelegramClient
from telethon.errors import FloodWaitError
from telethon.tl.types import User
from analyzer import compute_image_phash_from_bytes, phash_similarity, INFORMATIONAL_CONTEXT_RE

PUBLIC_PROXY_FEEDS = [
    ("socks5", "https://raw.githubusercontent.com/monosans/proxy-list/main/proxies/socks5.txt"),
    ("socks5", "https://cdn.jsdelivr.net/gh/proxifly/free-proxy-list@main/proxies/protocols/socks5/data.txt"),
]


def normalize_proxy_line(raw_line: str, default_scheme: str = "socks5") -> str:
    """Нормализует URL, host:port, user:pass@host:port и host:port:user:pass.

    Возвращает пустую строку для некорректного адреса. Учетные данные кодируются
    как URL-компоненты, чтобы символы ``@``, ``:`` и пробелы не ломали парсер.
    """
    value = (raw_line or "").strip().strip('"').strip("'")
    if not value or value.startswith("#"):
        return ""

    scheme = (default_scheme or "socks5").lower()
    if scheme == "https":
        scheme = "http"
    if scheme not in ("socks5", "socks4", "http"):
        scheme = "socks5"

    if "://" in value:
        scheme_part, address = value.split("://", 1)
        scheme_part = scheme_part.lower().strip()
        if scheme_part not in ("socks5", "socks4", "http", "https"):
            return ""
        scheme = "http" if scheme_part == "https" else scheme_part
    else:
        address = value

    # Legacy provider format: host:port:user:password. IPv6 URLs should use
    # brackets and the regular URL format, e.g. socks5://[::1]:1080.
    if "@" not in address and not address.startswith("["):
        parts = address.split(":")
        if len(parts) == 4 and parts[1].isdigit():
            host, port, username, password = (part.strip() for part in parts)
            address = f"{quote(username, safe='')}:{quote(password, safe='')}@{host}:{port}"

    # Accept both user:pass@host:port and host:port@user:pass.
    if "@" in address:
        left, right = address.rsplit("@", 1)
        right_is_host = _proxy_host_port_is_valid(right)
        left_is_host = _proxy_host_port_is_valid(left)
        if right_is_host and not left_is_host:
            address = f"{left}@{right}"
        elif left_is_host and not right_is_host:
            address = f"{right}@{left}"
        else:
            # Standard URL order is credentials@host:port. Ambiguous forms
            # are rejected rather than silently routing to the wrong endpoint.
            return ""

    parsed = urlparse(f"{scheme}://{address}")
    try:
        port = parsed.port
    except ValueError:
        return ""
    if not parsed.hostname or not port or not 1 <= port <= 65535:
        return ""
    if parsed.hostname.lower() == "localhost":
        return ""
    try:
        if ipaddress.ip_address(parsed.hostname).is_loopback:
            return ""
    except ValueError:
        pass

    auth = ""
    if parsed.username is not None:
        auth = quote(unquote(parsed.username), safe="")
        if parsed.password is not None:
            auth += ":" + quote(unquote(parsed.password), safe="")
        auth += "@"
    host = parsed.hostname
    if ":" in host:  # IPv6 literal
        host = f"[{host}]"
    return f"{scheme}://{auth}{host}:{port}"


def _proxy_host_port_is_valid(value: str) -> bool:
    try:
        parsed = urlparse(f"//{value}")
        return bool(parsed.hostname and parsed.port and 1 <= parsed.port <= 65535)
    except ValueError:
        return False


def mask_proxy_url(proxy_url: str) -> str:
    """Safe display form: never expose proxy usernames or passwords in logs/UI."""
    try:
        parsed = urlparse(proxy_url)
        if not parsed.hostname or not parsed.port:
            return "<неверный адрес прокси>"
        host = f"[{parsed.hostname}]" if ":" in parsed.hostname else parsed.hostname
        return f"{parsed.scheme}://***@{host}:{parsed.port}" if parsed.username else f"{parsed.scheme}://{host}:{parsed.port}"
    except (TypeError, ValueError):
        return "<неверный адрес прокси>"


def requests_proxy_url(proxy_url: str) -> str:
    """For requests, use remote DNS with SOCKS where supported."""
    return proxy_url.replace("socks5://", "socks5h://", 1).replace("socks4://", "socks4a://", 1)


def test_proxy_live(proxy_url: str, timeout: float = 8.0) -> tuple[bool, str]:
    """Проверяет туннель через прокси HTTPS-запросом (это не заменяет Telegram handshake)."""
    norm = normalize_proxy_line(proxy_url)
    if not norm:
        return False, "Неверный формат адреса прокси"
    request_url = requests_proxy_url(norm)
    try:
        resp = requests.get(
            "https://api.ipify.org?format=json",
            proxies={"http": request_url, "https": request_url},
            timeout=timeout
        )
        resp.raise_for_status()
        ip_out = resp.json().get("ip")
        ipaddress.ip_address(ip_out)
        return True, f"HTTPS через прокси работает (внешний IP: {ip_out}; Telegram проверяется отдельно)"
    except Exception as e:
        return False, f"Проверка не пройдена ({type(e).__name__})"


def fetch_fresh_public_proxies(max_per_feed: int = 25, log_fn=print) -> list[str]:
    """Подтягивает публичные SOCKS5-кандидаты из открытых обновляемых списков."""
    fetched = []
    for proto, url in PUBLIC_PROXY_FEEDS:
        try:
            resp = requests.get(url, timeout=8)
            if resp.status_code == 200:
                count = 0
                for line in resp.text.splitlines():
                    item = line.strip()
                    if not item or item.startswith("#"):
                        continue
                    if "://" not in item:
                        item = f"{proto}://{item}"
                    if "127.0.0.1" in item or "localhost" in item:
                        continue
                    if item not in fetched:
                        fetched.append(item)
                        count += 1
                    if count >= max_per_feed:
                        break
        except Exception:
            continue
    if fetched:
        log_fn(f"[TG-Прокси] Из открытых баз получено свежих публичных прокси: {len(fetched)} шт.")
    return fetched


def load_proxy_pool(tg_config: dict, log_fn=print) -> tuple[list[str], list[str]]:
    """
    Возвращает кортеж (private_proxies, public_proxies):
      - private_proxies: платные/индивидуальные прокси из config.json (имеют наивысший приоритет)
      - public_proxies: резервный пул из dictionaries/proxies.txt и открытых списков (если не отключен)
    """
    private_proxies = []
    public_proxies = []

    def add_to(target_list: list[str], raw_p: str):
        norm = normalize_proxy_line(raw_p)
        if norm and norm not in private_proxies and norm not in public_proxies:
            target_list.append(norm)

    add_to(private_proxies, tg_config.get("proxy", ""))
    for p in tg_config.get("proxies", []):
        add_to(private_proxies, p)

    if not tg_config.get("use_only_private_proxies", False):
        proxies_file = tg_config.get("proxies_file", "dictionaries/proxies.txt")
        if proxies_file and os.path.exists(proxies_file):
            with open(proxies_file, "r", encoding="utf-8") as f:
                for line in f:
                    add_to(public_proxies, line)

        if tg_config.get("auto_fetch_public_proxies", True):
            for p in fetch_fresh_public_proxies(max_per_feed=25, log_fn=log_fn):
                add_to(public_proxies, p)

    return private_proxies, public_proxies


def parse_telethon_proxy(proxy_url: str):
    """Build Telethon's PySocks-compatible proxy tuple; reject invalid values."""
    norm = normalize_proxy_line(proxy_url)
    if not norm:
        raise ValueError("Некорректный адрес Telegram-прокси")
    parsed = urlparse(norm)
    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError("Некорректный порт прокси") from exc
    if not parsed.hostname or not port:
        raise ValueError("В адресе прокси должны быть указаны host и port")
    return (
        parsed.scheme,
        parsed.hostname,
        port,
        True,  # remote DNS resolution
        unquote(parsed.username) if parsed.username is not None else None,
        unquote(parsed.password) if parsed.password is not None else None,
    )


def _check_single_proxy_tcp(proxy_url: str, timeout: float = 3.5) -> tuple[str, float] | None:
    """Проверяет TCP-доступность публичного прокси и замеряет задержку (пинг)."""
    if "://" not in proxy_url:
        proxy_url = "socks5://" + proxy_url
    parsed = urlparse(proxy_url)
    if not parsed.hostname or not parsed.port:
        return None
    start = datetime.now().timestamp()
    try:
        with socket.create_connection((parsed.hostname, int(parsed.port)), timeout=timeout):
            latency = datetime.now().timestamp() - start
            return (proxy_url, latency)
    except Exception:
        return None


def filter_alive_proxies_fast(proxy_list: list[str], max_workers: int = 20, max_check: int = 25) -> list[str]:
    """Параллельно проверяет до max_check узлов прокси с увеличенным таймаутом 3.5 сек и сортирует по отклику."""
    if not proxy_list:
        return []
    subset = proxy_list[:max_check]
    alive = []
    with ThreadPoolExecutor(max_workers=max_workers) as executor:
        futures = {executor.submit(_check_single_proxy_tcp, p, 3.5): p for p in subset}
        for fut in as_completed(futures):
            try:
                res = fut.result()
                if res is not None:
                    alive.append(res)
            except Exception:
                continue
    alive.sort(key=lambda x: x[1])
    return [item[0] for item in alive]


# Маркеры негативного, агрессивного, дискредитирующего и протестного тона в комментариях
NEGATIVE_COMMENT_PATTERNS = [
    # Only explicit violent threats/imperatives are treated as a standalone
    # negative signal. Insults, criticism of authorities, and political terms
    # are not enough to create a finding by themselves.
    r"\b(убью|застрелю|расстреляю|взорву|подожгу|сожгу|повешу|нападу|"
    r"убей|застрели|расстреляй|взорвите|подожгите|сожгите|нападайте)\b",
    r"\b(убить|застрелить|расстрелять|взорвать|поджечь|сжечь|повесить)\s+"
    r"(тебя|его|ее|её|их|вас|сотрудник\w*|чиновник\w*)\b",
    r"\b(угрожаю\s+(тебе|ему|ей|им|вам)|убью\s+тебя|смерть\s+(тебе|им|вам))\b",
]
NEGATIVE_COMMENT_RE = [re.compile(p, re.IGNORECASE) for p in NEGATIVE_COMMENT_PATTERNS]


def analyze_negative_tone(text: str) -> tuple[bool, list[str]]:
    """Detect explicit threats; criticism, profanity, and reported quotes are not signals."""
    if not text or len(text.strip()) < 3 or INFORMATIONAL_CONTEXT_RE.search(text):
        return False, []
    hits = []
    for pat in NEGATIVE_COMMENT_RE:
        m = pat.search(text)
        if m:
            hits.append(f"НЕГАТИВ_ТОН:{m.group(0)}")
    return (len(hits) > 0), hits


class TelegramMonitor:
    def __init__(self, tg_config: dict, analyzer, db, save_evidence_fn,
                 stop_event=None, log_fn=print, code_prompt_fn=None):
        self.tg_config = tg_config
        self.enabled = tg_config.get("enabled", False)
        self.api_id = tg_config.get("api_id")
        self.api_hash = tg_config.get("api_hash")
        self.session_name = tg_config.get("session_name", "tg_monitor_session")
        self.channels = tg_config.get("monitor_channels", [])
        self.days_back = tg_config.get("days_back", 7)
        self.min_weight = tg_config.get("min_trigger_weight", 10)
        self.check_staff_mentions = tg_config.get("check_staff_mentions", True)
        self.fallback_web_parse = tg_config.get("fallback_web_parse", True)
        self.message_limit_per_channel = int(tg_config.get("message_limit_per_channel", 80))
        self.connect_timeout = max(5.0, float(tg_config.get("connect_timeout", 25.0)))
        self.request_timeout = max(5.0, float(tg_config.get("request_timeout", 25.0)))
        self.max_proxy_attempts = max(1, int(tg_config.get("max_proxy_attempts", 12)))

        self.analyzer = analyzer
        self.db = db
        self.save_evidence = save_evidence_fn
        self.stop_event = stop_event
        self.log = log_fn
        self.code_prompt_fn = code_prompt_fn
        self.alive_proxies_cache = []

    def _is_stopped(self) -> bool:
        return self.stop_event is not None and self.stop_event.is_set()

    async def _wait_interruptibly(self, seconds: float):
        deadline = asyncio.get_running_loop().time() + max(0.0, seconds)
        while not self._is_stopped():
            remaining = deadline - asyncio.get_running_loop().time()
            if remaining <= 0:
                return
            await asyncio.sleep(min(0.5, remaining))

    def _prepare_alive_proxies(self) -> list[str]:
        if not self.alive_proxies_cache:
            priv_list, pub_list = load_proxy_pool(self.tg_config, log_fn=self.log)
            private_check_count = min(len(priv_list), max(self.max_proxy_attempts * 4, 25))
            alive_priv = filter_alive_proxies_fast(
                priv_list, max_workers=15, max_check=private_check_count
            ) if priv_list else []
            if alive_priv:
                self.log(f"[TG-Прокси] TCP-доступны приватные прокси: {len(alive_priv)} из проверенных {private_check_count} (приоритет №1).")
            alive_pub = []
            if pub_list:
                self.log(f"[TG-Прокси] Проверка резервных публичных прокси (до 25 из {len(pub_list)})...")
                alive_pub = filter_alive_proxies_fast(pub_list, max_workers=20, max_check=25)
            self.alive_proxies_cache = alive_priv + alive_pub
            self.log(f"[TG-Прокси] TCP-проверку прошли: {len(self.alive_proxies_cache)}; пригодность для Telegram будет подтверждена реальным подключением.")
        return self.alive_proxies_cache

    def _allow_direct_fallback(self) -> bool:
        """Avoid silently bypassing a configured/private proxy after proxy failure."""
        if "allow_direct_fallback" in self.tg_config:
            return bool(self.tg_config["allow_direct_fallback"])
        has_configured_proxy = bool(self.tg_config.get("proxy") or self.tg_config.get("proxies"))
        return not (self.tg_config.get("use_only_private_proxies", False) or has_configured_proxy)

    async def _connect_with_proxy_failover(self) -> TelegramClient | None:
        alive_proxies = self._prepare_alive_proxies()
        candidates: list[str | None] = list(alive_proxies[:self.max_proxy_attempts])
        if self._allow_direct_fallback():
            candidates.append(None)
        if not candidates:
            self.log("[TG-Прокси] Нет доступных прокси; прямое подключение запрещено. Проверьте адрес, порт, авторизацию и allow_direct_fallback.")
            return None

        for idx, proxy_url in enumerate(candidates, start=1):
            if self._is_stopped():
                return None

            label = mask_proxy_url(proxy_url) if proxy_url else "Прямое подключение (разрешено настройкой)"
            self.log(f"[TG] Подключение #{idx}/{len(candidates)}: {label} (таймаут {int(self.connect_timeout)}с)...")
            try:
                proxy_tuple = parse_telethon_proxy(proxy_url) if proxy_url else None
            except ValueError as e:
                self.log(f"[TG-Прокси] Пропуск некорректного прокси {label}: {e}")
                continue

            client = None
            try:
                client = TelegramClient(
                    self.session_name,
                    int(self.api_id),
                    self.api_hash,
                    proxy=proxy_tuple,
                    connection_retries=1,
                    retry_delay=1,
                    timeout=int(self.connect_timeout),
                    request_retries=1
                )
                await asyncio.wait_for(client.connect(), timeout=self.connect_timeout)
                is_auth = await asyncio.wait_for(client.is_user_authorized(), timeout=self.request_timeout)
                if not is_auth:
                    if self.code_prompt_fn:
                        await client.start(
                            phone=lambda: self.code_prompt_fn("Введите номер телефона технического аккаунта Telegram (+7...):"),
                            code_callback=lambda: self.code_prompt_fn("Введите код подтверждения из Telegram:"),
                            password=lambda: self.code_prompt_fn("Введите облачный пароль 2FA Telegram (если есть):")
                        )
                    else:
                        await client.start()

                self.log(f"[TG] Успешное подключение через: {label}")
                return client
            except (asyncio.TimeoutError, TimeoutError):
                self.log(f"[TG] Таймаут подключения ({int(self.connect_timeout)}с) на узле '{label}'. Переключаюсь на следующий...")
            except Exception as e:
                self.log(f"[TG] Узел '{label}' недоступен ({type(e).__name__}). Переключаюсь на следующий...")

            if client is not None:
                try:
                    await asyncio.wait_for(client.disconnect(), timeout=5.0)
                except Exception:
                    pass

        return None

    def _run_web_fallback(self, staff_rows: list[tuple], combined_channels: list[str]):
        self.log("[TG-Web] Запуск резервного режима сканирования открытых каналов (t.me/s/...) через прокси...")
        alive_proxies = self._prepare_alive_proxies()
        proxy_pool = list(alive_proxies[:self.max_proxy_attempts])
        if self._allow_direct_fallback():
            proxy_pool.append("")
        if not proxy_pool:
            self.log("[TG-Web] Нет доступных прокси; прямой запрос запрещен настройкой.")
            return

        staff_lookup = {}
        for emp_id, first_name, last_name, full_name, birth_date in staff_rows:
            if first_name and last_name:
                staff_lookup[f"{last_name} {first_name}".lower()] = (emp_id, full_name)
                staff_lookup[f"{first_name} {last_name}".lower()] = (emp_id, full_name)

        proxy_idx = 0
        for ch_ref in combined_channels:
            if self._is_stopped():
                break
            ch_clean = str(ch_ref).strip()
            if not ch_clean or "example" in ch_clean:
                continue

            slug = re.sub(r"^.*(?:t\.me|telegram\.me)/(?:s/)?|^@", "", ch_clean).split("/")[0].split("?")[0]
            if not slug:
                continue

            web_url = f"https://t.me/s/{slug}"
            html = None
            for attempt in range(len(proxy_pool)):
                if self._is_stopped():
                    break
                cur_proxy = proxy_pool[(proxy_idx + attempt) % len(proxy_pool)]
                request_proxy = requests_proxy_url(cur_proxy) if cur_proxy else ""
                proxies_dict = {"http": request_proxy, "https": request_proxy} if request_proxy else None
                try:
                    resp = requests.get(
                        web_url,
                        headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"},
                        proxies=proxies_dict,
                        timeout=15
                    )
                    if resp.status_code == 200 and "tgme_widget_message" in resp.text:
                        html = resp.text
                        proxy_idx = (proxy_idx + attempt) % len(proxy_pool)
                        break
                except Exception:
                    continue

            if not html:
                self.log(f"[TG-Web] Пропуск @{slug}: ни один из проверенных прокси не отдал страницу.")
                continue

            self.log(f"[TG-Web] Просканирована веб-лента: @{slug}")
            soup = BeautifulSoup(html, "html.parser")
            messages = soup.find_all("div", class_="tgme_widget_message")[-self.message_limit_per_channel:]

            ch_destr = self.analyzer.is_destructive_channel(tg_username=slug, title=slug)

            for msg_div in messages:
                if self._is_stopped():
                    break
                data_post = msg_div.get("data-post", f"{slug}/0")
                msg_url = f"https://t.me/{data_post}"
                text_div = msg_div.find("div", class_="tgme_widget_message_text")
                text = text_div.get_text(separator=" ", strip=True) if text_div else ""
                if not text:
                    continue

                text_lower = text.lower()
                is_neg_tone, neg_hits = analyze_negative_tone(text)
                weight, hits, category, severity = self.analyzer.evaluate_text(text, is_group_meta=False)
                # Channel reputation is context, not proof that every post is
                # destructive. Require an independent text/threat signal first.
                if ch_destr and (weight >= self.min_weight or is_neg_tone):
                    weight += 5
                    hits.insert(0, f"БАЗА_КАНАЛОВ:{ch_destr}")
                    category = "Деструктивные сообщества и каналы"
                    severity = "Высокий"
                if is_neg_tone:
                    weight += 10
                    hits.extend(neg_hits)

                if weight >= self.min_weight:
                    for fio_pair, (eid, fname) in staff_lookup.items():
                        if fio_pair in text_lower:
                            event_uid = f"tg_web_{data_post.replace('/', '_')}_{eid}"
                            ev_path = self.save_evidence(fname, event_uid, {"url": msg_url, "text": text}, category=category)
                            summary = f"[TG Web @{slug} | {', '.join(hits)}] {text[:240]}"
                            if self.db.save_finding(eid, event_uid, "Telegram (Web-лента)", msg_url, summary, ev_path, 85, category=category, severity=severity, weight=weight):
                                self.log(f"   [+] TG-Web [{category}] {fname.title()} -> {msg_url}")

                if self.check_staff_mentions and (weight >= self.min_weight or is_neg_tone):
                    for fio_pair, (eid, fname) in staff_lookup.items():
                        if re.search(rf"(?<![а-яё]){re.escape(fio_pair)}(?![а-яё])", text_lower):
                            event_uid = f"tg_web_mention_{data_post.replace('/', '_')}_{eid}"
                            m_cat = category if weight >= self.min_weight else "Упоминания в СМИ/каналах"
                            m_sev = severity if weight >= self.min_weight else "Информационный"
                            m_w = weight if weight >= self.min_weight else 5
                            ev_path = self.save_evidence(fname, event_uid, {"url": msg_url, "text": text}, category=m_cat)
                            summary = f"[TG Упоминание @{slug}] {text[:240]}"
                            if self.db.save_finding(eid, event_uid, "Telegram (Упоминание)", msg_url, summary, ev_path, 85, category=m_cat, severity=m_sev, weight=m_w):
                                self.log(f"   [+] TG-Web [{m_cat}] {fname.title()} -> {msg_url}")

    async def _cross_link_staff_telegram(self, client: TelegramClient):
        cursor = self.db.conn.cursor()
        rows = cursor.execute("""
            SELECT id, full_name, vk_domain, vk_photo_phash, tg_username
            FROM employees
            WHERE vk_user_id IS NOT NULL AND tg_user_id IS NULL
              AND (tg_username IS NOT NULL OR vk_domain IS NOT NULL)
            LIMIT 25
        """).fetchall()

        for emp_id, full_name, vk_domain, vk_phash, tg_uname in rows:
            if self._is_stopped():
                break
            candidates = []
            if tg_uname:
                candidates.append(tg_uname.strip().lstrip("@"))
            if vk_domain and not vk_domain.startswith("id") and len(vk_domain) >= 5:
                if vk_domain not in candidates:
                    candidates.append(vk_domain)

            for cand in candidates:
                try:
                    ent = await asyncio.wait_for(client.get_entity(cand), timeout=self.request_timeout)
                    if isinstance(ent, User):
                        sim = 0.0
                        if vk_phash:
                            photo_bytes = await asyncio.wait_for(
                                client.download_profile_photo(ent, file=bytes),
                                timeout=self.request_timeout
                            )
                            if photo_bytes:
                                tg_phash = compute_image_phash_from_bytes(photo_bytes)
                                sim = phash_similarity(vk_phash, tg_phash)

                        if tg_uname or sim >= 82.0:
                            self.db.bind_tg_user(emp_id, ent.username or cand, ent.id)
                            msg = f"[TG-Склейка] Профиль @{ent.username or cand} привязан к {full_name.title()}"
                            if sim >= 82.0:
                                msg += f" (сходство аватарок ВК/TG: {sim}%)"
                            self.log(msg)
                            break
                except (asyncio.TimeoutError, TimeoutError):
                    self.log(f"[TG-Склейка] Таймаут при проверке @{cand}, пропускаю...")
                except Exception:
                    pass
                await asyncio.sleep(0.5)

    async def _scan_single_channel(self, client: TelegramClient, ch_clean: str,
                                   staff_lookup: dict, tg_id_lookup: dict, cutoff_date: datetime):
        """Сканирует канал с инкрементальным курсором и сохраняет его только после полного прохода."""
        entity = await asyncio.wait_for(client.get_entity(ch_clean), timeout=self.request_timeout)
        ch_title = getattr(entity, "title", ch_clean)
        ch_username = getattr(entity, "username", None)
        channel_key = str(entity.id)
        last_id = self.db.get_scan_cursor("telegram", channel_key)
        highest_id = last_id
        complete = False
        iter_kwargs = {"limit": self.message_limit_per_channel}
        if last_id:
            iter_kwargs["min_id"] = last_id
            self.log(f"[TG] Инкрементальная проверка {ch_title}: сообщения новее ID {last_id}.")
        else:
            self.log(f"[TG] Первичная проверка {ch_title}: окно до {self.days_back} дн.")
        self.log(f"[TG] Проверка канала/чата: {ch_title} ({ch_clean}, лимит {self.message_limit_per_channel} сообщ.)...")

        it = client.iter_messages(entity, **iter_kwargs).__aiter__()
        while True:
            if self._is_stopped():
                break
            try:
                msg = await asyncio.wait_for(it.__anext__(), timeout=self.request_timeout)
            except StopAsyncIteration:
                complete = True
                break
            except FloodWaitError as exc:
                wait_seconds = max(1, int(getattr(exc, "seconds", 1))) + 1
                self.log(f"[TG] Сервер запросил паузу {wait_seconds} сек.; ожидаю перед продолжением.")
                await self._wait_interruptibly(wait_seconds)
                continue
            except (asyncio.TimeoutError, TimeoutError):
                self.log(f"[TG] Таймаут чтения ленты канала '{ch_title}' — курсор не изменен.")
                break

            if getattr(msg, "id", None) is not None:
                highest_id = max(highest_id, int(msg.id))
            if msg.date and msg.date < cutoff_date:
                complete = True
                break
            text = msg.message or ""
            if not text.strip():
                continue

            msg_url = f"https://t.me/{ch_username}/{msg.id}" if ch_username else f"tg://channel/{entity.id}/{msg.id}"
            text_lower = text.lower()

            ch_destr = self.analyzer.is_destructive_channel(tg_username=ch_username or "", title=ch_title)
            fwd_destr = None
            if msg.fwd_from and getattr(msg.fwd_from, "from_name", None):
                fwd_destr = self.analyzer.is_destructive_channel(title=msg.fwd_from.from_name)

            is_comment_or_reply = bool(getattr(msg, "reply_to", None))
            is_neg_tone, neg_hits = analyze_negative_tone(text)

            weight, hits, category, severity = self.analyzer.evaluate_text(text, is_group_meta=False)
            # A known channel/repost is context only. Do not turn an ordinary
            # message into a finding solely because of its source.
            if ch_destr and (weight >= self.min_weight or is_neg_tone):
                weight += 5
                hits.insert(0, f"БАЗА_КАНАЛОВ:{ch_destr}")
                category = "Деструктивные сообщества и каналы"
                severity = "Высокий"
            if fwd_destr and (weight >= self.min_weight or is_neg_tone):
                weight += 5
                hits.insert(0, f"РЕПОСТ_ИЗ_ДЕСТРУКТИВНОГО_КАНАЛА:{fwd_destr}")
                category = "Деструктивные сообщества и каналы"
                severity = "Высокий"

            if is_neg_tone:
                weight += 10
                hits.extend(neg_hits)
                if category == "Прочие маркеры":
                    category = "Упоминания в СМИ/каналах"
                severity = "Средний" if weight < 15 else "Высокий"

            author_emp = None
            if msg.sender:
                if getattr(msg.sender, "id", None) in tg_id_lookup:
                    author_emp = tg_id_lookup[msg.sender.id]
                elif getattr(msg.sender, "username", None) and msg.sender.username.lower() in tg_id_lookup:
                    author_emp = tg_id_lookup[msg.sender.username.lower()]
                elif isinstance(msg.sender, User):
                    s_first = (msg.sender.first_name or "").strip().lower()
                    s_last = (msg.sender.last_name or "").strip().lower()
                    pair = f"{s_last} {s_first}".strip()
                    if pair in staff_lookup:
                        author_emp = staff_lookup[pair]

            # 1. Негативные или деструктивные комментарии/сообщения самого сотрудника
            if author_emp and (weight >= self.min_weight or is_neg_tone):
                a_eid, a_fname = author_emp
                ev_kind = "Telegram (Комментарий)" if is_comment_or_reply else "Telegram (Пост/Чат)"
                ev_cat = category if weight >= self.min_weight else "Упоминания в СМИ/каналах"
                ev_sev = severity if (weight >= self.min_weight or is_neg_tone) else "Средний"
                ev_w = max(weight, 10)
                event_uid = f"tg_author_{entity.id}_{msg.id}_{a_eid}"
                raw_dump = {
                    "platform": "telegram_comment_or_post",
                    "is_reply_comment": is_comment_or_reply,
                    "negative_tone": is_neg_tone,
                    "category": ev_cat,
                    "severity": ev_sev,
                    "channel": ch_title,
                    "message_id": msg.id,
                    "date": str(msg.date),
                    "sender_id": getattr(msg.sender, "id", None),
                    "text": text
                }
                ev_path = self.save_evidence(a_fname, event_uid, raw_dump, category=ev_cat)
                summary = f"[TG {ev_kind} | {ch_title} | {', '.join(hits or ['НЕГАТИВ_КОММЕНТАРИЙ'])}] {text[:250]}"
                is_new = self.db.save_finding(
                    a_eid, event_uid, ev_kind,
                    msg_url, summary, ev_path, 92,
                    category=ev_cat, severity=ev_sev, weight=ev_w
                )
                if is_new:
                    self.log(f"   [+] TG [{ev_cat}] Комментарий/сообщение {a_fname.title()} -> {msg_url}")

            # 2. Деструктивные посты/комментарии с упоминанием ФИО сотрудника
            if weight >= self.min_weight:
                matched_emp_id = None
                matched_emp_name = None
                for fio_pair, (eid, fname) in staff_lookup.items():
                    if fio_pair in text_lower:
                        matched_emp_id = eid
                        matched_emp_name = fname
                        break

                if matched_emp_id:
                    event_uid = f"tg_post_{entity.id}_{msg.id}_{matched_emp_id}"
                    raw_dump = {
                        "platform": "telegram",
                        "category": category,
                        "severity": severity,
                        "channel": ch_title,
                        "message_id": msg.id,
                        "date": str(msg.date),
                        "sender_id": getattr(msg.sender, "id", None),
                        "text": text
                    }
                    ev_path = self.save_evidence(matched_emp_name, event_uid, raw_dump, category=category)
                    summary = f"[TG Канал: {ch_title} | {', '.join(hits)}] {text[:250]}"
                    is_new = self.db.save_finding(
                        matched_emp_id, event_uid, "Telegram (Пост/Чат)",
                        msg_url, summary, ev_path, 90,
                        category=category, severity=severity, weight=weight
                    )
                    if is_new:
                        self.log(f"   [+] TG [{category}] {matched_emp_name.title()} -> {msg_url}")

            # 3. Упоминания ФИО сотрудника ТОЛЬКО в деструктивном/негативном контексте (без нейтральной новостной хроники)
            if self.check_staff_mentions and (weight >= self.min_weight or is_neg_tone):
                for fio_pair, (eid, fname) in staff_lookup.items():
                    if re.search(rf"(?<![а-яё]){re.escape(fio_pair)}(?![а-яё])", text_lower):
                        event_uid = f"tg_mention_{entity.id}_{msg.id}_{eid}"
                        m_cat = category if weight >= self.min_weight else "Деструктивные комментарии и призывы"
                        m_sev = severity if weight >= self.min_weight else "Высокий"
                        m_w = max(weight, 14)
                        raw_dump = {
                            "platform": "telegram_destructive_mention",
                            "is_reply_comment": is_comment_or_reply,
                            "negative_tone": is_neg_tone,
                            "category": m_cat,
                            "severity": m_sev,
                            "channel": ch_title,
                            "message_id": msg.id,
                            "date": str(msg.date),
                            "matched_fio": fio_pair,
                            "text": text
                        }
                        ev_path = self.save_evidence(fname, event_uid, raw_dump, category=m_cat)
                        summary = f"[TG ДЕСТРУКТИВ ({', '.join(hits)}) | Канал: {ch_title}] {text[:250]}"
                        is_new = self.db.save_finding(
                            eid, event_uid, "Telegram (Деструктив/Упоминание)",
                            msg_url, summary, ev_path, 90,
                            category=m_cat, severity=m_sev, weight=m_w
                        )
                        if is_new:
                            self.log(f"   [+] TG [{m_cat}] {fname.title()} в {ch_title} -> {msg_url}")

        if complete and not self._is_stopped() and highest_id > last_id:
            self.db.set_scan_cursor("telegram", channel_key, highest_id)
            self.log(f"[TG] Курсор канала сохранен: {highest_id}.")

    async def _run_async(self, staff_rows: list[tuple]):
        if self._is_stopped():
            return

        combined_channels = list(dict.fromkeys(
            list(self.channels) + self.analyzer.destructive_channels.get("tg_handles", [])
        ))

        if not self.api_id or not self.api_hash or str(self.api_id) == "0":
            self.log("[TG] Не указан api_id/api_hash — запускаю резервный веб-парсер t.me/s/ через прокси.")
            if self.fallback_web_parse:
                self._run_web_fallback(staff_rows, combined_channels)
            return

        client = await self._connect_with_proxy_failover()
        if client is None:
            self.log("[TG] Не удалось подключиться через Telethon ни по одному прокси (таймаут/блокировка).")
            if self.fallback_web_parse and not self._is_stopped():
                self._run_web_fallback(staff_rows, combined_channels)
            return

        try:
            await self._cross_link_staff_telegram(client)

            staff_lookup = {}
            tg_id_lookup = {}
            cursor = self.db.conn.cursor()
            linked_tg_rows = cursor.execute(
                "SELECT id, full_name, tg_user_id, tg_username FROM employees WHERE tg_user_id IS NOT NULL OR tg_username IS NOT NULL"
            ).fetchall()
            for eid, fname, tid, tuname in linked_tg_rows:
                if tid:
                    tg_id_lookup[int(tid)] = (eid, fname)
                if tuname:
                    tg_id_lookup[tuname.lower().lstrip("@")] = (eid, fname)

            for emp_id, first_name, last_name, full_name, birth_date in staff_rows:
                if first_name and last_name:
                    staff_lookup[f"{last_name} {first_name}".lower()] = (emp_id, full_name)
                    staff_lookup[f"{first_name} {last_name}".lower()] = (emp_id, full_name)

            cutoff_date = datetime.now().astimezone() - timedelta(days=self.days_back)

            for ch_ref in combined_channels:
                if self._is_stopped():
                    self.log("[TG] Поиск остановлен по команде пользователя.")
                    break

                ch_clean = str(ch_ref).strip()
                if not ch_clean or "example" in ch_clean:
                    continue
                try:
                    await self._scan_single_channel(client, ch_clean, staff_lookup, tg_id_lookup, cutoff_date)
                    await asyncio.sleep(0.8)
                except (asyncio.TimeoutError, TimeoutError):
                    self.log(f"[TG] Таймаут при обращении к каналу '{ch_clean}' ({int(self.request_timeout)}с) — пропускаю.")
                except Exception as e:
                    self.log(f"[TG] Пропуск канала '{ch_clean}': {type(e).__name__}: {e}")
        finally:
            try:
                await asyncio.wait_for(client.disconnect(), timeout=5.0)
            except Exception:
                pass

    def run(self, staff_rows: list[tuple]):
        if not self.enabled or self._is_stopped():
            return
        try:
            asyncio.run(self._run_async(staff_rows))
        except (asyncio.TimeoutError, TimeoutError):
            self.log("[TG] Операция Telegram прервана по таймауту (TimeoutError). Прогресс сохранен.")
        except Exception as e:
            self.log(f"[TG] Ошибка модуля Telegram ({type(e).__name__}): {e}")
