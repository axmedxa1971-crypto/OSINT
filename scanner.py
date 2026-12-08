import os
import re
import json
import time
import random
import getpass
import sqlite3
import requests
import vk_api
import pandas as pd
import msoffcrypto
from datetime import datetime
from openpyxl.styles import Font, PatternFill, Alignment, Border, Side
from openpyxl.utils import get_column_letter
from openpyxl.chart import BarChart, Reference
from openpyxl.worksheet.datavalidation import DataValidation

from db_manager import DatabaseManager
from analyzer import (
    ContentAnalyzer,
    compute_image_phash_from_url,
    extract_exif_metadata,
    extract_telegram_handles,
)
from telegram_scanner import TelegramMonitor, normalize_proxy_line

EVIDENCE_DIR = "evidence"


DEFAULT_CONFIG = {
    "accounts": [{"token": "", "proxy": ""}],
    "city_id": 73,
    "use_ocr": False,
    "recheck_days": 7,
    "min_trigger_weight": 10,
    "search_delay_min": 4.0,
    "search_delay_max": 6.5,
    "max_search_per_run": 150,
    "institution_group_ids": [182534307, 60112582, 38582682, 47350356, 15755094, 24334785, 54767216],
    "monitor_vk_comments_groups": [60112582, 38582682, 47350356],
    "toxic_vk_ids": [],
    "staff_excel_path": "vygruzka_kadr.xlsx",
    "excel_sheet_name": 0,
    "excel_columns": {
        "last_name": "Фамилия",
        "first_name": "Имя",
        "middle_name": "Отчество",
        "birth_date": "Дата рождения",
        "department": "Учреждение"
    },
    "dictionaries": {
        "organizations_file": "dictionaries/organizations.txt",
        "books_file": "dictionaries/books_materials.txt",
        "keywords_file": "dictionaries/keywords_lemmas.txt",
        "urls_file": "dictionaries/banned_urls.txt",
        "stopwords_file": "dictionaries/channel_stopwords.txt",
        "destructive_channels_file": "dictionaries/destructive_channels.txt"
    },
    "banned_group_ids": [],
    "lemma_markers": [],
    "regex_markers": [],
    "semantic_filter": {
        "enabled": True,
        "base_url": "http://127.0.0.1:11434",
        "model": "qwen2.5:3b",
        "auto_start_server": True,
        "timeout_seconds": 45,
        "min_irrelevant_confidence": 0.85,
        "max_calls_per_run": 100
    },
    "telegram": {
        "enabled": True,
        "api_id": 2040,
        "api_hash": "b18441a1ff607e10a989891a5462e627",
        "proxies_file": "dictionaries/proxies.txt",
        "auto_fetch_public_proxies": True,
        "proxies": [],
        "fallback_web_parse": True,
        "session_name": "tg_monitor_session",
        "days_back": 7,
        "min_trigger_weight": 10,
        "check_staff_mentions": True,
        "monitor_channels": ["@krsk_chp", "@krasnoyarsk_news24", "@tvknew", "@ngs24_krsk", "@prmira_news"]
    }
}


def load_config(config_path: str = "config.json") -> dict:
    if not os.path.exists(config_path):
        with open(config_path, "w", encoding="utf-8") as f:
            json.dump(DEFAULT_CONFIG, f, ensure_ascii=False, indent=2)
        return json.loads(json.dumps(DEFAULT_CONFIG))
    try:
        with open(config_path, "r", encoding="utf-8") as cfg_file:
            return json.load(cfg_file)
    except Exception:
        # Если в config.json была допущена синтаксическая ошибка при ручном редактировании — создаем резервную копию и восстанавливаем шаблон
        try:
            os.replace(config_path, config_path + ".broken_backup")
        except Exception:
            pass
        with open(config_path, "w", encoding="utf-8") as f:
            json.dump(DEFAULT_CONFIG, f, ensure_ascii=False, indent=2)
        return json.loads(json.dumps(DEFAULT_CONFIG))


class AccountPool:
    def __init__(self, config: dict, log_fn=print, switch_event=None, reload_event=None, config_path: str = "config.json"):
        self.log = log_fn
        self.switch_event = switch_event
        self.reload_event = reload_event
        self.config_path = config_path
        self.slots = []
        self.clients = []
        self.index = 0
        self.load_from_config(config)

    def load_from_config(self, config: dict):
        new_slots = []
        for acc in config.get("accounts", []):
            tok = (acc.get("token") or "").strip()
            if tok and "ВСТАВЬТЕ" not in tok:
                new_slots.append({"token": tok, "proxy": (acc.get("proxy") or "").strip()})

        for tok in config.get("vk_tokens", []):
            t = (tok or "").strip()
            if t and "ВСТАВЬТЕ" not in t and not any(s["token"] == t for s in new_slots):
                new_slots.append({"token": t, "proxy": ""})

        self.slots = new_slots
        self.clients = []
        for slot in self.slots:
            sess = requests.Session()
            if slot["proxy"]:
                p_url = normalize_proxy_line(slot["proxy"], default_scheme="http")
                if p_url:
                    sess.proxies.update({"http": p_url, "https": p_url})
            vk_sess = vk_api.VkApi(token=slot["token"], session=sess)
            self.clients.append(vk_sess.get_api())
        self.index = 0

    def check_live_controls(self):
        """Проверяет запросы из GUI на горячую перезагрузку токенов/прокси или принудительное переключение токена."""
        if self.reload_event is not None and self.reload_event.is_set():
            self.reload_event.clear()
            fresh_cfg = load_config(self.config_path)
            self.load_from_config(fresh_cfg)
            self.log(f"[VK-Токены] Список токенов и прокси обновлен на лету (активных аккаунтов: {len(self.clients)}).")

        if self.switch_event is not None and self.switch_event.is_set():
            self.switch_event.clear()
            if len(self.clients) > 1:
                self.index = (self.index + 1) % len(self.clients)
                masked = self.slots[self.index]["token"][:10] + "..."
                self.log(f"[VK-Токены] Принудительное переключение на аккаунт #{self.index + 1} ({masked}).")
            elif len(self.clients) == 1:
                self.log("[VK-Токены] В пуле указан только 1 токен. Добавьте еще токены во вкладке 'Настройки' для переключения.")

    def has_accounts(self) -> bool:
        return len(self.clients) > 0

    def get_any_api(self):
        """Return the active client without round-robin token rotation."""
        self.check_live_controls()
        return self.clients[self.index]

    def get_search_api(self):
        """Use the selected client; rate-limit errors are handled by waiting, not account rotation."""
        self.check_live_controls()
        if not self.clients:
            return None, None
        return self.index, self.clients[self.index]


def is_excel_encrypted(filepath: str) -> bool:
    try:
        with open(filepath, "rb") as f:
            office_file = msoffcrypto.OfficeFile(f)
            return office_file.is_encrypted()
    except Exception:
        return False


def save_evidence_bundle(emp_name: str, event_uid: str, raw_data: dict,
                         image_urls: list[str] = None, category: str = "Прочие маркеры") -> str:
    safe_cat_dir = "".join(c if c.isalnum() or c in (" ", "_", "-") else "_" for c in category).strip()
    safe_emp_dir = "".join(c if c.isalnum() or c in (" ", "_") else "_" for c in emp_name).strip()
    target_dir = os.path.join(EVIDENCE_DIR, safe_cat_dir, safe_emp_dir, event_uid.replace(":", "_"))
    os.makedirs(target_dir, exist_ok=True)

    exif_collected = {}
    if image_urls:
        for idx, url in enumerate(image_urls, start=1):
            try:
                img_data = requests.get(url, timeout=10).content
                with open(os.path.join(target_dir, f"img_{idx}.jpg"), "wb") as img_f:
                    img_f.write(img_data)
                exif = extract_exif_metadata(img_data)
                if exif:
                    exif_collected[f"img_{idx}.jpg"] = exif
            except Exception:
                pass

    if exif_collected:
        raw_data["extracted_exif"] = exif_collected

    json_path = os.path.join(target_dir, "api_dump.json")
    with open(json_path, "w", encoding="utf-8") as f:
        json.dump(raw_data, f, ensure_ascii=False, indent=2)

    return os.path.abspath(target_dir)


def calculate_match_score(user_info: dict, birth_date_db: str) -> int:
    score = 50
    bdate_vk = user_info.get("bdate", "")
    if bdate_vk and birth_date_db:
        db_parts = birth_date_db.split(".")
        vk_parts = bdate_vk.split(".")
        if len(db_parts) >= 2 and len(vk_parts) >= 2:
            if int(db_parts[0]) == int(vk_parts[0]) and int(db_parts[1]) == int(vk_parts[1]):
                score += 30
                if len(db_parts) == 3 and len(vk_parts) == 3 and db_parts[2] == vk_parts[2]:
                    score += 20
    return score


def get_best_photo_urls(attachments: list[dict]) -> list[str]:
    urls = []
    for att in attachments or []:
        if att.get("type") == "photo":
            sizes = att.get("photo", {}).get("sizes", [])
            if sizes:
                best = max(sizes, key=lambda s: s.get("width", 0) * s.get("height", 0))
                if best.get("url"):
                    urls.append(best["url"])
    return urls


def interruptible_sleep(seconds: float, stop_event=None):
    if stop_event is None:
        time.sleep(seconds)
        return
    end_time = time.time() + seconds
    while time.time() < end_time:
        if stop_event.is_set():
            return
        time.sleep(min(0.15, end_time - time.time()))


def vk_rate_limit_backoff(error, retry_number: int) -> float | None:
    """Return a bounded wait for VK throttling errors; never switch accounts to evade a limit."""
    base_delays = {6: 2.0, 9: 60.0, 29: 60.0}
    code = getattr(error, "code", None)
    if code not in base_delays:
        return None
    retry_after = getattr(error, "retry_after", None)
    if retry_after is not None:
        try:
            return min(900.0, max(1.0, float(retry_after)))
        except (TypeError, ValueError):
            pass
    base = base_delays[code]
    return min(900.0, base * (2 ** max(0, retry_number - 1))) + random.uniform(0.0, 1.5)


def harvest_ids_from_institution_groups(db: DatabaseManager, pool: AccountPool, config: dict,
                                        stop_event=None, log_fn=print):
    group_ids = config.get("institution_group_ids", [])
    valid_groups = [g for g in group_ids if str(g).strip() and str(g) != "123456789"]
    if not valid_groups:
        return

    staff_index = db.get_all_staff_index()
    if not staff_index:
        return

    log_fn(f"[VK-Группы] Сверка участников по {len(valid_groups)} сообществам (без траты лимита поиска)...")
    matched_total = 0

    for gid in valid_groups:
        if stop_event and stop_event.is_set():
            break
        offset = 0
        while True:
            if stop_event and stop_event.is_set():
                break
            try:
                vk = pool.get_any_api()
                res = vk.groups.getMembers(group_id=gid, fields="bdate,city,domain,is_closed", offset=offset, count=1000)
                items = res.get("items", [])
                if not items:
                    break

                for member in items:
                    f_name = (member.get("first_name") or "").strip().lower()
                    l_name = (member.get("last_name") or "").strip().lower()
                    candidates = staff_index.get((l_name, f_name), [])
                    for emp_id, full_name, bdate in candidates:
                        score = calculate_match_score(member, bdate)
                        if score >= 80:
                            db.bind_vk_user(
                                emp_id, member["id"], score,
                                domain=member.get("domain", ""),
                                is_closed=member.get("is_closed", False)
                            )
                            matched_total += 1

                offset += len(items)
                if offset >= res.get("count", 0):
                    break
                interruptible_sleep(0.4, stop_event)
            except vk_api.exceptions.ApiError as e:
                log_fn(f"[VK-Группы] Пропуск группы {gid}: {e}")
                break

    log_fn(f"[VK-Группы] Привязано профилей напрямую из групп: {matched_total}")


def scan_vk_public_comments_and_likes(vk, db: DatabaseManager, analyzer: ContentAnalyzer, config: dict,
                                      stop_event=None, log_fn=print, finding_fn=None):
    """
    МОДУЛЬ СЕУС — Учет реакций и комментариев в отслеживаемых пабликах ВК:
    Проверяет комментарии и лайки под последними постами в заданных сообществах на совпадение с vk_user_id сотрудников.
    """
    watch_groups = config.get("monitor_vk_comments_groups", [])
    if not watch_groups:
        return

    cursor = db.conn.cursor()
    vk_rows = cursor.execute("SELECT id, full_name, vk_user_id FROM employees WHERE vk_user_id IS NOT NULL").fetchall()
    if not vk_rows:
        return

    vk_map = {int(uid): (eid, fname) for eid, fname, uid in vk_rows}
    min_weight = config.get("min_trigger_weight", 10)
    log_fn(f"[VK-Комментарии] Проверка активности сотрудников в {len(watch_groups)} отслеживаемых сообществах...")

    for gid in watch_groups:
        if stop_event and stop_event.is_set():
            break
        owner_id = -abs(int(gid))
        try:
            wall = vk.wall.get(owner_id=owner_id, count=15)
            for post in wall.get("items", []):
                if stop_event and stop_event.is_set():
                    break
                post_id = post["id"]
                post_text = post.get("text", "")
                p_weight, p_hits, p_cat, p_sev = analyzer.evaluate_text(post_text)

                # 1. Проверяем комментарии под постом
                if post.get("comments", {}).get("count", 0) > 0:
                    try:
                        comms = vk.wall.getComments(owner_id=owner_id, post_id=post_id, count=100)
                        for c in comms.get("items", []):
                            from_id = c.get("from_id")
                            if from_id in vk_map:
                                emp_id, full_name = vk_map[from_id]
                                c_text = c.get("text", "")
                                c_w, c_hits, c_cat, c_sev = analyzer.evaluate_text(c_text)
                                # Не трактуем нейтральный «спасибо/согласен» как сигнал
                                # только из-за текста родительского поста: комментарий
                                # должен сам пройти порог релевантности.
                                if c_w >= min_weight:
                                    final_cat = c_cat
                                    final_sev = c_sev
                                    final_w = c_w
                                    event_uid = f"vk_comm_{owner_id}_{post_id}_{c['id']}"
                                    ev_path = save_evidence_bundle(full_name, event_uid, c, category=final_cat)
                                    comm_url = f"https://vk.com/wall{owner_id}_{post_id}?reply={c['id']}"
                                    summary = f"[Комментарий в группе | {', '.join(c_hits or p_hits)}] {c_text[:220]}"
                                    if db.save_finding(emp_id, event_uid, "VK (Комментарий)", comm_url, summary, ev_path, 95, category=final_cat, severity=final_sev, weight=final_w):
                                        log_fn(f"   [+] VK КОММЕНТАРИЙ [{final_cat}]: {full_name.title()} -> {comm_url}")
                                        if finding_fn:
                                            finding_fn()
                    except vk_api.exceptions.ApiError:
                        pass

                # 2. Если сам пост в паблике деструктивный — проверяем, не лайкнул ли его кто-то из сотрудников
                if p_weight >= min_weight and post.get("likes", {}).get("count", 0) > 0:
                    try:
                        likes = vk.likes.getList(type="post", owner_id=owner_id, item_id=post_id, count=1000)
                        for uid in likes.get("items", []):
                            if uid in vk_map:
                                emp_id, full_name = vk_map[uid]
                                event_uid = f"vk_like_{owner_id}_{post_id}_{uid}"
                                ev_path = save_evidence_bundle(full_name, event_uid, post, category=p_cat)
                                post_url = f"https://vk.com/wall{owner_id}_{post_id}"
                                summary = f"[Лайк под деструктивным постом | {', '.join(p_hits)}] {post_text[:220]}"
                                if db.save_finding(emp_id, event_uid, "VK (Лайк)", post_url, summary, ev_path, 90, category=p_cat, severity=p_sev, weight=p_weight):
                                    log_fn(f"   [+] VK ЛАЙК [{p_cat}]: {full_name.title()} -> {post_url}")
                                    if finding_fn:
                                        finding_fn()
                    except vk_api.exceptions.ApiError:
                        pass
                interruptible_sleep(0.35, stop_event)
        except vk_api.exceptions.ApiError:
            pass


def inspect_vk_profile_via_execute(vk, db: DatabaseManager, analyzer: ContentAnalyzer,
                                   emp_id: int, full_name: str, user_id: int, score: int,
                                   min_weight: int, banned_group_ids: set, toxic_vk_ids: set,
                                   stop_event=None, log_fn=print, finding_fn=None):
    """
    Пакетный опрос досье ВК через API.execute за 1 запрос:
      1. Карточка профиля (status, about, site, domain, last_seen, photo_200, is_closed)
      2. Подписки (200 групп)
      3. Стена (30 постов)
      4. Список друзей (до 1000 ID для проверки графа связей с toxic_vk_ids)
    """
    profile_url = f"https://vk.com/id{user_id}"
    vkscript = f"""
        var info = API.users.get({{"user_ids": {user_id}, "fields": "domain,status,about,site,last_seen,photo_200,is_closed"}});
        var subs = API.users.getSubscriptions({{"user_id": {user_id}, "extended": 1, "count": 200, "fields": "status,deactivated"}});
        var wall = API.wall.get({{"owner_id": {user_id}, "count": 30}});
        var friends = API.friends.get({{"user_id": {user_id}, "count": 1000}});
        return {{"info": info, "subs": subs, "wall": wall, "friends": friends}};
    """
    try:
        bundle = vk.execute(code=vkscript)
        interruptible_sleep(random.uniform(0.45, 0.85), stop_event)
    except vk_api.exceptions.ApiError:
        return

    if not isinstance(bundle, dict):
        return

    # 1. Обновление карточки-досье и кросс-платформенная склейка Telegram
    info_list = bundle.get("info") or []
    if isinstance(info_list, list) and info_list:
        u_obj = info_list[0]
        domain = u_obj.get("domain", "")
        is_closed = bool(u_obj.get("is_closed", False))
        status_text = u_obj.get("status", "")
        about_text = f"{u_obj.get('about', '')} {u_obj.get('site', '')}".strip()

        last_seen_str = ""
        ls_obj = u_obj.get("last_seen")
        if isinstance(ls_obj, dict) and ls_obj.get("time"):
            last_seen_str = datetime.fromtimestamp(ls_obj["time"]).strftime("%d.%m.%Y %H:%M")

        photo_url = u_obj.get("photo_200", "")
        phash = compute_image_phash_from_url(photo_url) if photo_url else ""

        tg_handles = extract_telegram_handles(f"{status_text} {about_text}")
        extracted_tg = tg_handles[0] if tg_handles else ""

        db.update_vk_dossier_meta(
            emp_id, domain=domain, is_closed=is_closed,
            last_seen=last_seen_str, status_text=status_text,
            about_text=about_text, photo_phash=phash, extracted_tg=extracted_tg
        )
        if extracted_tg:
            log_fn(f"   [i] Досье ВК -> обнаружен Telegram аккаунт {extracted_tg} у {full_name.title()}")

    # 2. Граф связей: проверка списка друзей на пересечение с токсичными/неблагонадежными ID (toxic_vk_ids)
    friends_obj = bundle.get("friends") or {}
    if isinstance(friends_obj, dict) and toxic_vk_ids:
        friend_ids = set(friends_obj.get("items", []))
        bad_links = friend_ids & toxic_vk_ids
        for bad_uid in bad_links:
            event_uid = f"graph_friend_{user_id}_{bad_uid}"
            ev_path = save_evidence_bundle(
                full_name, event_uid,
                {"employee_vk": user_id, "toxic_contact_vk": bad_uid},
                category="Связи и круг общения"
            )
            reason = f"Контакт в списке друзей с неблагонадежным/радикальным лицом (https://vk.com/id{bad_uid})"
            is_new = db.save_finding(
                emp_id, event_uid, "VK (Граф связей)",
                f"{profile_url} <-> https://vk.com/id{bad_uid}", reason, ev_path, score,
                category="Связи и круг общения", severity="Высокий", weight=15
            )
            if is_new:
                log_fn(f"   [+] VK ГРАФ СВЯЗЕЙ: {full_name.title()} <-> id{bad_uid}")
                if finding_fn:
                    finding_fn()

    # 3. Дельта-проверка подписок
    subs = bundle.get("subs") or {}
    if isinstance(subs, dict):
        group_items = {
            item["id"]: item for item in subs.get("items", [])
            if item.get("type") in ("group", "page", "event")
        }
        new_group_ids = db.get_new_subscriptions_delta(emp_id, user_id, set(group_items.keys()))

        for gid in new_group_ids:
            g_obj = group_items[gid]
            g_name = g_obj.get("name", "")
            g_url = f"https://vk.com/{g_obj.get('screen_name', 'club' + str(gid))}"
            reason = None
            category = "Деструктивные сообщества и каналы"
            severity = "Средний"
            sub_weight = 12

            screen_name = g_obj.get("screen_name", "")
            destr_reason = analyzer.is_destructive_channel(
                vk_group_id=gid, vk_screen_name=screen_name, title=g_name
            )
            if gid in banned_group_ids:
                reason = f"Подписка на группу из ЧС (ID {gid}): {g_name}"
                severity = "Высокий"
                sub_weight = 15
            elif destr_reason:
                reason = f"Деструктивное сообщество ({g_name}): {destr_reason}"
                severity = "Высокий"
                sub_weight = 15
            else:
                # Проверяем только само название группы (без длинного описания/статуса, дающего шум) и требуем строгий порог >= 14
                weight, hits, eval_cat, eval_sev = analyzer.evaluate_text(g_name, is_group_meta=True, group_title=g_name)
                if weight >= max(min_weight, 14):
                    reason = f"Подписка ({g_name}) — маркеры: {', '.join(hits)}"
                    category = eval_cat
                    severity = "Высокий"
                    sub_weight = weight

            if reason:
                event_uid = f"sub_{user_id}_{gid}"
                ev_path = save_evidence_bundle(full_name, event_uid, g_obj, category=category)
                is_new = db.save_finding(
                    emp_id, event_uid, "VK (Подписка)",
                    f"{profile_url} -> {g_url}", reason, ev_path, score,
                    category=category, severity=severity, weight=sub_weight
                )
                if is_new:
                    log_fn(f"   [+] VK [{category}] {full_name.title()} -> {g_name}")
                    if finding_fn:
                        finding_fn()

    # 4. Проверка стены (текст + репосты + OCR + EXIF)
    wall = bundle.get("wall") or {}
    if isinstance(wall, dict):
        for post in wall.get("items", []):
            if stop_event and stop_event.is_set():
                break
            post_id = post["id"]
            event_uid = f"post_{user_id}_{post_id}"

            texts = [post.get("text", "")]
            photo_urls = get_best_photo_urls(post.get("attachments"))

            for repost in post.get("copy_history", []):
                texts.append(repost.get("text", ""))
                photo_urls.extend(get_best_photo_urls(repost.get("attachments")))

            ocr_texts = [analyzer.extract_text_from_image_url(u) for u in photo_urls[:5]]
            combined_text = "\n".join(texts + ocr_texts).strip()

            weight, hits, category, severity = analyzer.evaluate_text(combined_text, is_group_meta=False)
            effective_min_w = max(min_weight, 12)
            if weight >= effective_min_w:
                ev_path = save_evidence_bundle(full_name, event_uid, post, photo_urls, category=category)
                owner_of_post = post.get("owner_id", post.get("from_id", user_id))
                post_url = f"https://vk.com/wall{owner_of_post}_{post_id}"
                summary = f"[{', '.join(hits)}] {combined_text[:250]}"
                is_new = db.save_finding(
                    emp_id, event_uid, "VK (Публикация)",
                    post_url, summary, ev_path, score,
                    category=category, severity=severity, weight=weight
                )
                if is_new:
                    log_fn(f"   [+] VK [{category}] {full_name.title()} -> {post_url}")
                    if finding_fn:
                        finding_fn()


def run_vk_monitoring(db: DatabaseManager, analyzer: ContentAnalyzer, config: dict,
                      stop_event=None, switch_token_event=None, reload_tokens_event=None,
                      log_fn=print, progress_fn=None, finding_fn=None):
    pool = AccountPool(config, log_fn=log_fn, switch_event=switch_token_event, reload_event=reload_tokens_event)
    if not pool.has_accounts():
        log_fn("[VK] Мониторинг ВКонтакте пропущен: не указан ни один токен.")
        return

    city_id = config.get("city_id", 73)
    recheck_days = config.get("recheck_days", 7)
    min_weight = config.get("min_trigger_weight", 10)
    delay_min = config.get("search_delay_min", 4.0)
    delay_max = config.get("search_delay_max", 6.5)
    max_search = max(1, int(config.get("max_search_per_run", 150)))
    banned_group_ids = set(config.get("banned_group_ids", []))
    toxic_vk_ids = set(int(x) for x in config.get("toxic_vk_ids", []) if str(x).isdigit())

    harvest_ids_from_institution_groups(db, pool, config, stop_event=stop_event, log_fn=log_fn)
    if stop_event and stop_event.is_set():
        return

    known_due = db.count_due_vk_staff(recheck_days=recheck_days, linked=True)
    known_staff = db.get_known_vk_staff(recheck_days=recheck_days, limit=max_search)
    if known_staff:
        log_fn(
            f"[VK-Прямой] Пакет досье: {len(known_staff)} из {known_due} ожидающих "
            f"(лимит {max_search} за запуск)."
        )
        for idx, (emp_id, full_name, vk_user_id, match_score) in enumerate(known_staff, start=1):
            if stop_event and stop_event.is_set():
                log_fn("[VK-Прямой] Остановлено пользователем; необработанные записи останутся в очереди.")
                return
            if progress_fn:
                progress_fn(idx, len(known_staff), f"VK досье: {full_name.title()}")
            log_fn(f"[Досье {idx}/{len(known_staff)}] {full_name.title()} (id{vk_user_id})...")
            inspect_vk_profile_via_execute(
                pool.get_any_api(), db, analyzer, emp_id, full_name, vk_user_id,
                match_score or 80, min_weight, banned_group_ids, toxic_vk_ids,
                stop_event=stop_event, log_fn=log_fn, finding_fn=finding_fn
            )
            db.mark_employee_checked(emp_id)

    # Проверка комментариев и лайков в отслеживаемых пабликах ВК
    if not (stop_event and stop_event.is_set()):
        scan_vk_public_comments_and_likes(
            pool.get_any_api(), db, analyzer, config,
            stop_event=stop_event, log_fn=log_fn, finding_fn=finding_fn
        )

    unlinked_total = db.count_due_vk_staff(recheck_days=recheck_days, linked=False)
    unlinked_staff = db.get_unlinked_staff_to_search(recheck_days=recheck_days, limit=max_search)
    target_limit = len(unlinked_staff)
    if target_limit == 0:
        known_remaining = max(0, known_due - len(known_staff))
        if known_remaining:
            log_fn(
                f"[VK-Поиск] Новых записей нет; в очереди осталось {known_remaining} "
                "привязанных досье — продолжение в следующем запуске."
            )
        else:
            log_fn("[VK-Поиск] Все сотрудники проверены или уже привязаны по ID.")
        return

    log_fn(
        f"[VK-Поиск] В очереди: {unlinked_total} чел.; обрабатываю пакет "
        f"{target_limit} (лимит за запуск: {max_search})."
    )
    searches_done = 0

    for idx, (emp_id, first_name, last_name, full_name, birth_date) in enumerate(unlinked_staff, start=1):
        if stop_event and stop_event.is_set():
            log_fn("[VK-Поиск] Остановлено пользователем. Весь прогресс сохранен.")
            return

        if searches_done >= max_search:
            log_fn(f"[VK-Поиск] Достигнут безопасный порог {max_search} запросов за проход.")
            break

        if not first_name or not last_name:
            db.mark_employee_checked(emp_id)
            continue

        if progress_fn:
            progress_fn(idx, target_limit, f"VK поиск: {full_name.title()}")

        query_name = f"{first_name} {last_name}"
        search_res = None
        rate_limit_attempts = 0
        rate_limit_exhausted = False

        while True:
            if stop_event and stop_event.is_set():
                return
            if searches_done >= max_search:
                rate_limit_exhausted = rate_limit_attempts > 0
                log_fn(
                    "[VK-Поиск] Лимит users.search за запуск исчерпан; "
                    + ("продолжение оставлено на следующий запуск." if rate_limit_exhausted else "")
                )
                break
            _, vk = pool.get_search_api()
            if vk is None:
                log_fn("[VK-Поиск] Нет доступного API-клиента; поиск приостановлен.")
                return

            try:
                log_fn(f"[Поиск {idx}/{target_limit}] {full_name.title()}...")
                searches_done += 1
                search_res = vk.users.search(
                    q=query_name, city=city_id, fields="bdate,city,domain,is_closed", count=10
                )
                interruptible_sleep(random.uniform(delay_min, delay_max), stop_event)
                break
            except vk_api.exceptions.ApiError as e:
                retry_delay = vk_rate_limit_backoff(e, rate_limit_attempts + 1)
                if retry_delay is not None:
                    if rate_limit_attempts >= 3:
                        log_fn(
                            f"[VK-Поиск] VK продолжает ограничивать запросы (код {e.code}); "
                            "останавливаю очередь до следующего запуска, не переключая аккаунт."
                        )
                        rate_limit_exhausted = True
                        break
                    rate_limit_attempts += 1
                    log_fn(
                        f"[VK-Поиск] Ограничение частоты (код {e.code}); "
                        f"повтор через {retry_delay:.0f} сек. ({rate_limit_attempts}/3)."
                    )
                    interruptible_sleep(retry_delay, stop_event)
                    continue
                log_fn(f"Ошибка API при поиске {full_name.title()}: {e}")
                break

        if search_res is None:
            if rate_limit_exhausted:
                return
            continue

        for user in search_res.get("items", []):
            score = calculate_match_score(user, birth_date)
            if score < 80:
                continue

            user_id = user["id"]
            db.bind_vk_user(
                emp_id, user_id, score,
                domain=user.get("domain", ""),
                is_closed=user.get("is_closed", False)
            )

            inspect_vk_profile_via_execute(
                pool.get_any_api(), db, analyzer, emp_id, full_name, user_id, score,
                min_weight, banned_group_ids, toxic_vk_ids,
                stop_event=stop_event, log_fn=log_fn, finding_fn=finding_fn
            )

        db.mark_employee_checked(emp_id)


def run_telegram_only(db: DatabaseManager, analyzer: ContentAnalyzer, config: dict,
                      stop_event=None, log_fn=print, progress_fn=None, finding_fn=None):
    """Запускает ТОЛЬКО проверку Telegram (каналы, чаты, комментарии, упоминания и кросс-склейка)."""
    if stop_event and stop_event.is_set():
        return
    tg_cfg = config.get("telegram", {"enabled": True})
    tg_cfg_copy = dict(tg_cfg)
    tg_cfg_copy["enabled"] = True
    cursor = db.conn.cursor()
    cursor.execute("SELECT id, first_name, last_name, full_name, birth_date FROM employees")
    all_staff = cursor.fetchall()
    if progress_fn:
        progress_fn(1, 1, "Telegram: сканирование каналов и комментариев")
    tg_monitor = TelegramMonitor(
        tg_cfg_copy, analyzer, db, save_evidence_bundle,
        stop_event=stop_event,
        log_fn=log_fn,
        code_prompt_fn=None
    )
    tg_monitor.run(all_staff)


def quick_single_target_osint(query_str: str, config: dict, analyzer: ContentAnalyzer, log_fn=print) -> dict:
    """
    Экспресс-разведка по одному объекту (в стиле Maltego / Maigret):
    Принимает ФИО, ссылку vk.com/..., числовой VK ID или @username Telegram.
    """
    q = (query_str or "").strip()
    result = {"query": q, "vk": None, "tg": None, "findings": []}
    if not q:
        return result

    pool = AccountPool(config, log_fn=log_fn)
    if pool.has_accounts():
        vk = pool.get_any_api()
        try:
            vk_slug = re.sub(r"^https?://(?:m\.)?vk\.(?:com|ru)/", "", q, flags=re.IGNORECASE).strip("/")
            if vk_slug.startswith("id") and vk_slug[2:].isdigit():
                vk_slug = vk_slug[2:]
            users = []
            if vk_slug and not q.startswith("@") and " " not in q:
                users = vk.users.get(user_ids=vk_slug, fields="bdate,city,domain,status,about,site,last_seen,photo_200,is_closed")
            elif " " in q and not q.startswith("@"):
                sr = vk.users.search(q=q, city=config.get("city_id", 73), fields="bdate,city,domain,status,about,last_seen,is_closed", count=5)
                users = sr.get("items", [])

            if users:
                u = users[0]
                uid = u["id"]
                result["vk"] = u
                log_fn(f"[OSINT-Поиск ВК] Найден профиль: {u.get('first_name')} {u.get('last_name')} (https://vk.com/id{uid})")
                try:
                    wall = vk.wall.get(owner_id=uid, count=25)
                    for p in wall.get("items", []):
                        txt = p.get("text", "")
                        for rep in p.get("copy_history", []):
                            txt += "\n" + rep.get("text", "")
                        w, hits, cat, sev = analyzer.evaluate_text(txt, is_group_meta=False)
                        if w >= 12:
                            url = f"https://vk.com/wall{p.get('owner_id', uid)}_{p['id']}"
                            result["findings"].append(("VK Пост", cat, sev, url, f"[{', '.join(hits)}] {txt[:200]}"))
                except Exception:
                    pass
                try:
                    subs = vk.users.getSubscriptions(user_id=uid, extended=1, count=200)
                    for item in subs.get("items", []):
                        if item.get("type") in ("group", "page"):
                            g_name = item.get("name", "")
                            d_res = analyzer.is_destructive_channel(vk_group_id=item["id"], vk_screen_name=item.get("screen_name", ""), title=g_name)
                            if d_res:
                                result["findings"].append(("VK Подписка", "Деструктивные сообщества и каналы", "Высокий", f"https://vk.com/{item.get('screen_name', 'club'+str(item['id']))}", f"{g_name}: {d_res}"))
                except Exception:
                    pass
        except Exception as e:
            log_fn(f"[OSINT-Поиск ВК] Ошибка: {e}")

    return result


def _extract_triggers_and_clean_text(matched_text: str) -> tuple[str, str]:
    """Разделяет строку '[ТРИГГЕР_1, ТРИГГЕР_2] Основной текст публикации' на две отдельные колонки."""
    if not matched_text:
        return "", ""
    s = str(matched_text).strip()
    if s.startswith("[") and "]" in s:
        end_bracket = s.index("]")
        triggers_part = s[1:end_bracket].strip()
        body_part = s[end_bracket + 1:].strip()
        return triggers_part, body_part
    return "", s


def _read_evidence_details(evidence_path: str) -> tuple[str, str, str]:
    """
    Читает api_dump.json из папки доказательств и возвращает:
      (полный_текст_материала, список_файлов_доказательств, exif_и_метаданные)
    """
    if not evidence_path or not os.path.isdir(evidence_path):
        return "", "", ""

    files = sorted(os.listdir(evidence_path))
    media_files = [fn for fn in files if fn.lower().endswith((".jpg", ".jpeg", ".png", ".mp4"))]
    media_summary = f"Файлов: {len(media_files)} ({', '.join(media_files[:4])})" if media_files else "Только JSON-дамп"

    full_text = ""
    exif_str = ""
    json_file = os.path.join(evidence_path, "api_dump.json")
    if os.path.exists(json_file):
        try:
            with open(json_file, "r", encoding="utf-8") as jf:
                dump = json.load(jf)
            if isinstance(dump, dict):
                full_text = str(dump.get("text") or dump.get("name") or dump.get("description") or "").strip()
                if not full_text and "copy_history" in dump and isinstance(dump["copy_history"], list) and dump["copy_history"]:
                    full_text = str(dump["copy_history"][0].get("text", "")).strip()
                exif_data = dump.get("extracted_exif")
                if isinstance(exif_data, dict) and exif_data:
                    parts = []
                    for img_name, meta in exif_data.items():
                        if isinstance(meta, dict):
                            m_items = [f"{k}={v}" for k, v in meta.items()]
                            parts.append(f"{img_name}: {', '.join(m_items)}")
                    exif_str = "; ".join(parts)
        except Exception:
            pass

    return full_text, media_summary, exif_str


def _style_findings_worksheet(ws, df: pd.DataFrame):
    header_font = Font(name="Calibri", size=11, bold=True, color="FFFFFF")
    header_fill = PatternFill(start_color="1E293B", end_color="1E293B", fill_type="solid")
    cell_font = Font(name="Calibri", size=10)
    zebra_fill = PatternFill(start_color="F8FAFC", end_color="F8FAFC", fill_type="solid")
    high_fill = PatternFill(start_color="FEE2E2", end_color="FEE2E2", fill_type="solid")
    med_fill = PatternFill(start_color="FEF3C7", end_color="FEF3C7", fill_type="solid")
    info_fill = PatternFill(start_color="E0F2FE", end_color="E0F2FE", fill_type="solid")
    thin_side = Side(border_style="thin", color="CBD5E1")
    cell_border = Border(left=thin_side, right=thin_side, top=thin_side, bottom=thin_side)

    widths = {
        1: 6,    # № п/п
        2: 26,   # Категория угрозы
        3: 14,   # Уровень риска
        4: 10,   # Вес (баллы)
        5: 18,   # Статус проверки
        6: 18,   # Фамилия
        7: 14,   # Имя
        8: 17,   # Отчество
        9: 13,   # Дата рождения
        10: 18,  # Учреждение
        11: 12,  # Совпадение (%)
        12: 22,  # Профиль ВК
        13: 18,  # Аккаунт Telegram
        14: 18,  # Тип источника
        15: 28,  # Прямая ссылка
        16: 30,  # Сработавшие маркеры / триггеры
        17: 52,  # Полный текст / содержание материала
        18: 22,  # Вложения и EXIF-метаданные
        19: 26,  # Папка архива доказательств
        20: 17,  # Дата и время фиксации
    }
    for col_idx, w in widths.items():
        if col_idx <= len(df.columns):
            ws.column_dimensions[get_column_letter(col_idx)].width = w

    ws.row_dimensions[1].height = 30
    ws.auto_filter.ref = ws.dimensions
    ws.freeze_panes = "A2"

    for col_idx in range(1, len(df.columns) + 1):
        cell = ws.cell(row=1, column=col_idx)
        cell.font = header_font
        cell.fill = header_fill
        cell.alignment = Alignment(horizontal="center", vertical="center", wrap_text=True)
        cell.border = cell_border

    if len(df) > 0:
        dv = DataValidation(type="list", formula1='"Новый,В работе,Подтверждено,Ложное срабатывание"', allow_blank=False)
        ws.add_data_validation(dv)
        dv.add(f"E2:E{len(df) + 1}")

    for row_idx in range(2, len(df) + 2):
        sev_val = str(ws.cell(row=row_idx, column=3).value or "")
        row_bg = zebra_fill if row_idx % 2 == 1 else None
        text_len = len(str(ws.cell(row=row_idx, column=17).value or ""))
        ws.row_dimensions[row_idx].height = max(26, min(95, 22 + (text_len // 55) * 14))

        for col_idx in range(1, len(df.columns) + 1):
            cell = ws.cell(row=row_idx, column=col_idx)
            cell.font = cell_font
            cell.border = cell_border
            cell.alignment = Alignment(
                horizontal="center" if col_idx in (1, 3, 4, 5, 9, 11, 14, 20) else "left",
                vertical="top",
                wrap_text=True
            )
            if col_idx == 3:
                if sev_val == "Высокий":
                    cell.fill = high_fill
                    cell.font = Font(name="Calibri", size=10, bold=True, color="991B1B")
                elif sev_val == "Средний":
                    cell.fill = med_fill
                    cell.font = Font(name="Calibri", size=10, bold=True, color="92400E")
                else:
                    cell.fill = info_fill
                    cell.font = Font(name="Calibri", size=10, color="075985")
            elif row_bg:
                cell.fill = row_bg

            if col_idx in (12, 15) and isinstance(cell.value, str) and cell.value.startswith("http"):
                cell.hyperlink = cell.value.split(" -> ")[0].strip()
                cell.font = Font(name="Calibri", size=10, color="1D4ED8", underline="single")

            if col_idx == 19 and isinstance(cell.value, str) and os.path.exists(cell.value):
                cell.hyperlink = cell.value
                cell.font = Font(name="Calibri", size=10, color="1D4ED8", underline="single")


def export_findings_to_excel(db_path: str = "monitor_state.db", output_path: str = None, log_fn=print) -> str:
    """
    Формирует детализированный многолистовой аналитический отчет Excel (.xlsx):
      1. 'Сводка и аналитика' — KPI-карточки, матрица рисков по категориям (с разбивкой на Высокий/Средний/Инфо и статусы),
         сводка по учреждениям + встроенная диаграмма.
      2. 'Досье фигурантов' — сводный реестр всех сотрудников с выявленными эпизодами, индексами риска,
         привязанными аккаунтами ВК/Telegram, режимом приватности и поведенческими аномалиями.
      3. 'Все материалы (Детально)' — полный реестр с разделением на сработавшие маркеры, полный текст из JSON-дампа,
         вложения, EXIF-метаданные и выпадающим списком статусов отработки.
      4. Отдельные вкладки по каждой категории угроз.
    """
    if not output_path:
        timestamp = datetime.now().strftime("%Y-%m-%d_%H-%M")
        output_path = f"report_detailed_{timestamp}.xlsx"

    conn = sqlite3.connect(db_path)
    query = """
        SELECT 
            f.id AS "№ п/п",
            COALESCE(f.category, 'Прочие маркеры') AS "Категория угрозы",
            COALESCE(f.severity, 'Средний') AS "Уровень риска",
            COALESCE(f.weight, 10) AS "Вес (баллы)",
            COALESCE(f.status, 'Новый') AS "Статус проверки",
            e.last_name AS "Фамилия",
            e.first_name AS "Имя",
            e.middle_name AS "Отчество",
            e.birth_date AS "Дата рождения",
            e.department AS "Учреждение",
            f.risk_score AS "Совпадение (%)",
            e.vk_user_id AS "_vk_id",
            e.vk_domain AS "_vk_domain",
            e.tg_username AS "_tg_username",
            f.source_type AS "Тип источника",
            f.source_url AS "Ссылка на источник",
            f.matched_text AS "_raw_matched",
            f.evidence_path AS "Папка с архивом",
            f.detected_at AS "Дата фиксации"
        FROM findings f
        JOIN employees e ON f.employee_id = e.id
        ORDER BY 
            CASE COALESCE(f.severity, 'Средний')
                WHEN 'Высокий' THEN 1
                WHEN 'Средний' THEN 2
                ELSE 3
            END,
            COALESCE(f.weight, 10) DESC,
            f.category ASC,
            f.detected_at DESC
    """
    raw_df = pd.read_sql_query(query, conn)

    dossier_query = """
        SELECT
            e.id AS "ID",
            e.last_name AS "Фамилия",
            e.first_name AS "Имя",
            e.middle_name AS "Отчество",
            e.birth_date AS "Дата рождения",
            e.department AS "Учреждение",
            COALESCE(e.total_risk_index, 0) AS "Индекс риска (баллы)",
            COUNT(f.id) AS "Всего эпизодов",
            SUM(CASE WHEN COALESCE(f.severity, 'Средний') = 'Высокий' THEN 1 ELSE 0 END) AS "Высокий риск",
            SUM(CASE WHEN COALESCE(f.severity, 'Средний') = 'Средний' THEN 1 ELSE 0 END) AS "Средний риск",
            GROUP_CONCAT(DISTINCT COALESCE(f.category, 'Прочие маркеры')) AS "Выявленные категории",
            e.vk_user_id AS "_vk_id",
            e.vk_domain AS "_vk_domain",
            e.vk_is_closed AS "_vk_closed",
            e.vk_last_seen AS "Последний визит ВК",
            e.tg_username AS "_tg_username",
            e.vk_status_text AS "Статус / описание ВК",
            (SELECT COUNT(*) FROM profile_anomalies pa WHERE pa.employee_id = e.id) AS "Аномалий профиля"
        FROM employees e
        JOIN findings f ON f.employee_id = e.id
        GROUP BY e.id
        ORDER BY COALESCE(e.total_risk_index, 0) DESC, COUNT(f.id) DESC
    """
    dossier_df = pd.read_sql_query(dossier_query, conn)
    total_staff_count = conn.execute("SELECT COUNT(*) FROM employees").fetchone()[0]
    linked_vk_count = conn.execute("SELECT COUNT(*) FROM employees WHERE vk_user_id IS NOT NULL").fetchone()[0]
    linked_tg_count = conn.execute("SELECT COUNT(*) FROM employees WHERE tg_username IS NOT NULL OR tg_user_id IS NOT NULL").fetchone()[0]
    conn.close()

    if raw_df.empty:
        log_fn("Новых или сохраненных находок нет.")
        return ""

    records = []
    for _, r in raw_df.iterrows():
        triggers_str, short_body = _extract_triggers_and_clean_text(r["_raw_matched"])
        ev_path = r["Папка с архивом"] or ""
        full_json_text, media_info, exif_info = _read_evidence_details(ev_path)
        final_text = full_json_text if len(full_json_text) > len(short_body) else short_body
        if not final_text:
            final_text = short_body

        vk_id = r["_vk_id"]
        vk_dom = r["_vk_domain"]
        if pd.notna(vk_id) and vk_id:
            vk_url = f"https://vk.com/{vk_dom}" if vk_dom else f"https://vk.com/id{int(vk_id)}"
        else:
            vk_url = "—"

        tg_u = r["_tg_username"]
        tg_str = f"@{tg_u}" if pd.notna(tg_u) and str(tg_u).strip() else "—"

        attach_col = media_info
        if exif_info:
            attach_col = f"{media_info} | EXIF: {exif_info}" if media_info else f"EXIF: {exif_info}"

        records.append({
            "№ п/п": r["№ п/п"],
            "Категория угрозы": r["Категория угрозы"],
            "Уровень риска": r["Уровень риска"],
            "Вес (баллы)": int(r["Вес (баллы)"] or 0),
            "Статус проверки": r["Статус проверки"],
            "Фамилия": str(r["Фамилия"] or "").title(),
            "Имя": str(r["Имя"] or "").title(),
            "Отчество": str(r["Отчество"] or "").title(),
            "Дата рождения": r["Дата рождения"] or "",
            "Учреждение": r["Учреждение"] or "Не указано",
            "Совпадение (%)": int(r["Совпадение (%)"] or 0),
            "Профиль ВК": vk_url,
            "Аккаунт Telegram": tg_str,
            "Тип источника": r["Тип источника"],
            "Ссылка на источник": r["Ссылка на источник"],
            "Сработавшие маркеры": triggers_str or "По базе/реестру",
            "Полное содержание материала": final_text,
            "Вложения и EXIF": attach_col or "—",
            "Папка с архивом": ev_path,
            "Дата фиксации": r["Дата фиксации"],
        })

    df = pd.DataFrame(records)
    df["№ п/п"] = range(1, len(df) + 1)

    with pd.ExcelWriter(output_path, engine="openpyxl") as writer:
        # ================= ЛИСТ 1: СВОДКА И АНАЛИТИКА =================
        ws_sum = writer.book.create_sheet(title="Сводка и аналитика", index=0)
        ws_sum.views.sheetView[0].showGridLines = True

        title_font = Font(name="Calibri", size=15, bold=True, color="FFFFFF")
        title_fill = PatternFill(start_color="0F172A", end_color="0F172A", fill_type="solid")
        sec_font = Font(name="Calibri", size=12, bold=True, color="1E3A8A")
        tbl_hdr_font = Font(name="Calibri", size=10, bold=True, color="FFFFFF")
        tbl_hdr_fill = PatternFill(start_color="1E293B", end_color="1E293B", fill_type="solid")
        total_fill = PatternFill(start_color="E2E8F0", end_color="E2E8F0", fill_type="solid")
        thin = Side(border_style="thin", color="CBD5E1")
        border = Border(left=thin, right=thin, top=thin, bottom=thin)

        ws_sum.merge_cells("A1:I1")
        ws_sum["A1"] = f"АНАЛИТИЧЕСКИЙ ОТЧЕТ ПО РЕЗУЛЬТАТАМ МОНИТОРИНГА ОТКРЫТЫХ ИСТОЧНИКОВ ({datetime.now().strftime('%d.%m.%Y %H:%M')})"
        ws_sum["A1"].font = title_font
        ws_sum["A1"].fill = title_fill
        ws_sum["A1"].alignment = Alignment(horizontal="left", vertical="center", indent=1)
        ws_sum.row_dimensions[1].height = 34

        kpis = [
            ("Сотрудников в базе", total_staff_count, "EFF6FF", "1D4ED8"),
            ("Установлено профилей ВК", linked_vk_count, "F0FDF4", "15803D"),
            ("Склеено аккаунтов TG", linked_tg_count, "F0F9FF", "0369A1"),
            ("Всего выявлено эпизодов", len(df), "FEF2F2", "B91C1C"),
            ("Фигурантов с риском", df["Фамилия"].add(" " + df["Имя"]).nunique(), "FFFBEB", "B45309"),
            ("Высокий уровень риска", int((df["Уровень риска"] == "Высокий").sum()), "FEE2E2", "991B1B"),
        ]
        ws_sum.row_dimensions[3].height = 22
        ws_sum.row_dimensions[4].height = 28
        for idx, (k_label, k_val, bg_hex, fg_hex) in enumerate(kpis, start=1):
            c_lbl = ws_sum.cell(row=3, column=idx, value=k_label)
            c_val = ws_sum.cell(row=4, column=idx, value=k_val)
            c_lbl.font = Font(name="Calibri", size=9, bold=True, color="475569")
            c_lbl.fill = PatternFill(start_color=bg_hex, end_color=bg_hex, fill_type="solid")
            c_lbl.alignment = Alignment(horizontal="center", vertical="center", wrap_text=True)
            c_lbl.border = border

            c_val.font = Font(name="Calibri", size=14, bold=True, color=fg_hex)
            c_val.fill = PatternFill(start_color=bg_hex, end_color=bg_hex, fill_type="solid")
            c_val.alignment = Alignment(horizontal="center", vertical="center")
            c_val.border = border

        ws_sum["A6"] = "1. ДЕТАЛИЗАЦИЯ ВЫЯВЛЕННЫХ МАТЕРИАЛОВ ПО КАТЕГОРИЯМ УГРОЗ"
        ws_sum["A6"].font = sec_font

        cat_headers = [
            "Категория угрозы", "Всего эпизодов", "Доля (%)", "Уникальных лиц",
            "Высокий риск", "Средний риск", "Информац.", "Суммарный вес", "Подтверждено / В работе"
        ]
        ws_sum.row_dimensions[7].height = 26
        for c_i, h_text in enumerate(cat_headers, start=1):
            cell = ws_sum.cell(row=7, column=c_i, value=h_text)
            cell.font = tbl_hdr_font
            cell.fill = tbl_hdr_fill
            cell.alignment = Alignment(horizontal="center", vertical="center", wrap_text=True)
            cell.border = border

        cat_rows = []
        total_episodes = len(df)
        for cat_name, grp in df.groupby("Категория угрозы"):
            uniq_p = grp.assign(_fio=grp["Фамилия"] + " " + grp["Имя"] + " " + grp["Отчество"])["_fio"].nunique()
            high_c = int((grp["Уровень риска"] == "Высокий").sum())
            med_c = int((grp["Уровень риска"] == "Средний").sum())
            info_c = int((grp["Уровень риска"] == "Информационный").sum())
            sum_w = int(grp["Вес (баллы)"].sum())
            active_c = int(grp["Статус проверки"].isin(["Подтверждено", "В работе"]).sum())
            cat_rows.append((cat_name, len(grp), round(len(grp) / total_episodes * 100, 1), uniq_p, high_c, med_c, info_c, sum_w, active_c))

        cat_rows.sort(key=lambda x: (x[4], x[1]), reverse=True)
        cur_row = 8
        for r_vals in cat_rows:
            for c_i, val in enumerate(r_vals, start=1):
                cell = ws_sum.cell(row=cur_row, column=c_i, value=val)
                cell.font = Font(name="Calibri", size=10, bold=(c_i == 1))
                cell.border = border
                cell.alignment = Alignment(horizontal="left" if c_i == 1 else "center", vertical="center")
                if c_i == 3:
                    cell.number_format = "0.0%"
                    cell.value = val / 100.0
            cur_row += 1

        end_cat_row = cur_row - 1
        ws_sum.cell(row=cur_row, column=1, value="ИТОГО ПО ВСЕМ КАТЕГОРИЯМ").font = Font(name="Calibri", size=10, bold=True)
        ws_sum.cell(row=cur_row, column=1).fill = total_fill
        ws_sum.cell(row=cur_row, column=1).border = border
        for c_i in range(2, 10):
            col_let = get_column_letter(c_i)
            c_tot = ws_sum.cell(row=cur_row, column=c_i)
            if c_i == 3:
                c_tot.value = f"=SUM({col_let}8:{col_let}{end_cat_row})"
                c_tot.number_format = "0.0%"
            elif c_i == 4:
                c_tot.value = df.assign(_fio=df["Фамилия"] + " " + df["Имя"] + " " + df["Отчество"])["_fio"].nunique()
            else:
                c_tot.value = f"=SUM({col_let}8:{col_let}{end_cat_row})"
            c_tot.font = Font(name="Calibri", size=10, bold=True)
            c_tot.fill = total_fill
            c_tot.alignment = Alignment(horizontal="center", vertical="center")
            c_tot.border = border

        dept_start = cur_row + 3
        ws_sum.cell(row=dept_start, column=1, value="2. РАСПРЕДЕЛЕНИЕ ВЫЯВЛЕННЫХ РИСКОВ ПО УЧРЕЖДЕНИЯМ / ПОДРАЗДЕЛЕНИЯМ").font = sec_font
        dept_hdr_row = dept_start + 1
        dept_headers = ["Учреждение / подразделение", "Всего эпизодов", "Фигурантов", "Высокий риск", "Средний риск", "Суммарный вес", "Основная категория"]
        ws_sum.row_dimensions[dept_hdr_row].height = 25
        for c_i, h_text in enumerate(dept_headers, start=1):
            cell = ws_sum.cell(row=dept_hdr_row, column=c_i, value=h_text)
            cell.font = tbl_hdr_font
            cell.fill = tbl_hdr_fill
            cell.alignment = Alignment(horizontal="center", vertical="center", wrap_text=True)
            cell.border = border

        dept_rows = []
        for d_name, grp in df.groupby("Учреждение"):
            uniq_p = grp.assign(_fio=grp["Фамилия"] + " " + grp["Имя"] + " " + grp["Отчество"])["_fio"].nunique()
            high_c = int((grp["Уровень риска"] == "Высокий").sum())
            med_c = int((grp["Уровень риска"] == "Средний").sum())
            sum_w = int(grp["Вес (баллы)"].sum())
            top_cat = grp["Категория угрозы"].value_counts().index[0]
            dept_rows.append((d_name, len(grp), uniq_p, high_c, med_c, sum_w, top_cat))
        dept_rows.sort(key=lambda x: (x[3], x[1]), reverse=True)

        d_cur = dept_hdr_row + 1
        for r_vals in dept_rows:
            for c_i, val in enumerate(r_vals, start=1):
                cell = ws_sum.cell(row=d_cur, column=c_i, value=val)
                cell.font = Font(name="Calibri", size=10, bold=(c_i == 1))
                cell.border = border
                cell.alignment = Alignment(horizontal="left" if c_i in (1, 7) else "center", vertical="center")
            d_cur += 1

        if len(cat_rows) > 0:
            chart = BarChart()
            chart.type = "bar"
            chart.style = 10
            chart.title = "Количество эпизодов по категориям угроз"
            chart.y_axis.title = "Категория"
            chart.x_axis.title = "Эпизодов"
            data_ref = Reference(ws_sum, min_col=2, min_row=7, max_row=end_cat_row)
            cats_ref = Reference(ws_sum, min_col=1, min_row=8, max_row=end_cat_row)
            chart.add_data(data_ref, titles_from_data=True)
            chart.set_categories(cats_ref)
            chart.legend = None
            chart.width = 16
            chart.height = 10
            ws_sum.add_chart(chart, "K6")

        sum_widths = {1: 34, 2: 16, 3: 14, 4: 16, 5: 15, 6: 15, 7: 26, 8: 16, 9: 22}
        for c_idx, w in sum_widths.items():
            ws_sum.column_dimensions[get_column_letter(c_idx)].width = w

        # ================= ЛИСТ 2: ДОСЬЕ ФИГУРАНТОВ =================
        if not dossier_df.empty:
            d_records = []
            for idx_d, r in dossier_df.iterrows():
                vk_id = r["_vk_id"]
                vk_dom = r["_vk_domain"]
                vk_link = (f"https://vk.com/{vk_dom}" if vk_dom else f"https://vk.com/id{int(vk_id)}") if pd.notna(vk_id) and vk_id else "—"
                privacy = ("Закрыт" if r["_vk_closed"] else "Открыт") if pd.notna(vk_id) and vk_id else "—"
                tg_u = r["_tg_username"]
                tg_link = f"@{tg_u}" if pd.notna(tg_u) and str(tg_u).strip() else "—"
                d_records.append({
                    "№ п/п": idx_d + 1,
                    "Фамилия": str(r["Фамилия"] or "").title(),
                    "Имя": str(r["Имя"] or "").title(),
                    "Отчество": str(r["Отчество"] or "").title(),
                    "Дата рождения": r["Дата рождения"] or "",
                    "Учреждение": r["Учреждение"] or "Не указано",
                    "Индекс риска (баллы)": int(r["Индекс риска (баллы)"] or 0),
                    "Всего эпизодов": int(r["Всего эпизодов"] or 0),
                    "Высокий риск": int(r["Высокий риск"] or 0),
                    "Средний риск": int(r["Средний риск"] or 0),
                    "Выявленные категории": r["Выявленные категории"] or "",
                    "Профиль ВКонтакте": vk_link,
                    "Приватность ВК": privacy,
                    "Последний визит ВК": r["Последний визит ВК"] or "—",
                    "Аккаунт Telegram": tg_link,
                    "Статус / описание ВК": r["Статус / описание ВК"] or "",
                    "Аномалий профиля": int(r["Аномалий профиля"] or 0),
                })
            df_dos = pd.DataFrame(d_records)
            df_dos.to_excel(writer, sheet_name="Досье фигурантов", index=False)
            ws_dos = writer.sheets["Досье фигурантов"]
            ws_dos.freeze_panes = "A2"
            ws_dos.auto_filter.ref = ws_dos.dimensions
            ws_dos.row_dimensions[1].height = 28
            dos_widths = {1: 7, 2: 18, 3: 15, 4: 18, 5: 13, 6: 18, 7: 15, 8: 13, 9: 13, 10: 13, 11: 34, 12: 24, 13: 13, 14: 17, 15: 18, 16: 32, 17: 14}
            for c_i, w in dos_widths.items():
                ws_dos.column_dimensions[get_column_letter(c_i)].width = w
            for c_i in range(1, len(df_dos.columns) + 1):
                c = ws_dos.cell(row=1, column=c_i)
                c.font = tbl_hdr_font
                c.fill = tbl_hdr_fill
                c.alignment = Alignment(horizontal="center", vertical="center", wrap_text=True)
                c.border = border
            for r_i in range(2, len(df_dos) + 2):
                r_score = ws_dos.cell(row=r_i, column=7).value or 0
                for c_i in range(1, len(df_dos.columns) + 1):
                    c = ws_dos.cell(row=r_i, column=c_i)
                    c.font = Font(name="Calibri", size=10, bold=(c_i in (2, 7)))
                    c.border = border
                    c.alignment = Alignment(horizontal="center" if c_i in (1, 5, 7, 8, 9, 10, 13, 14, 17) else "left", vertical="top", wrap_text=True)
                    if r_score >= 20:
                        c.fill = PatternFill(start_color="FEE2E2", end_color="FEE2E2", fill_type="solid")
                    if c_i == 12 and isinstance(c.value, str) and c.value.startswith("http"):
                        c.hyperlink = c.value
                        c.font = Font(name="Calibri", size=10, color="1D4ED8", underline="single")

        # ================= ЛИСТ 3: ВСЕ МАТЕРИАЛЫ (ДЕТАЛЬНО) =================
        df.to_excel(writer, sheet_name="Все материалы (Детально)", index=False)
        _style_findings_worksheet(writer.sheets["Все материалы (Детально)"], df)

        # ================= ЛИСТЫ 4+: ОТДЕЛЬНАЯ ВКЛАДКА НА КАЖДУЮ КАТЕГОРИЮ =================
        used_sheet_names = {"Сводка и аналитика", "Досье фигурантов", "Все материалы (Детально)"}
        for cat_name, cat_df in df.groupby("Категория угрозы", sort=False):
            clean_sheet = re.sub(r'[\/*?:\[\]]', '_', str(cat_name))[:31].strip()
            if clean_sheet in used_sheet_names:
                clean_sheet = clean_sheet[:28] + "_2"
            used_sheet_names.add(clean_sheet)

            cat_df_copy = cat_df.copy()
            cat_df_copy["№ п/п"] = range(1, len(cat_df_copy) + 1)
            cat_df_copy.to_excel(writer, sheet_name=clean_sheet, index=False)
            _style_findings_worksheet(writer.sheets[clean_sheet], cat_df_copy)

    return output_path
