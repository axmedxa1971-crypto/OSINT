import os
import re
import io
import requests
import pymorphy3
from PIL import Image, ExifTags
import numpy as np

from local_ai_filter import LocalSemanticFilter

# Подтвержденные аббревиатуры экстремистских/террористических/деструктивных движений в ВЕРХНЕМ регистре
CASE_SENSITIVE_ABBRS = {
    "РДЬК", "РДК", "ФБК", "ФЗПГ", "НБП", "ДПНИ", "РОНС", "АБТО", "ИГИЛ", "ИГИШ",
    "А.У.Е.", "АУЕ", "М.К.У.", "МКУ", "ЛСР", "NS/WP", "WOTANJUGEND"
}

GENERIC_NOISE_WORDS = {
    "клуб", "школа", "лицей", "гимназия", "колледж", "университет", "институт", "академия",
    "дом культуры", "дк", "библиотека", "музей", "театр", "студия", "кружок", "секция",
    "союз", "ассоциация", "фонд", "совет", "комитет", "центр", "движение", "фронт",
    "лига", "федерация", "общество", "сообщество", "группа", "канал", "чат", "беседа",
    "весна", "лето", "осень", "зима", "рассвет", "заря", "восток", "запад", "север", "юг",
    "сибирь", "красноярск", "россия", "русь", "мир", "жизнь", "сила", "воля", "свобода",
    "правда", "победа", "память", "надежда", "вера", "любовь", "дружба", "братство",
    "охота", "рыбалка", "туризм", "поход", "дача", "сад", "огород", "строительство",
    "ремонт", "авто", "мото", "гараж", "шиномонтаж", "такси", "доставка", "магазин",
    "рынок", "барахолка", "базар", "торговля", "услуги", "мастер", "салон", "красота",
    "фитнес", "тренажерный", "зал", "спорт", "футбол", "хоккей", "волейбол", "баскетбол",
    "бокс", "борьба", "единоборства", "киберспорт", "игры", "геймеры", "аниме", "манга",
    "музыка", "песни", "стихи", "книги", "чтение", "цитаты", "статусы", "мысли", "юмор",
    "мемы", "приколы", "анекдоты", "новости", "сми", "сводка", "подслушано", "типичный",
    "работа", "вакансии", "объявления", "погода", "афиша", "рецепты", "здоровье", "отдых"
}

REPORTING_CONTEXT_RE = re.compile(
    r"\b(репортаж\w*|расследовани\w*|по данным следстви\w*|сообщает пресс-служб\w*|"
    r"возбуждено уголовное дело|задержан\w*|обвиня\w*|осужден\w*|вынесен приговор|"
    r"материалы дела|судебн\w* заседан\w*|разбор случа\w*|разбор инцидент\w*|"
    r"публикаци\w* о|обсуждени\w* тем\w*|анализ пропаганд\w*|"
    r"предупрежда\w* об опасност\w*|памятк\w* по профилактик\w*)\b",
    re.IGNORECASE
)

BENIGN_CONTEXT_RE = re.compile(
    r"\b(профилактик\w*|горячая линия|психолог\w*|фильм\w*|сериал\w*|игра\w*|квест\w*|страйкбол\w*|пейнтбол\w*|"
    r"гороскоп\w*|астролог\w*|рецепт\w*|кулинар\w*|праздник\w*|день рождения|с днем|поздравля\w*|отпуск\w*|море|пляж|ваканси\w*|резюме)\b",
    re.IGNORECASE
)

# Нейтральные обсуждения часто содержат те же слова, что и значимый материал.
# Без явного призыва/инструкции такие посты не должны становиться срабатываниями.
INFORMATIONAL_CONTEXT_RE = re.compile(
    r"\b(новост\w*|сми|сообща\w*|сообщени\w*|по данным|заявил\w*|заявлени\w*|"
    r"документальн\w*|художественн\w* фильм\w*|историческ\w*|архивн\w*|лекци\w*|урок\w*|"
    r"учебник\w*|образовательн\w*|профилактик\w*|осужда\w*|предупрежда\w*|противодейств\w*|"
    r"не поддержива\w*|не призыва\w*|цитат\w*|пересказ\w*|пароди\w*|мем\w*|юмор\w*|"
    r"песн\w*|клип\w*|музык\w*|смотрю фильм\w*|вышел фильм\w*)\b",
    re.IGNORECASE
)

ACTIONABLE_INTENT_RE = re.compile(
    r"\b(?:я|мы)\s+(?!(?:не|никогда|ни\s+за\s+что)\b)(?:планирую|собираюсь|намерен|намерены|готовлю|готовим|"
    r"хочу|хотим|поддерживаю|поддерживаем|призываю|призываем)\b.{0,50}\b"
    r"(?:поджечь|взорвать|убить|расстрелять|напасть|изготовить|вербовать|"
    r"организовать\s+(?:поджог|взрыв|нападение)|совершить\s+(?:поджог|теракт|нападение))\b"
    r"|\b(?:поджигайте|подожгите|сожгите|сжигайте|взорвите|взорви|взрывайте|убей|убейте|убивай|убивайте|расстреляйте|нападайте|нападите|вступайте\s+в\s+бой)\b"
    r"|\b(?:инструкци\w*|пошагов\w*|как\s+(?:сделать|изготовить))\b.{0,60}\b"
    r"(?:взрывчат\w*|взрывн\w*|коктейл\w*\s+молотов\w*|наркот\w*|"
    r"поджог\w*|оружи\w*|бомб\w*)\b"
    r"|\b(?:купить|продам|продаю|заказать)\b.{0,40}\b"
    r"(?:мефедрон\w*|наркот\w*|закладк\w*|героин\w*|кокаин\w*|амфетамин\w*)\b",
    re.IGNORECASE | re.DOTALL
)

LOW_VALUE_SOCIAL_RE = re.compile(
    r"\b(доброе утро|спокойной ночи|хорошего дня|отличного дня|с днем рождения|"
    r"поздравляю|с праздником|как дела|всем привет|спасибо за подписк\w*|"
    r"подписывайтесь|ставьте лайк|не забудьте лайк|отметьте друзей)\b",
    re.IGNORECASE
)

# Оперативно значимые тематические паттерны (экстремизм, диверсии, АУЕ/криминальная субкультура, оружие/ВВ, коррупция/слив)
OPERATIONAL_PATTERNS = [
    ("Экстремизм и терроризм", 18, re.compile(r"\b(легион\s+свобод\w*\s+росси\w*|русск\w*\s+добровольческ\w*\s+корпус\w*|правый\s+сектор|батальон\s+азов|полк\s+азов|исламск\w*\s+государств\w*|хизб\s+ут[\s-]тахрир|колумбайн\w*|маньяк\w*\s+культ\w*\s+убийц)\b", re.IGNORECASE)),
    ("Диверсии и поджоги", 18, re.compile(r"\b(поджог\w*\s+(военкомат\w*|релейн\w*|вышк\w*|администрац\w*|отдел\w*)|рельсов\w*\s+войн\w*|коктейл\w*\s+молотов\w*|самодельн\w*\s+взрывн\w*|изготовлен\w*\s+взрывчат\w*|диверси\w*\s+(на\s+жд|железн\w*|объект\w*))\b", re.IGNORECASE)),
    ("Криминальная субкультура (АУЕ)", 16, re.compile(r"\b(арестантск\w*\s+(уклад|уголовн\w*\s+единств\w*)|жизнь\s+ворам|воровск\w*\s+ход\w*|воровск\w*\s+поняти\w*|положенец|смотрящ\w*\s+за\s+(зоной|лагерем|хатой|бараком)|блатн\w*\s+комитет|воровск\w*\s+общак)\b", re.IGNORECASE)),
    ("Наркотики и ПАВ", 15, re.compile(r"\b(закладк\w*\s+(меф\w*|соль\w*|гаш\w*|амф\w*|героин\w*|наркот\w*)|кладмен\w*|купить\s+(мефедрон\w*|соль|гашиш\w*|амфетамин\w*|героин\w*|кокаин\w*)|бот\s+автопродаж)\b", re.IGNORECASE)),
    ("Суицидальный риск", 15, re.compile(r"\b(суицид\w*|покончить\s+с\s+собой|свести\s+счеты\s+с\s+жизнью|синий\s+кит|групп\w*\s+смерти)\b", re.IGNORECASE)),
]

LEMMA_CATEGORIES = {
    "экстремизм": "Экстремизм и терроризм",
    "экстремистский": "Экстремизм и терроризм",
    "терроризм": "Экстремизм и терроризм",
    "террористический": "Экстремизм и терроризм",
    "теракт": "Экстремизм и терроризм",
    "диверсия": "Диверсии и поджоги",
    "диверсант": "Диверсии и поджоги",
    "поджог": "Диверсии и поджоги",
    "военкомат": "Диверсии и поджоги",
    "рельсовый": "Диверсии и поджоги",
    "вербовка": "Экстремизм и терроризм",
    "свастика": "Экстремизм и терроризм",
    "неонацизм": "Экстремизм и терроризм",
    "суицид": "Суицидальный риск",
    "суицидальный": "Суицидальный риск",
    "самоубийство": "Суицидальный риск",
    "мефедрон": "Наркотики и ПАВ",
    "амфетамин": "Наркотики и ПАВ",
    "героин": "Наркотики и ПАВ",
    "гашиш": "Наркотики и ПАВ",
    "марихуана": "Наркотики и ПАВ",
    "кокаин": "Наркотики и ПАВ",
}

CATEGORY_PRIORITY = [
    "Экстремизм и терроризм",
    "Диверсии и поджоги",
    "Криминальная субкультура (АУЕ)",
    "Деструктивные сообщества и каналы",
    "Запрещенные материалы (Минюст)",
    "Связи и круг общения",
    "Наркотики и ПАВ",
    "Суицидальный риск",
    "Деструктивные комментарии и призывы",
]


def compute_image_phash_from_bytes(img_bytes: bytes) -> str:
    try:
        img = Image.open(io.BytesIO(img_bytes)).convert("L").resize((9, 8), Image.Resampling.LANCZOS)
        pixels = np.asarray(img, dtype=np.float32)
        diff = pixels[:, 1:] > pixels[:, :-1]
        bits = "".join("1" if b else "0" for b in diff.flatten())
        return f"{int(bits, 2):016x}"
    except Exception:
        return ""


def compute_image_phash_from_url(url: str) -> str:
    if not url:
        return ""
    try:
        resp = requests.get(url, timeout=8)
        resp.raise_for_status()
        return compute_image_phash_from_bytes(resp.content)
    except Exception:
        return ""


def phash_similarity(hash1: str, hash2: str) -> float:
    if not hash1 or not hash2 or len(hash1) != len(hash2):
        return 0.0
    try:
        val1 = int(hash1, 16)
        val2 = int(hash2, 16)
        dist = (val1 ^ val2).bit_count()
        return round((1.0 - dist / 64.0) * 100.0, 1)
    except Exception:
        return 0.0


def extract_exif_metadata(img_bytes: bytes) -> dict:
    meta = {}
    try:
        img = Image.open(io.BytesIO(img_bytes))
        raw_exif = img._getexif()
        if not raw_exif:
            return meta
        for tag_id, val in raw_exif.items():
            tag = ExifTags.TAGS.get(tag_id, tag_id)
            if tag in ("DateTimeOriginal", "Model", "Make", "Software"):
                meta[str(tag)] = str(val)
            elif tag == "GPSInfo" and isinstance(val, dict):
                meta["HasGPS"] = True
    except Exception:
        pass
    return meta


def extract_telegram_handles(text: str) -> list[str]:
    if not text:
        return []
    handles = set()
    for m in re.finditer(r"(?:https?://)?(?:t\.me|telegram\.me)/([a-zA-Z0-9_]{5,32})", text, flags=re.IGNORECASE):
        slug = m.group(1).lower()
        if slug not in ("joinchat", "s", "addstickers", "share"):
            handles.add("@" + slug)
    for m in re.finditer(r"(?<![a-zA-Z0-9_.])@([a-zA-Z0-9_]{5,32})", text):
        handles.add("@" + m.group(1).lower())
    return sorted(handles)


def load_destructive_channels(filepath: str) -> dict:
    result = {"vk_ids": set(), "vk_domains": set(), "tg_handles": [], "titles": set()}
    if not filepath or not os.path.exists(filepath):
        return result

    with open(filepath, "r", encoding="utf-8") as f:
        for line in f:
            raw = line.strip()
            if not raw or raw.startswith("#"):
                continue
            low = raw.lower()

            if low.isdigit():
                result["vk_ids"].add(int(low))
                continue

            vk_match = re.search(r"(?:vk\.com|vk\.ru)/([^/?#\s]+)", low)
            if vk_match:
                slug = vk_match.group(1)
                if slug.startswith(("club", "public")) and slug[4:].isdigit():
                    result["vk_ids"].add(int(slug[4:]))
                elif slug.startswith("event") and slug[5:].isdigit():
                    result["vk_ids"].add(int(slug[5:]))
                else:
                    result["vk_domains"].add(slug)
                continue

            if low.startswith("@") or "t.me/" in low or "telegram.me/" in low:
                result["tg_handles"].append(raw)
                tg_slug = re.sub(r"^.*(?:t\.me|telegram\.me)/|^@", "", low).split("/")[0].split("?")[0]
                if tg_slug:
                    result["titles"].add(tg_slug)
                continue

            if len(low) >= 6 and low not in GENERIC_NOISE_WORDS:
                result["titles"].add(low)

    return result


def load_dictionary_file(filepath: str) -> list[str]:
    if not filepath or not os.path.exists(filepath):
        return []
    items = []
    with open(filepath, "r", encoding="utf-8") as f:
        for line in f:
            clean_line = line.strip()
            if clean_line and not clean_line.startswith("#"):
                items.append(clean_line.lower())
    return items


class ContentAnalyzer:
    def __init__(self, lemma_markers: set[str], regex_markers: list[str],
                 dict_paths: dict = None, use_ocr: bool = False,
                 semantic_filter_config: dict = None, log_fn=print):
        self.morph = pymorphy3.MorphAnalyzer()
        self.semantic_filter = LocalSemanticFilter(semantic_filter_config, log_fn=log_fn)

        all_lemmas = set(w.lower() for w in lemma_markers)
        self.org_phrases = []
        self.book_phrases = []
        self.abbr_markers = []
        self.channel_stopwords = set()

        if dict_paths:
            extra_lemmas = load_dictionary_file(dict_paths.get("keywords_file"))
            all_lemmas.update(extra_lemmas)

            orgs = load_dictionary_file(dict_paths.get("organizations_file"))
            books = load_dictionary_file(dict_paths.get("books_file"))
            self.banned_urls = [
                u for u in load_dictionary_file(dict_paths.get("urls_file"))
                if len(u) >= 18 and u.rstrip("/") not in ("https://vk.com", "http://vk.com", "https://t.me", "https://youtube.com", "https://www.youtube.com")
            ]
            self.channel_stopwords = set(load_dictionary_file(dict_paths.get("stopwords_file")))

            for item in orgs:
                norm_item = self.normalize_text(item)
                if len(norm_item) < 7 or norm_item in GENERIC_NOISE_WORDS:
                    continue
                if norm_item.upper() in CASE_SENSITIVE_ABBRS:
                    self.abbr_markers.append(norm_item.upper())
                elif len(norm_item.split()) >= 2 or len(norm_item) >= 10:
                    self.org_phrases.append(norm_item)

            for item in books:
                norm_item = self.normalize_text(item)
                if len(norm_item) < 12 and len(norm_item.split()) < 2:
                    continue
                if norm_item in GENERIC_NOISE_WORDS:
                    continue
                self.book_phrases.append(norm_item)

            self.destructive_channels = load_destructive_channels(dict_paths.get("destructive_channels_file"))
        else:
            self.banned_urls = []
            self.destructive_channels = {"vk_ids": set(), "vk_domains": set(), "tg_handles": [], "titles": set()}

        self.org_phrases = sorted(set(self.org_phrases), key=len, reverse=True)
        self.org_regex = (
            re.compile(r"(?<![а-яёa-z0-9])(" + "|".join(re.escape(p) for p in self.org_phrases) + r")(?![а-яёa-z0-9])", re.IGNORECASE)
            if self.org_phrases else None
        )

        self.book_phrases = sorted(set(self.book_phrases), key=len, reverse=True)
        self.book_regex = (
            re.compile(r"(?<![а-яёa-z0-9])(" + "|".join(re.escape(p) for p in self.book_phrases) + r")(?![а-яёa-z0-9])", re.IGNORECASE)
            if self.book_phrases else None
        )

        self.abbr_markers = sorted(set(self.abbr_markers), key=len, reverse=True)
        self.abbr_regex = (
            re.compile(r"(?<![А-ЯЁA-Z0-9])(" + "|".join(re.escape(a) for a in self.abbr_markers) + r")(?![А-ЯЁA-Z0-9])")
            if self.abbr_markers else None
        )

        self.lemma_markers = {self.morph.parse(w)[0].normal_form for w in all_lemmas if w}
        self.regex_markers = [re.compile(p, re.IGNORECASE) for p in regex_markers]

        self.use_ocr = use_ocr
        self.ocr_reader = None
        if self.use_ocr:
            try:
                import easyocr
                self.ocr_reader = easyocr.Reader(["ru", "en"], gpu=False)
            except Exception as e:
                print(f"Предупреждение: модуль OCR не загружен ({e}).")
                self.use_ocr = False

    def normalize_text(self, text: str) -> str:
        if not text:
            return ""
        text = text.lower()
        text = re.sub(r"(?<=[а-яё])[\.\-\_\*]+(?=[а-яё])", "", text)
        text = re.sub(r"\s+", " ", text).strip()
        return text

    def is_destructive_channel(self, vk_group_id: int = None, vk_screen_name: str = "",
                               tg_username: str = "", title: str = "") -> str | None:
        if vk_group_id and int(vk_group_id) in self.destructive_channels["vk_ids"]:
            return f"ID сообщества ВК {vk_group_id} в базе деструктивных каналов"
        if vk_screen_name and vk_screen_name.strip().lower() in self.destructive_channels["vk_domains"]:
            return f"Адрес ВК '{vk_screen_name}' в базе деструктивных каналов"
        if tg_username and tg_username.strip().lower().lstrip("@") in self.destructive_channels["titles"]:
            return f"Telegram-канал @{tg_username.strip().lstrip('@')} в базе деструктивных каналов"
        if title and title.strip().lower() in self.destructive_channels["titles"]:
            return f"Название '{title}' в базе деструктивных каналов"
        return None

    def resolve_primary_category(self, categories: set[str]) -> str:
        for cat in CATEGORY_PRIORITY:
            if cat in categories:
                return cat
        return "Деструктивные комментарии и призывы"

    def compute_severity(self, weight: int, category: str) -> str:
        if category in ("Экстремизм и терроризм", "Диверсии и поджоги", "Криминальная субкультура (АУЕ)", "Деструктивные сообщества и каналы") or weight >= 16:
            return "Высокий"
        if weight >= 12:
            return "Средний"
        return "Информационный"

    def evaluate_text(self, raw_text: str, is_group_meta: bool = False, group_title: str = "") -> tuple[int, list[str], str, str]:
        if not raw_text:
            return 0, [], "Деструктивные комментарии и призывы", "Информационный"

        title_lower = group_title.lower()
        is_news_like_group = is_group_meta and any(sw in title_lower for sw in self.channel_stopwords)

        if is_group_meta:
            if is_news_like_group:
                return 0, [], "Деструктивные комментарии и призывы", "Информационный"
            if any(re.search(rf"(?<![а-яё]){re.escape(sw)}(?![а-яё])", title_lower) for sw in GENERIC_NOISE_WORDS):
                clean_title = self.normalize_text(group_title)
                has_direct_org = bool(self.org_regex and self.org_regex.search(clean_title)) or bool(self.abbr_regex and self.abbr_regex.search(group_title))
                if not has_direct_org:
                    return 0, [], "Деструктивные комментарии и призывы", "Информационный"

        clean_text = self.normalize_text(raw_text)

        # Suppress reporting, educational, cultural and ordinary social context
        # unless the post contains a direct, non-negated intent or imperative.
        # This prevents a source/article about an incident from being treated as
        # endorsement merely because it contains the same key terms.
        actionable_intent = ACTIONABLE_INTENT_RE.search(clean_text)
        if not is_group_meta and not actionable_intent:
            if (INFORMATIONAL_CONTEXT_RE.search(clean_text)
                    or REPORTING_CONTEXT_RE.search(clean_text)
                    or LOW_VALUE_SOCIAL_RE.search(clean_text)):
                return 0, [], "Деструктивные комментарии и призывы", "Информационный"

        weight = 0
        triggers = []
        found_categories = set()
        strong_hit = False

        # First-person violent intent, explicit imperatives, and concrete
        # instructions/sales are high-confidence signals even in otherwise
        # informational-looking text.
        intent_match = actionable_intent
        if intent_match:
            weight += 16
            strong_hit = True
            triggers.append(f"ЯВНОЕ_НАМЕРЕНИЕ:{intent_match.group(0)}")
            if re.search(r"поджечь|поджиг|подожг|сожг|взорв|убить|убей|убива|расстрел|напасть|напад|взрывчат|оружи|бомб", intent_match.group(0)):
                found_categories.add("Диверсии и поджоги")
            else:
                found_categories.add("Деструктивные комментарии и призывы")

        # 0. Прямые оперативно значимые паттерны (экстремизм, диверсии, АУЕ, наркосбыт, суицид)
        for op_cat, op_w, op_re in OPERATIONAL_PATTERNS:
            m = op_re.search(clean_text)
            if m:
                weight += op_w
                strong_hit = True
                triggers.append(f"ОПЕРАТИВ_МАРКЕР:{m.group(0)}")
                found_categories.add(op_cat)

        # 1. Запрещенные ссылки из реестра Минюста (+16 баллов)
        raw_lower = raw_text.lower()
        for bad_url in self.banned_urls:
            if bad_url in raw_lower:
                weight += 16
                strong_hit = True
                triggers.append(f"ССЫЛКА_МИНЮСТ:{bad_url}")
                found_categories.add("Запрещенные материалы (Минюст)")

        # 2. Террористические и экстремистские организации из перечней (+15 баллов)
        if self.org_regex:
            for match in self.org_regex.finditer(clean_text):
                matched_str = match.group(0).lower().strip()
                if matched_str not in GENERIC_NOISE_WORDS:
                    weight += 15
                    strong_hit = True
                    triggers.append(f"ОРГ_РЕЕСТР:{match.group(0)}")
                    found_categories.add("Экстремизм и терроризм")

        # 3. Запрещенные материалы из списка Минюста (+14 баллов)
        if self.book_regex:
            for match in self.book_regex.finditer(clean_text):
                matched_str = match.group(0).lower().strip()
                if is_group_meta and len(matched_str.split()) < 2:
                    continue
                if matched_str not in GENERIC_NOISE_WORDS:
                    weight += 14
                    strong_hit = True
                    triggers.append(f"МАТЕРИАЛ_МИНЮСТ:{match.group(0)}")
                    found_categories.add("Запрещенные материалы (Минюст)")

        # 4. Подтвержденные аббревиатуры строго в верхнем регистре (+14 баллов)
        if self.abbr_regex:
            for match in self.abbr_regex.finditer(raw_text):
                weight += 14
                strong_hit = True
                triggers.append(f"АББР:{match.group(0)}")
                found_categories.add("Экстремизм и терроризм")

        # 5. Пользовательские регулярные выражения (+14 баллов)
        for pattern in self.regex_markers:
            if pattern.search(clean_text):
                weight += 14
                strong_hit = True
                triggers.append(f"REGEX:{pattern.pattern}")
                found_categories.add("Деструктивные комментарии и призывы")

        # 6. Ключевые слова-леммы (+3 балла — только усилитель при наличии >=3 маркеров и без бытового контекста)
        if not is_group_meta:
            words = re.findall(r"[а-яё]{5,}", clean_text)
            matched_lemmas = set()
            for word in words:
                normal_form = self.morph.parse(word)[0].normal_form
                if normal_form in self.lemma_markers and normal_form not in GENERIC_NOISE_WORDS:
                    matched_lemmas.add(normal_form)

            if not strong_hit and BENIGN_CONTEXT_RE.search(clean_text):
                return 0, [], "Деструктивные комментарии и призывы", "Информационный"

            for ml in matched_lemmas:
                weight += 3
                triggers.append(f"СЛОВО:{ml}")
                found_categories.add(LEMMA_CATEGORIES.get(ml, "Деструктивные комментарии и призывы"))

        if not is_group_meta:
            if not strong_hit and len([t for t in triggers if t.startswith("СЛОВО:")]) < 3:
                return 0, [], "Деструктивные комментарии и призывы", "Информационный"
            if weight < 12:
                return 0, [], "Деструктивные комментарии и призывы", "Информационный"

        primary_cat = self.resolve_primary_category(found_categories)
        severity = self.compute_severity(weight, primary_cat)

        # The local model is a conservative second-stage filter for rule-based
        # candidates only. Uncertain/model errors never erase a rule match.
        if not is_group_meta and weight >= 12:
            ai_result = self.semantic_filter.classify(raw_text)
            if ai_result:
                label = ai_result["label"]
                confidence = ai_result["confidence"]
                if (label == "irrelevant" and
                        confidence >= self.semantic_filter.min_irrelevant_confidence):
                    return 0, [], "Деструктивные комментарии и призывы", "Информационный"
                if label == "relevant" and confidence >= 0.70:
                    triggers.append(f"ИИ: релевантно ({confidence:.0%})")
                else:
                    triggers.append(f"ИИ: нужна ручная проверка ({label}, {confidence:.0%})")

        return weight, list(dict.fromkeys(triggers)), primary_cat, severity

    def extract_text_from_image_url(self, image_url: str) -> str:
        if not self.use_ocr or not self.ocr_reader:
            return ""
        try:
            resp = requests.get(image_url, timeout=10)
            resp.raise_for_status()
            img = Image.open(io.BytesIO(resp.content)).convert("RGB")
            img_np = np.array(img)
            results = self.ocr_reader.readtext(img_np, detail=0)
            return " ".join(results)
        except Exception:
            return ""
