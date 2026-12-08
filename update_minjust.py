import os
import re
import sys
import pandas as pd

NOISE_WORDS = {
    "http", "www.", "решение", "суда", "области", "республики", "края",
    "сеть", "весна", "база", "братство", "новости", "россия", "свобода", "правда"
}


def extract_clean_entries_from_minjust(filepath: str):
    if not os.path.exists(filepath):
        print(f"Файл '{filepath}' не найден.")
        return

    print(f"Читаю реестр из '{filepath}'...")
    df = None
    if filepath.lower().endswith(".csv"):
        for enc in ("utf-8", "cp1251"):
            try:
                df = pd.read_csv(filepath, sep=None, engine="python", encoding=enc)
                break
            except Exception:
                continue
    else:
        df = pd.read_excel(filepath)

    if df is None:
        print("Не удалось прочитать файл реестра.")
        return

    extracted_titles = set()
    extracted_urls = set()
    extracted_social_channels = set()

    url_pattern = re.compile(r'(?:https?://|www\.)[^\s,\)\]"\'<>]+', flags=re.IGNORECASE)
    quote_pattern = re.compile(r'[«"]([^»"]{6,140})[»"]')

    for _, row in df.iterrows():
        row_text = " ".join(str(v) for v in row.values if pd.notna(v))
        if not row_text.strip():
            continue

        for u in url_pattern.findall(row_text):
            clean_u = u.rstrip(".;:,").lower()
            if len(clean_u) >= 10:
                extracted_urls.add(clean_u)
                # Если в пункте реестра Минюста есть прямая ссылка на группу ВК или канал Telegram — добавляем в базу каналов
                if any(dom in clean_u for dom in ("vk.com/", "vk.ru/", "t.me/", "telegram.me/")):
                    # Отсекаем ссылки на конкретные посты (wall...), берем только сами сообщества/каналы
                    if "/wall" not in clean_u and "/photo" not in clean_u and "/video" not in clean_u:
                        extracted_social_channels.add(clean_u)

        for q in quote_pattern.findall(row_text):
            clean_q = re.sub(r"\s+", " ", q).strip().lower()
            if len(clean_q) >= 8 and len(clean_q.split()) >= 2:
                if not any(stop in clean_q for stop in NOISE_WORDS):
                    extracted_titles.add(clean_q)

    os.makedirs("dictionaries", exist_ok=True)

    # 1. Названия материалов
    books_path = os.path.join("dictionaries", "books_materials.txt")
    existing_books = set()
    if os.path.exists(books_path):
        with open(books_path, "r", encoding="utf-8") as f:
            existing_books = {line.strip().lower() for line in f if line.strip() and not line.startswith("#")}

    all_books = sorted(existing_books | extracted_titles)
    with open(books_path, "w", encoding="utf-8") as f:
        f.write("# ПОЛНЫЙ ОЧИЩЕННЫЙ ПЕРЕЧЕНЬ ИЗ РЕЕСТРА МИНЮСТА РФ\n")
        for item in all_books:
            f.write(item + "\n")

    # 2. Запрещенные ссылки
    urls_path = os.path.join("dictionaries", "banned_urls.txt")
    existing_urls = set()
    if os.path.exists(urls_path):
        with open(urls_path, "r", encoding="utf-8") as f:
            existing_urls = {line.strip().lower() for line in f if line.strip() and not line.startswith("#")}

    all_urls = sorted(existing_urls | extracted_urls)
    with open(urls_path, "w", encoding="utf-8") as f:
        f.write("# ЗАПРЕЩЕННЫЕ ССЫЛКИ И ДОМЕНЫ ИЗ РЕЕСТРА МИНЮСТА РФ\n")
        for u in all_urls:
            f.write(u + "\n")

    # 3. Пополняем базу деструктивных каналов сообществами VK и каналами TG из реестра Минюста
    channels_path = os.path.join("dictionaries", "destructive_channels.txt")
    existing_channels = set()
    if os.path.exists(channels_path):
        with open(channels_path, "r", encoding="utf-8") as f:
            existing_channels = {line.strip().lower() for line in f if line.strip() and not line.startswith("#")}

    new_channels = sorted(extracted_social_channels - existing_channels)
    if new_channels:
        with open(channels_path, "a", encoding="utf-8") as f:
            f.write("\n# --- Автоматически извлечено из реестра Минюста РФ (VK / Telegram) ---\n")
            for ch in new_channels:
                f.write(ch + "\n")

    print(f"Готово! Загружено:")
    print(f" - Очищенных названий материалов: {len(all_books)}")
    print(f" - Запрещенных ссылок: {len(all_urls)}")
    print(f" - Новых сообществ VK / каналов TG в destructive_channels.txt: {len(new_channels)}")


if __name__ == "__main__":
    target_file = sys.argv[1] if len(sys.argv) > 1 else "exportfsem.csv"
    extract_clean_entries_from_minjust(target_file)
