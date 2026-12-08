import os
from datetime import datetime
from docx import Document
from docx.shared import Inches, Pt, RGBColor
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.enum.table import WD_TABLE_ALIGNMENT


def export_employee_dossier_docx(dossier: dict, output_path: str = None) -> str:
    """Формирует структурированную справку-досье по объекту проверки в формате Word (.docx)."""
    if not dossier:
        return ""

    if not output_path:
        os.makedirs("dossiers", exist_ok=True)
        safe_fio = "".join(c if c.isalnum() or c in (" ", "_") else "_" for c in dossier["full_name"]).strip()
        ts = datetime.now().strftime("%Y-%m-%d_%H-%M")
        output_path = os.path.join("dossiers", f"Справка_Досье_{safe_fio}_{ts}.docx")

    doc = Document()
    style = doc.styles["Normal"]
    style.font.name = "Times New Roman"
    style.font.size = Pt(12)

    # Заголовок
    title_p = doc.add_paragraph()
    title_p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    r_title = title_p.add_run("АНАЛИТИЧЕСКАЯ СПРАВКА-ДОСЬЕ\nПО РЕЗУЛЬТАТАМ МОНИТОРИНГА ОТКРЫТЫХ ИСТОЧНИКОВ")
    r_title.bold = True
    r_title.font.size = Pt(14)

    sub_p = doc.add_paragraph()
    sub_p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    r_sub = sub_p.add_run(f"Сформировано: {datetime.now().strftime('%d.%m.%Y %H:%M')}")
    r_sub.italic = True
    r_sub.font.size = Pt(10)

    # 1. Установочные данные и цифровой профиль
    h1 = doc.add_paragraph()
    r_h1 = h1.add_run("1. Установочные данные и привязанные цифровые идентификаторы")
    r_h1.bold = True
    r_h1.font.size = Pt(12)

    vk_link = f"https://vk.com/id{dossier['vk_user_id']}" if dossier["vk_user_id"] else "Не установлен"
    if dossier["vk_domain"]:
        vk_link += f" (https://vk.com/{dossier['vk_domain']})"

    tg_info = f"@{dossier['tg_username']}" if dossier["tg_username"] else "Не установлен"
    if dossier["tg_user_id"]:
        tg_info += f" (ID: {dossier['tg_user_id']})"

    meta_rows = [
        ("ФИО объекта:", dossier["full_name"]),
        ("Дата рождения:", dossier["birth_date"] or "Не указана"),
        ("Учреждение / подразделение:", dossier["department"] or "Не указано"),
        ("Совокупный индекс риска:", f"{dossier['total_risk_index']} баллов (выявлено эпизодов: {len(dossier['findings'])})"),
        ("Профиль ВКонтакте:", f"{vk_link} (совпадение {dossier['vk_match_score']}%)"),
        ("Режим приватности ВК:", "Закрытый профиль" if dossier["vk_is_closed"] else "Открытый профиль"),
        ("Последняя активность ВК:", dossier["vk_last_seen"] or "Нет данных"),
        ("Статус / описание ВК:", f"{dossier['vk_status_text']} {dossier['vk_about_text']}".strip() or "Отсутствует"),
        ("Аккаунт Telegram:", tg_info),
        ("Дата последней проверки:", dossier["last_checked_at"] or "Не проверялся"),
    ]

    tbl = doc.add_table(rows=len(meta_rows), cols=2)
    tbl.style = "Table Grid"
    tbl.alignment = WD_TABLE_ALIGNMENT.CENTER
    for idx, (k, v) in enumerate(meta_rows):
        row = tbl.rows[idx]
        row.cells[0].width = Inches(2.4)
        row.cells[1].width = Inches(4.1)
        p0 = row.cells[0].paragraphs[0]
        p0.add_run(k).bold = True
        p1 = row.cells[1].paragraphs[0]
        p1.add_run(str(v))

    doc.add_paragraph()

    # 2. Поведенческие аномалии
    if dossier["anomalies"]:
        h2 = doc.add_paragraph()
        h2.add_run("2. Зафиксированные изменения профиля и поведенческие маркеры").bold = True
        for a_type, a_desc, a_date in dossier["anomalies"]:
            p = doc.add_paragraph(style="List Bullet")
            p.add_run(f"[{a_date}] {a_type}: ").bold = True
            p.add_run(a_desc)

    # 3. Детализация выявленных материалов
    h3 = doc.add_paragraph()
    h3.add_run("3. Перечень выявленных материалов, подписок и связей").bold = True

    if not dossier["findings"]:
        doc.add_paragraph("По данному объекту срабатываний по базам и фильтрам не зафиксировано.")
    else:
        for idx, f in enumerate(dossier["findings"], start=1):
            fid, cat, sev, st, w, src_type, src_url, m_text, ev_path, det_at = f
            p = doc.add_paragraph()
            p.add_run(f"Эпизод № {idx} — Категория: «{cat}» (Риск: {sev}, Вес: {w}, Статус: {st})").bold = True

            p_det = doc.add_paragraph()
            p_det.add_run(f"Дата фиксации: {det_at} | Источник: {src_type}\n")
            p_det.add_run(f"Ссылка: {src_url}\n")
            p_det.add_run(f"Содержание / триггеры: {m_text}\n")
            if ev_path:
                p_det.add_run(f"Архив фиксации: {ev_path}")

            # Если в папке доказательств есть сохраненные изображения — прикрепляем первое к справке
            if ev_path and os.path.isdir(ev_path):
                imgs = sorted([fn for fn in os.listdir(ev_path) if fn.lower().endswith((".jpg", ".jpeg", ".png"))])
                if imgs:
                    img_full = os.path.join(ev_path, imgs[0])
                    try:
                        img_p = doc.add_paragraph()
                        img_p.alignment = WD_ALIGN_PARAGRAPH.CENTER
                        img_p.add_run().add_picture(img_full, width=Inches(3.6))
                    except Exception:
                        pass

    doc.save(output_path)
    return os.path.abspath(output_path)
