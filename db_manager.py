import io
import sqlite3
from datetime import datetime, timedelta
import pandas as pd
import msoffcrypto


class DatabaseManager:
    def __init__(self, db_path: str = "monitor_state.db"):
        self.db_path = db_path
        self.conn = sqlite3.connect(self.db_path, check_same_thread=False)
        self._init_tables()

    def _init_tables(self):
        cursor = self.conn.cursor()
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS employees (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                last_name TEXT NOT NULL,
                first_name TEXT NOT NULL,
                middle_name TEXT,
                full_name TEXT NOT NULL,
                birth_date TEXT,
                department TEXT,
                vk_user_id INTEGER,
                vk_match_score INTEGER DEFAULT 0,
                vk_domain TEXT,
                vk_is_closed INTEGER DEFAULT 0,
                vk_last_seen TEXT,
                vk_status_text TEXT,
                vk_about_text TEXT,
                vk_photo_phash TEXT,
                tg_username TEXT,
                tg_user_id INTEGER,
                total_risk_index INTEGER DEFAULT 0,
                last_checked_at TEXT,
                UNIQUE(full_name, birth_date)
            )
        """)
        alter_cols = [
            "ALTER TABLE employees ADD COLUMN last_checked_at TEXT",
            "ALTER TABLE employees ADD COLUMN vk_user_id INTEGER",
            "ALTER TABLE employees ADD COLUMN vk_match_score INTEGER DEFAULT 0",
            "ALTER TABLE employees ADD COLUMN vk_domain TEXT",
            "ALTER TABLE employees ADD COLUMN vk_is_closed INTEGER DEFAULT 0",
            "ALTER TABLE employees ADD COLUMN vk_last_seen TEXT",
            "ALTER TABLE employees ADD COLUMN vk_status_text TEXT",
            "ALTER TABLE employees ADD COLUMN vk_about_text TEXT",
            "ALTER TABLE employees ADD COLUMN vk_photo_phash TEXT",
            "ALTER TABLE employees ADD COLUMN tg_username TEXT",
            "ALTER TABLE employees ADD COLUMN tg_user_id INTEGER",
            "ALTER TABLE employees ADD COLUMN total_risk_index INTEGER DEFAULT 0",
        ]
        for sql in alter_cols:
            try:
                cursor.execute(sql)
            except sqlite3.OperationalError:
                pass

        cursor.execute("""
            CREATE TABLE IF NOT EXISTS user_subscriptions_history (
                employee_id INTEGER,
                vk_user_id INTEGER,
                group_id INTEGER,
                first_seen_at TEXT,
                PRIMARY KEY (employee_id, vk_user_id, group_id)
            )
        """)

        cursor.execute("""
            CREATE TABLE IF NOT EXISTS profile_anomalies (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                employee_id INTEGER,
                anomaly_type TEXT,
                description TEXT,
                detected_at TEXT,
                FOREIGN KEY(employee_id) REFERENCES employees(id)
            )
        """)

        cursor.execute("""
            CREATE TABLE IF NOT EXISTS findings (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                employee_id INTEGER,
                event_uid TEXT UNIQUE,
                category TEXT DEFAULT 'Прочие маркеры',
                severity TEXT DEFAULT 'Средний',
                status TEXT DEFAULT 'Новый',
                weight INTEGER DEFAULT 10,
                source_type TEXT,
                source_url TEXT,
                matched_text TEXT,
                evidence_path TEXT,
                risk_score INTEGER,
                detected_at TEXT,
                FOREIGN KEY(employee_id) REFERENCES employees(id)
            )
        """)
        for sql in (
            "ALTER TABLE findings ADD COLUMN category TEXT DEFAULT 'Прочие маркеры'",
            "ALTER TABLE findings ADD COLUMN severity TEXT DEFAULT 'Средний'",
            "ALTER TABLE findings ADD COLUMN status TEXT DEFAULT 'Новый'",
            "ALTER TABLE findings ADD COLUMN weight INTEGER DEFAULT 10",
        ):
            try:
                cursor.execute(sql)
            except sqlite3.OperationalError:
                pass

        cursor.execute("""
            CREATE INDEX IF NOT EXISTS idx_employees_unlinked_due
            ON employees(last_checked_at, id) WHERE vk_user_id IS NULL
        """)
        cursor.execute("""
            CREATE INDEX IF NOT EXISTS idx_employees_linked_due
            ON employees(last_checked_at, id) WHERE vk_user_id IS NOT NULL
        """)
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_findings_employee ON findings(employee_id)")
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_findings_detected ON findings(detected_at DESC, id DESC)")
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS scan_cursors (
                platform TEXT NOT NULL,
                channel_key TEXT NOT NULL,
                last_id INTEGER NOT NULL DEFAULT 0,
                updated_at TEXT NOT NULL,
                PRIMARY KEY (platform, channel_key)
            )
        """)
        self.conn.commit()

    def _read_excel_in_memory(self, filepath: str, sheet_name=0, password: str = None) -> pd.DataFrame:
        if not password:
            return pd.read_excel(filepath, sheet_name=sheet_name)

        decrypted_workbook = io.BytesIO()
        with open(filepath, "rb") as file:
            office_file = msoffcrypto.OfficeFile(file)
            if office_file.is_encrypted():
                office_file.load_key(password=password)
                office_file.decrypt(decrypted_workbook)
                decrypted_workbook.seek(0)
                return pd.read_excel(decrypted_workbook, sheet_name=sheet_name)
            else:
                return pd.read_excel(filepath, sheet_name=sheet_name)

    def _normalize_birth_date(self, raw_val) -> str:
        if pd.isna(raw_val):
            return ""
        if isinstance(raw_val, (datetime, pd.Timestamp)):
            return raw_val.strftime("%d.%m.%Y")
        val_str = str(raw_val).strip().split(" ")[0]
        for fmt in ("%Y-%m-%d", "%d.%m.%Y", "%d/%m/%Y", "%d-%m-%Y"):
            try:
                return datetime.strptime(val_str, fmt).strftime("%d.%m.%Y")
            except ValueError:
                continue
        return val_str

    def sync_staff_from_excel(self, excel_path: str, col_map: dict, sheet_name=0, password: str = None) -> int:
        df = self._read_excel_in_memory(excel_path, sheet_name=sheet_name, password=password)

        col_last = col_map.get("last_name", "Фамилия")
        col_first = col_map.get("first_name", "Имя")
        col_middle = col_map.get("middle_name", "Отчество")
        col_bdate = col_map.get("birth_date", "Дата рождения")
        col_dept = col_map.get("department", "Учреждение")

        cursor = self.conn.cursor()
        imported_count = 0

        for _, row in df.iterrows():
            raw_last = row.get(col_last)
            raw_first = row.get(col_first)
            if pd.isna(raw_last) or pd.isna(raw_first):
                continue

            last_name = str(raw_last).strip().lower()
            first_name = str(raw_first).strip().lower()
            if not last_name or not first_name:
                continue

            raw_middle = row.get(col_middle)
            middle_name = str(raw_middle).strip().lower() if not pd.isna(raw_middle) else ""

            full_name = " ".join(part for part in (last_name, first_name, middle_name) if part)
            birth_date = self._normalize_birth_date(row.get(col_bdate))
            dept = str(row.get(col_dept, "")).strip() if not pd.isna(row.get(col_dept)) else ""

            cursor.execute("""
                INSERT INTO employees (last_name, first_name, middle_name, full_name, birth_date, department)
                VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(full_name, birth_date) DO UPDATE SET department=excluded.department
            """, (last_name, first_name, middle_name, full_name, birth_date, dept))
            imported_count += 1

        self.conn.commit()
        return imported_count

    def bind_vk_user(self, employee_id: int, vk_user_id: int, match_score: int,
                     domain: str = "", is_closed: bool = False):
        cursor = self.conn.cursor()
        cursor.execute("""
            UPDATE employees
            SET vk_user_id = ?,
                vk_match_score = ?,
                vk_domain = COALESCE(NULLIF(?, ''), vk_domain),
                vk_is_closed = ?
            WHERE id = ? AND (vk_user_id IS NULL OR vk_match_score <= ?)
        """, (vk_user_id, match_score, domain, int(bool(is_closed)), employee_id, match_score))
        self.conn.commit()

    def update_vk_dossier_meta(self, employee_id: int, domain: str, is_closed: bool,
                               last_seen: str, status_text: str, about_text: str,
                               photo_phash: str = "", extracted_tg: str = ""):
        """
        Обновляет досье ВК сотрудника и фиксирует поведенческие аномалии:
          - резкое закрытие ранее открытого профиля
          - смену короткого адреса (domain)
          - привязку обнаруженного Telegram-аккаунта
        """
        cursor = self.conn.cursor()
        row = cursor.execute(
            "SELECT vk_domain, vk_is_closed, vk_status_text, tg_username FROM employees WHERE id = ?",
            (employee_id,)
        ).fetchone()

        now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        if row:
            old_domain, old_closed, old_status, old_tg = row
            if old_closed == 0 and is_closed:
                cursor.execute(
                    "INSERT INTO profile_anomalies (employee_id, anomaly_type, description, detected_at) VALUES (?, ?, ?, ?)",
                    (employee_id, "Закрытие профиля", "Ранее открытый профиль ВК был переведен в закрытый режим.", now_str)
                )
            if old_domain and domain and old_domain != domain:
                cursor.execute(
                    "INSERT INTO profile_anomalies (employee_id, anomaly_type, description, detected_at) VALUES (?, ?, ?, ?)",
                    (employee_id, "Смена адреса страницы", f"Адрес ВК изменен с '{old_domain}' на '{domain}'.", now_str)
                )
            if old_status and status_text and old_status != status_text:
                cursor.execute(
                    "INSERT INTO profile_anomalies (employee_id, anomaly_type, description, detected_at) VALUES (?, ?, ?, ?)",
                    (employee_id, "Смена статуса", f"Новый статус: {status_text[:150]}", now_str)
                )

        cursor.execute("""
            UPDATE employees
            SET vk_domain = COALESCE(NULLIF(?, ''), vk_domain),
                vk_is_closed = ?,
                vk_last_seen = COALESCE(NULLIF(?, ''), vk_last_seen),
                vk_status_text = ?,
                vk_about_text = ?,
                vk_photo_phash = COALESCE(NULLIF(?, ''), vk_photo_phash),
                tg_username = COALESCE(NULLIF(?, ''), tg_username)
            WHERE id = ?
        """, (
            domain, int(bool(is_closed)), last_seen, status_text, about_text,
            photo_phash, extracted_tg.lstrip("@") if extracted_tg else "", employee_id
        ))
        self.conn.commit()

    def bind_tg_user(self, employee_id: int, tg_username: str = "", tg_user_id: int = None):
        cursor = self.conn.cursor()
        cursor.execute("""
            UPDATE employees
            SET tg_username = COALESCE(NULLIF(?, ''), tg_username),
                tg_user_id = COALESCE(?, tg_user_id)
            WHERE id = ?
        """, (tg_username.lstrip("@") if tg_username else "", tg_user_id, employee_id))
        self.conn.commit()

    def recalculate_risk_index(self, employee_id: int):
        cursor = self.conn.cursor()
        total_w = cursor.execute(
            "SELECT COALESCE(SUM(weight), 0) FROM findings WHERE employee_id = ? AND COALESCE(status, 'Новый') != 'Ложное срабатывание'",
            (employee_id,)
        ).fetchone()[0]
        cursor.execute("UPDATE employees SET total_risk_index = ? WHERE id = ?", (int(total_w), employee_id))
        self.conn.commit()

    def count_due_vk_staff(self, recheck_days: int = 7, linked: bool = True) -> int:
        cursor = self.conn.cursor()
        cutoff = (datetime.now() - timedelta(days=recheck_days)).strftime("%Y-%m-%d %H:%M:%S")
        link_clause = "vk_user_id IS NOT NULL" if linked else "vk_user_id IS NULL"
        return cursor.execute(f"""
            SELECT COUNT(*) FROM employees
            WHERE {link_clause}
              AND (last_checked_at IS NULL OR last_checked_at < ?)
        """, (cutoff,)).fetchone()[0]

    def get_known_vk_staff(self, recheck_days: int = 7, limit: int | None = None) -> list[tuple]:
        cursor = self.conn.cursor()
        cutoff = (datetime.now() - timedelta(days=recheck_days)).strftime("%Y-%m-%d %H:%M:%S")
        query = """
            SELECT id, full_name, vk_user_id, vk_match_score
            FROM employees
            WHERE vk_user_id IS NOT NULL
              AND (last_checked_at IS NULL OR last_checked_at < ?)
            ORDER BY last_checked_at ASC NULLS FIRST, id ASC
        """
        params: tuple = (cutoff,)
        if limit is not None:
            query += " LIMIT ?"
            params += (max(1, int(limit)),)
        cursor.execute(query, params)
        return cursor.fetchall()

    def get_unlinked_staff_to_search(self, recheck_days: int = 7, limit: int | None = None) -> list[tuple]:
        cursor = self.conn.cursor()
        cutoff = (datetime.now() - timedelta(days=recheck_days)).strftime("%Y-%m-%d %H:%M:%S")
        query = """
            SELECT id, first_name, last_name, full_name, birth_date
            FROM employees
            WHERE vk_user_id IS NULL
              AND (last_checked_at IS NULL OR last_checked_at < ?)
            ORDER BY last_checked_at ASC NULLS FIRST, id ASC
        """
        params: tuple = (cutoff,)
        if limit is not None:
            query += " LIMIT ?"
            params += (max(1, int(limit)),)
        cursor.execute(query, params)
        return cursor.fetchall()

    def get_all_staff_index(self) -> dict:
        cursor = self.conn.cursor()
        cursor.execute("SELECT id, first_name, last_name, full_name, birth_date FROM employees")
        index = {}
        for emp_id, first_name, last_name, full_name, birth_date in cursor.fetchall():
            index.setdefault((last_name, first_name), []).append((emp_id, full_name, birth_date))
        return index

    def mark_employee_checked(self, employee_id: int):
        cursor = self.conn.cursor()
        now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        cursor.execute("UPDATE employees SET last_checked_at = ? WHERE id = ?", (now_str, employee_id))
        self.conn.commit()

    def get_scan_cursor(self, platform: str, channel_key: str) -> int:
        row = self.conn.execute(
            "SELECT last_id FROM scan_cursors WHERE platform = ? AND channel_key = ?",
            (platform, channel_key)
        ).fetchone()
        return int(row[0]) if row else 0

    def set_scan_cursor(self, platform: str, channel_key: str, last_id: int):
        """Persist a high-water mark after a complete scan; never move it backwards."""
        cursor = self.conn.cursor()
        cursor.execute("""
            INSERT INTO scan_cursors (platform, channel_key, last_id, updated_at)
            VALUES (?, ?, ?, ?)
            ON CONFLICT(platform, channel_key) DO UPDATE SET
                last_id = MAX(scan_cursors.last_id, excluded.last_id),
                updated_at = excluded.updated_at
        """, (platform, channel_key, int(last_id), datetime.now().strftime("%Y-%m-%d %H:%M:%S")))
        self.conn.commit()

    def get_new_subscriptions_delta(self, employee_id: int, vk_user_id: int, current_group_ids: set[int]) -> set[int]:
        cursor = self.conn.cursor()
        cursor.execute("""
            SELECT group_id FROM user_subscriptions_history
            WHERE employee_id = ? AND vk_user_id = ?
        """, (employee_id, vk_user_id))
        known_groups = {row[0] for row in cursor.fetchall()}

        new_groups = current_group_ids - known_groups
        now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

        for gid in new_groups:
            cursor.execute("""
                INSERT OR IGNORE INTO user_subscriptions_history (employee_id, vk_user_id, group_id, first_seen_at)
                VALUES (?, ?, ?, ?)
            """, (employee_id, vk_user_id, gid, now_str))
        self.conn.commit()
        return new_groups

    def save_finding(self, employee_id: int, event_uid: str, source_type: str,
                     source_url: str, matched_text: str, evidence_path: str, risk_score: int,
                     category: str = "Прочие маркеры", severity: str = "Средний", weight: int = 10) -> bool:
        cursor = self.conn.cursor()
        now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        try:
            cursor.execute("""
                INSERT INTO findings (
                    employee_id, event_uid, category, severity, status, weight,
                    source_type, source_url, matched_text, evidence_path, risk_score, detected_at
                )
                VALUES (?, ?, ?, ?, 'Новый', ?, ?, ?, ?, ?, ?, ?)
            """, (employee_id, event_uid, category, severity, weight, source_type, source_url, matched_text, evidence_path, risk_score, now_str))
            self.conn.commit()
            self.recalculate_risk_index(employee_id)
            return True
        except sqlite3.IntegrityError:
            return False

    def update_finding_status(self, finding_id: int, new_status: str):
        cursor = self.conn.cursor()
        row = cursor.execute("SELECT employee_id FROM findings WHERE id = ?", (finding_id,)).fetchone()
        cursor.execute("UPDATE findings SET status = ? WHERE id = ?", (new_status, finding_id))
        self.conn.commit()
        if row:
            self.recalculate_risk_index(row[0])

    def get_employee_full_dossier(self, employee_id: int) -> dict:
        """Возвращает полное досье объекта: анкета, привязанные аккаунты, аномалии и все срабатывания."""
        cursor = self.conn.cursor()
        emp = cursor.execute("""
            SELECT id, last_name, first_name, middle_name, full_name, birth_date, department,
                   vk_user_id, vk_match_score, vk_domain, vk_is_closed, vk_last_seen,
                   vk_status_text, vk_about_text, vk_photo_phash, tg_username, tg_user_id,
                   total_risk_index, last_checked_at
            FROM employees WHERE id = ?
        """, (employee_id,)).fetchone()
        if not emp:
            return {}

        findings = cursor.execute("""
            SELECT id, category, severity, status, weight, source_type, source_url, matched_text, evidence_path, detected_at
            FROM findings
            WHERE employee_id = ?
            ORDER BY detected_at DESC
        """, (employee_id,)).fetchall()

        anomalies = cursor.execute("""
            SELECT anomaly_type, description, detected_at
            FROM profile_anomalies
            WHERE employee_id = ?
            ORDER BY detected_at DESC
        """, (employee_id,)).fetchall()

        return {
            "id": emp[0],
            "last_name": (emp[1] or "").title(),
            "first_name": (emp[2] or "").title(),
            "middle_name": (emp[3] or "").title(),
            "full_name": (emp[4] or "").title(),
            "birth_date": emp[5] or "",
            "department": emp[6] or "",
            "vk_user_id": emp[7],
            "vk_match_score": emp[8] or 0,
            "vk_domain": emp[9] or "",
            "vk_is_closed": bool(emp[10]),
            "vk_last_seen": emp[11] or "",
            "vk_status_text": emp[12] or "",
            "vk_about_text": emp[13] or "",
            "vk_photo_phash": emp[14] or "",
            "tg_username": emp[15] or "",
            "tg_user_id": emp[16],
            "total_risk_index": emp[17] or 0,
            "last_checked_at": emp[18] or "",
            "findings": findings,
            "anomalies": anomalies,
        }


    def get_graph_edges(self, limit: int = 250) -> list[tuple]:
        """Возвращает связи (субъект -> тип связи -> объект -> уровень риска) для графа связей OSINT."""
        cursor = self.conn.cursor()
        edges = []
        # 1. Связи сотрудник -> ВК и Telegram
        emp_rows = cursor.execute("""
            SELECT id, full_name, department, vk_user_id, vk_domain, tg_username, total_risk_index
            FROM employees
            WHERE vk_user_id IS NOT NULL OR tg_username IS NOT NULL
            ORDER BY total_risk_index DESC
            LIMIT ?
        """, (limit,)).fetchall()

        for eid, fname, dept, vk_id, vk_dom, tg_u, r_idx in emp_rows:
            subj = f"{fname.title()} ({dept or '—'})"
            sev = "Высокий" if (r_idx or 0) >= 16 else ("Средний" if (r_idx or 0) > 0 else "Норма")
            if vk_id:
                vk_lbl = f"vk.com/{vk_dom}" if vk_dom else f"vk.com/id{vk_id}"
                edges.append((subj, "Профиль ВКонтакте", vk_lbl, sev, r_idx or 0))
            if tg_u:
                edges.append((subj, "Аккаунт Telegram", f"@{tg_u}", sev, r_idx or 0))

        # 2. Связи сотрудник -> выявленные деструктивные ресурсы / контакты / публикации
        f_rows = cursor.execute("""
            SELECT e.full_name, f.source_type, f.source_url, f.category, COALESCE(f.severity, 'Средний'), COALESCE(f.weight, 10)
            FROM findings f
            JOIN employees e ON f.employee_id = e.id
            WHERE COALESCE(f.status, 'Новый') != 'Ложное срабатывание'
            ORDER BY f.weight DESC, f.id DESC
            LIMIT ?
        """, (limit,)).fetchall()

        for fname, src_type, src_url, cat, sev, w in f_rows:
            subj = fname.title()
            target = src_url.split(" -> ")[-1].strip() if " -> " in (src_url or "") else (src_url or cat)
            edges.append((subj, f"{src_type} [{cat}]", target, sev, w))

        return edges

    def purge_false_positives(self) -> int:
        """Удаляет из базы записи со статусом 'Ложное срабатывание' и пересчитывает индексы риска."""
        cursor = self.conn.cursor()
        affected_emps = [r[0] for r in cursor.execute(
            "SELECT DISTINCT employee_id FROM findings WHERE status = 'Ложное срабатывание'"
        ).fetchall()]
        cur = cursor.execute("DELETE FROM findings WHERE status = 'Ложное срабатывание'")
        deleted = cur.rowcount
        self.conn.commit()
        for eid in affected_emps:
            self.recalculate_risk_index(eid)
        return deleted

    def close(self):
        self.conn.close()
