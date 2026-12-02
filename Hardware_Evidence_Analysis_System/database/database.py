import sqlite3
from pathlib import Path
from datetime import datetime


class ForensicDatabase:

    def __init__(self, db_path="forensic_database.db"):
        self.db_path = Path(db_path)
        self.initialize_database()

    def connect(self):
        connection = sqlite3.connect(self.db_path)
        connection.row_factory = sqlite3.Row
        return connection

    def initialize_database(self):

        connection = self.connect()
        cursor = connection.cursor()

        # CASES
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS cases (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                case_number TEXT UNIQUE NOT NULL,
                case_name TEXT NOT NULL,
                investigator TEXT,
                description TEXT,
                status TEXT DEFAULT 'OPEN',
                created_at TEXT NOT NULL
            )
        """)

        # EVIDENCE
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS evidence (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                evidence_number TEXT UNIQUE NOT NULL,
                case_id INTEGER,
                file_name TEXT NOT NULL,
                file_path TEXT NOT NULL,
                file_size INTEGER,
                md5 TEXT,
                sha1 TEXT,
                sha256 TEXT,
                sha512 TEXT,
                collected_at TEXT NOT NULL,

                FOREIGN KEY(case_id)
                REFERENCES cases(id)
            )
        """)

        # HARDWARE
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS hardware (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                case_id INTEGER,
                hostname TEXT,
                username TEXT,
                operating_system TEXT,
                os_version TEXT,
                platform TEXT,
                processor TEXT,
                architecture TEXT,
                physical_cores INTEGER,
                logical_cores INTEGER,
                total_ram REAL,
                available_ram REAL,
                collected_at TEXT NOT NULL,

                FOREIGN KEY(case_id)
                REFERENCES cases(id)
            )
        """)

        # CHAIN OF CUSTODY
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS chain_of_custody (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                evidence_id INTEGER NOT NULL,
                action TEXT NOT NULL,
                investigator TEXT,
                notes TEXT,
                timestamp TEXT NOT NULL,

                FOREIGN KEY(evidence_id)
                REFERENCES evidence(id)
            )
        """)

        # FINDINGS
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS findings (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                evidence_id INTEGER,
                severity TEXT,
                title TEXT,
                description TEXT,
                created_at TEXT NOT NULL,

                FOREIGN KEY(evidence_id)
                REFERENCES evidence(id)
            )
        """)

        connection.commit()
        connection.close()

    # --------------------------------------------------
    # CASE MANAGEMENT
    # --------------------------------------------------

    def create_case(
        self,
        case_number,
        case_name,
        investigator="",
        description=""
    ):

        connection = self.connect()
        cursor = connection.cursor()

        try:

            cursor.execute("""
                INSERT INTO cases
                (
                    case_number,
                    case_name,
                    investigator,
                    description,
                    status,
                    created_at
                )
                VALUES (?, ?, ?, ?, ?, ?)
            """, (
                case_number,
                case_name,
                investigator,
                description,
                "OPEN",
                datetime.now().isoformat()
            ))

            connection.commit()

            return cursor.lastrowid

        except sqlite3.IntegrityError:
            return None

        finally:
            connection.close()

    def get_cases(self):

        connection = self.connect()

        rows = connection.execute("""
            SELECT *
            FROM cases
            ORDER BY id DESC
        """).fetchall()

        connection.close()

        return rows

    def get_case(self, case_id):

        connection = self.connect()

        row = connection.execute("""
            SELECT *
            FROM cases
            WHERE id = ?
        """, (case_id,)).fetchone()

        connection.close()

        return row

    def count_cases(self):

        connection = self.connect()

        result = connection.execute("""
            SELECT COUNT(*) AS total
            FROM cases
        """).fetchone()

        connection.close()

        return result["total"]

    def close_case(self, case_id):

        connection = self.connect()

        connection.execute("""
            UPDATE cases
            SET status = 'CLOSED'
            WHERE id = ?
        """, (case_id,))

        connection.commit()
        connection.close()

    # --------------------------------------------------
    # EVIDENCE MANAGEMENT
    # --------------------------------------------------

    def add_evidence(
        self,
        evidence_number,
        case_id,
        file_name,
        file_path,
        file_size,
        md5,
        sha1,
        sha256,
        sha512
    ):

        connection = self.connect()
        cursor = connection.cursor()

        try:

            cursor.execute("""
                INSERT INTO evidence
                (
                    evidence_number,
                    case_id,
                    file_name,
                    file_path,
                    file_size,
                    md5,
                    sha1,
                    sha256,
                    sha512,
                    collected_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                evidence_number,
                case_id,
                file_name,
                file_path,
                file_size,
                md5,
                sha1,
                sha256,
                sha512,
                datetime.now().isoformat()
            ))

            connection.commit()

            return cursor.lastrowid

        except sqlite3.IntegrityError:
            return None

        finally:
            connection.close()

    def get_evidence(self, case_id=None):

        connection = self.connect()

        if case_id is None:

            rows = connection.execute("""
                SELECT
                    e.*,
                    c.case_number,
                    c.case_name
                FROM evidence e
                LEFT JOIN cases c
                    ON e.case_id = c.id
                ORDER BY e.id DESC
            """).fetchall()

        else:

            rows = connection.execute("""
                SELECT
                    e.*,
                    c.case_number,
                    c.case_name
                FROM evidence e
                LEFT JOIN cases c
                    ON e.case_id = c.id
                WHERE e.case_id = ?
                ORDER BY e.id DESC
            """, (case_id,)).fetchall()

        connection.close()

        return rows

    def get_evidence_by_id(self, evidence_id):

        connection = self.connect()

        row = connection.execute("""
            SELECT *
            FROM evidence
            WHERE id = ?
        """, (evidence_id,)).fetchone()

        connection.close()

        return row

    def count_evidence(self):

        connection = self.connect()

        result = connection.execute("""
            SELECT COUNT(*) AS total
            FROM evidence
        """).fetchone()

        connection.close()

        return result["total"]

    # --------------------------------------------------
    # HARDWARE
    # --------------------------------------------------

    def add_hardware(self, hardware):

        connection = self.connect()
        cursor = connection.cursor()

        cursor.execute("""
            INSERT INTO hardware
            (
                case_id,
                hostname,
                username,
                operating_system,
                os_version,
                platform,
                processor,
                architecture,
                physical_cores,
                logical_cores,
                total_ram,
                available_ram,
                collected_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            hardware.get("case_id"),
            hardware.get("hostname"),
            hardware.get("username"),
            hardware.get("operating_system"),
            hardware.get("os_version"),
            hardware.get("platform"),
            hardware.get("processor"),
            hardware.get("architecture"),
            hardware.get("physical_cores"),
            hardware.get("logical_cores"),
            hardware.get("total_ram"),
            hardware.get("available_ram"),
            datetime.now().isoformat()
        ))

        connection.commit()

        hardware_id = cursor.lastrowid

        connection.close()

        return hardware_id

    def get_hardware(self, case_id=None):

        connection = self.connect()

        if case_id is None:

            rows = connection.execute("""
                SELECT *
                FROM hardware
                ORDER BY id DESC
            """).fetchall()

        else:

            rows = connection.execute("""
                SELECT *
                FROM hardware
                WHERE case_id = ?
                ORDER BY id DESC
            """, (case_id,)).fetchall()

        connection.close()

        return rows

    def count_hardware(self):

        connection = self.connect()

        result = connection.execute("""
            SELECT COUNT(*) AS total
            FROM hardware
        """).fetchone()

        connection.close()

        return result["total"]

    # --------------------------------------------------
    # CHAIN OF CUSTODY
    # --------------------------------------------------

    def add_custody_event(
        self,
        evidence_id,
        action,
        investigator,
        notes=""
    ):

        connection = self.connect()

        cursor = connection.cursor()

        cursor.execute("""
            INSERT INTO chain_of_custody
            (
                evidence_id,
                action,
                investigator,
                notes,
                timestamp
            )
            VALUES (?, ?, ?, ?, ?)
        """, (
            evidence_id,
            action,
            investigator,
            notes,
            datetime.now().isoformat()
        ))

        connection.commit()

        event_id = cursor.lastrowid

        connection.close()

        return event_id

    def get_custody_events(self, evidence_id):

        connection = self.connect()

        rows = connection.execute("""
            SELECT *
            FROM chain_of_custody
            WHERE evidence_id = ?
            ORDER BY id ASC
        """, (evidence_id,)).fetchall()

        connection.close()

        return rows

    # --------------------------------------------------
    # FINDINGS
    # --------------------------------------------------

    def add_finding(
        self,
        evidence_id,
        severity,
        title,
        description
    ):

        connection = self.connect()

        cursor = connection.cursor()

        cursor.execute("""
            INSERT INTO findings
            (
                evidence_id,
                severity,
                title,
                description,
                created_at
            )
            VALUES (?, ?, ?, ?, ?)
        """, (
            evidence_id,
            severity,
            title,
            description,
            datetime.now().isoformat()
        ))

        connection.commit()

        finding_id = cursor.lastrowid

        connection.close()

        return finding_id

    def get_findings(self, evidence_id=None):

        connection = self.connect()

        if evidence_id is None:

            rows = connection.execute("""
                SELECT *
                FROM findings
                ORDER BY id DESC
            """).fetchall()

        else:

            rows = connection.execute("""
                SELECT *
                FROM findings
                WHERE evidence_id = ?
                ORDER BY id DESC
            """, (evidence_id,)).fetchall()

        connection.close()

        return rows