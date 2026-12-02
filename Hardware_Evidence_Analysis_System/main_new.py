import sys
import os
import platform
import socket
import getpass
import sqlite3
import hashlib
from datetime import datetime

import psutil

from PySide6.QtCore import Qt, QTimer
from PySide6.QtGui import QFont
from PySide6.QtWidgets import (
    QApplication,
    QMainWindow,
    QWidget,
    QFrame,
    QLabel,
    QPushButton,
    QVBoxLayout,
    QHBoxLayout,
    QGridLayout,
    QStackedWidget,
    QTableWidget,
    QTableWidgetItem,
    QProgressBar,
    QLineEdit,
    QTextEdit,
    QMessageBox,
    QFileDialog,
    QHeaderView,
    QComboBox,
)


# ============================================================
# DATABASE
# ============================================================

class DatabaseManager:

    def __init__(self, database="forensic_database.db"):
        self.database = database
        self.create_tables()

    def connect(self):
        return sqlite3.connect(self.database)

    def create_tables(self):

        connection = self.connect()
        cursor = connection.cursor()

        cursor.execute("""
            CREATE TABLE IF NOT EXISTS cases (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                case_name TEXT NOT NULL,
                investigator TEXT,
                description TEXT,
                created_at TEXT
            )
        """)

        cursor.execute("""
            CREATE TABLE IF NOT EXISTS evidence (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                case_id INTEGER,
                file_name TEXT,
                file_path TEXT,
                file_size INTEGER,
                sha256 TEXT,
                md5 TEXT,
                collected_at TEXT
            )
        """)

        cursor.execute("""
            CREATE TABLE IF NOT EXISTS hardware (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                hostname TEXT,
                username TEXT,
                operating_system TEXT,
                processor TEXT,
                ram TEXT,
                collected_at TEXT
            )
        """)

        connection.commit()
        connection.close()

    def add_case(self, name, investigator, description):

        connection = self.connect()
        cursor = connection.cursor()

        cursor.execute("""
            INSERT INTO cases
            (case_name, investigator, description, created_at)
            VALUES (?, ?, ?, ?)
        """, (
            name,
            investigator,
            description,
            datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        ))

        connection.commit()
        connection.close()

    def add_evidence(
        self,
        case_id,
        file_name,
        file_path,
        file_size,
        sha256,
        md5
    ):

        connection = self.connect()
        cursor = connection.cursor()

        cursor.execute("""
            INSERT INTO evidence
            (
                case_id,
                file_name,
                file_path,
                file_size,
                sha256,
                md5,
                collected_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?)
        """, (
            case_id,
            file_name,
            file_path,
            file_size,
            sha256,
            md5,
            datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        ))

        connection.commit()
        connection.close()

    def get_cases(self):

        connection = self.connect()
        cursor = connection.cursor()

        cursor.execute("""
            SELECT id, case_name, investigator, created_at
            FROM cases
            ORDER BY id DESC
        """)

        data = cursor.fetchall()

        connection.close()

        return data

    def get_evidence(self):

        connection = self.connect()
        cursor = connection.cursor()

        cursor.execute("""
            SELECT
                id,
                file_name,
                file_path,
                file_size,
                sha256,
                md5,
                collected_at
            FROM evidence
            ORDER BY id DESC
        """)

        data = cursor.fetchall()

        connection.close()

        return data

    def count_cases(self):

        connection = self.connect()
        cursor = connection.cursor()

        cursor.execute("SELECT COUNT(*) FROM cases")

        result = cursor.fetchone()[0]

        connection.close()

        return result

    def count_evidence(self):

        connection = self.connect()
        cursor = connection.cursor()

        cursor.execute("SELECT COUNT(*) FROM evidence")

        result = cursor.fetchone()[0]

        connection.close()

        return result


# ============================================================
# HASHING
# ============================================================

def calculate_hashes(file_path):

    sha256 = hashlib.sha256()
    md5 = hashlib.md5()

    try:

        with open(file_path, "rb") as file:

            while True:

                chunk = file.read(1024 * 1024)

                if not chunk:
                    break

                sha256.update(chunk)
                md5.update(chunk)

        return sha256.hexdigest(), md5.hexdigest()

    except Exception:

        return "ERROR", "ERROR"


# ============================================================
# MAIN APPLICATION
# ============================================================

class ForensicApplication(QMainWindow):

    def __init__(self):

        super().__init__()

        self.database = DatabaseManager()

        self.setWindowTitle(
            "Computer Hardware Forensics System"
        )

        self.setMinimumSize(1200, 750)

        self.setup_ui()

        self.start_monitoring()

        self.refresh_dashboard()

    # ========================================================
    # UI SETUP
    # ========================================================

    def setup_ui(self):

        central_widget = QWidget()

        self.setCentralWidget(central_widget)

        main_layout = QHBoxLayout(central_widget)

        main_layout.setContentsMargins(0, 0, 0, 0)

        main_layout.setSpacing(0)

        # ----------------------------------------------------
        # SIDEBAR
        # ----------------------------------------------------

        sidebar = QFrame()

        sidebar.setObjectName("sidebar")

        sidebar.setFixedWidth(240)

        sidebar_layout = QVBoxLayout(sidebar)

        sidebar_layout.setContentsMargins(
            20, 25, 20, 20
        )

        title = QLabel("FORENSIC LAB")

        title.setObjectName("sidebarTitle")

        sidebar_layout.addWidget(title)

        subtitle = QLabel(
            "Computer Hardware\nEvidence Analysis"
        )

        subtitle.setObjectName("sidebarSubtitle")

        sidebar_layout.addWidget(subtitle)

        sidebar_layout.addSpacing(30)

        # Navigation buttons

        self.dashboard_button = self.create_nav_button(
            "Dashboard"
        )

        self.hardware_button = self.create_nav_button(
            "Hardware Evidence"
        )

        self.evidence_button = self.create_nav_button(
            "Evidence Collection"
        )

        self.analysis_button = self.create_nav_button(
            "Analysis"
        )

        self.reports_button = self.create_nav_button(
            "Reports"
        )

        sidebar_layout.addWidget(
            self.dashboard_button
        )

        sidebar_layout.addWidget(
            self.hardware_button
        )

        sidebar_layout.addWidget(
            self.evidence_button
        )

        sidebar_layout.addWidget(
            self.analysis_button
        )

        sidebar_layout.addWidget(
            self.reports_button
        )

        sidebar_layout.addStretch()

        status = QLabel(
            "● SYSTEM ONLINE"
        )

        status.setObjectName("systemOnline")

        sidebar_layout.addWidget(status)

        main_layout.addWidget(sidebar)

        # ----------------------------------------------------
        # CONTENT
        # ----------------------------------------------------

        content = QFrame()

        content.setObjectName("content")

        content_layout = QVBoxLayout(content)

        content_layout.setContentsMargins(
            30, 25, 30, 25
        )

        # Header

        header_layout = QHBoxLayout()

        self.page_title = QLabel(
            "Forensic Dashboard"
        )

        self.page_title.setObjectName("pageTitle")

        header_layout.addWidget(
            self.page_title
        )

        header_layout.addStretch()

        self.clock_label = QLabel()

        self.clock_label.setObjectName(
            "clockLabel"
        )

        header_layout.addWidget(
            self.clock_label
        )

        content_layout.addLayout(
            header_layout
        )

        # Stacked pages

        self.pages = QStackedWidget()

        self.dashboard_page = self.create_dashboard_page()

        self.hardware_page = self.create_hardware_page()

        self.evidence_page = self.create_evidence_page()

        self.analysis_page = self.create_analysis_page()

        self.reports_page = self.create_reports_page()

        self.pages.addWidget(
            self.dashboard_page
        )

        self.pages.addWidget(
            self.hardware_page
        )

        self.pages.addWidget(
            self.evidence_page
        )

        self.pages.addWidget(
            self.analysis_page
        )

        self.pages.addWidget(
            self.reports_page
        )

        content_layout.addWidget(
            self.pages
        )

        main_layout.addWidget(content)

        # Button connections

        self.dashboard_button.clicked.connect(
            lambda: self.change_page(
                0,
                "Forensic Dashboard"
            )
        )

        self.hardware_button.clicked.connect(
            lambda: self.change_page(
                1,
                "Hardware Evidence"
            )
        )

        self.evidence_button.clicked.connect(
            lambda: self.change_page(
                2,
                "Evidence Collection"
            )
        )

        self.analysis_button.clicked.connect(
            lambda: self.change_page(
                3,
                "Evidence Analysis"
            )
        )

        self.reports_button.clicked.connect(
            lambda: self.change_page(
                4,
                "Forensic Reports"
            )
        )

    # ========================================================
    # NAV BUTTON
    # ========================================================

    def create_nav_button(self, text):

        button = QPushButton(text)

        button.setObjectName("navButton")

        button.setMinimumHeight(45)

        return button

    # ========================================================
    # CHANGE PAGE
    # ========================================================

    def change_page(self, index, title):

        self.pages.setCurrentIndex(index)

        self.page_title.setText(title)

        if index == 1:

            self.collect_hardware()

        elif index == 2:

            self.refresh_evidence_table()

        elif index == 3:

            self.refresh_analysis()

    # ========================================================
    # DASHBOARD
    # ========================================================

    def create_dashboard_page(self):

        page = QWidget()

        layout = QVBoxLayout(page)

        layout.setSpacing(20)

        # Cards

        cards_layout = QGridLayout()

        self.active_cases_card = self.create_metric_card(
            "ACTIVE CASES",
            "0"
        )

        self.evidence_card = self.create_metric_card(
            "EVIDENCE ITEMS",
            "0"
        )

        self.hardware_card = self.create_metric_card(
            "HARDWARE",
            "1"
        )

        self.status_card = self.create_metric_card(
            "SYSTEM STATUS",
            "ONLINE"
        )

        cards_layout.addWidget(
            self.active_cases_card,
            0,
            0
        )

        cards_layout.addWidget(
            self.evidence_card,
            0,
            1
        )

        cards_layout.addWidget(
            self.hardware_card,
            0,
            2
        )

        cards_layout.addWidget(
            self.status_card,
            0,
            3
        )

        layout.addLayout(cards_layout)

        # Resource section

        resource_title = QLabel(
            "LIVE SYSTEM RESOURCES"
        )

        resource_title.setObjectName(
            "sectionTitle"
        )

        layout.addWidget(
            resource_title
        )

        resources = QGridLayout()

        self.cpu_value = QLabel("0%")

        self.cpu_progress = QProgressBar()

        resources.addWidget(
            self.create_resource_box(
                "CPU Usage",
                self.cpu_value,
                self.cpu_progress
            ),
            0,
            0
        )

        self.memory_value = QLabel("0%")

        self.memory_progress = QProgressBar()

        resources.addWidget(
            self.create_resource_box(
                "Memory Usage",
                self.memory_value,
                self.memory_progress
            ),
            0,
            1
        )

        self.disk_value = QLabel("0%")

        self.disk_progress = QProgressBar()

        resources.addWidget(
            self.create_resource_box(
                "Disk Usage",
                self.disk_value,
                self.disk_progress
            ),
            0,
            2
        )

        layout.addLayout(resources)

        # System information

        system_title = QLabel(
            "SYSTEM INFORMATION"
        )

        system_title.setObjectName(
            "sectionTitle"
        )

        layout.addWidget(
            system_title
        )

        system_frame = QFrame()

        system_frame.setObjectName(
            "panel"
        )

        system_layout = QGridLayout(
            system_frame
        )

        system_info = self.get_system_information()

        row = 0

        for key, value in system_info.items():

            key_label = QLabel(key)

            key_label.setObjectName(
                "infoKey"
            )

            value_label = QLabel(value)

            value_label.setObjectName(
                "infoValue"
            )

            system_layout.addWidget(
                key_label,
                row,
                0
            )

            system_layout.addWidget(
                value_label,
                row,
                1
            )

            row += 1

        layout.addWidget(system_frame)

        layout.addStretch()

        return page

    # ========================================================
    # METRIC CARD
    # ========================================================

    def create_metric_card(self, title, value):

        frame = QFrame()

        frame.setObjectName("metricCard")

        layout = QVBoxLayout(frame)

        title_label = QLabel(title)

        title_label.setObjectName(
            "metricTitle"
        )

        value_label = QLabel(value)

        value_label.setObjectName(
            "metricValue"
        )

        layout.addWidget(title_label)

        layout.addWidget(value_label)

        frame.value_label = value_label

        return frame

    # ========================================================
    # RESOURCE BOX
    # ========================================================

    def create_resource_box(
        self,
        title,
        value_label,
        progress
    ):

        frame = QFrame()

        frame.setObjectName("panel")

        layout = QVBoxLayout(frame)

        header = QHBoxLayout()

        title_label = QLabel(title)

        title_label.setObjectName(
            "resourceTitle"
        )

        header.addWidget(title_label)

        header.addStretch()

        value_label.setObjectName(
            "resourceValue"
        )

        header.addWidget(value_label)

        layout.addLayout(header)

        progress.setRange(0, 100)

        layout.addWidget(progress)

        return frame

    # ========================================================
    # HARDWARE PAGE
    # ========================================================

    def create_hardware_page(self):

        page = QWidget()

        layout = QVBoxLayout(page)

        title = QLabel(
            "Hardware Evidence Inventory"
        )

        title.setObjectName(
            "sectionTitle"
        )

        layout.addWidget(title)

        collect_button = QPushButton(
            "Collect Hardware Information"
        )

        collect_button.setObjectName(
            "primaryButton"
        )

        collect_button.clicked.connect(
            self.collect_hardware
        )

        layout.addWidget(
            collect_button
        )

        self.hardware_text = QTextEdit()

        self.hardware_text.setReadOnly(True)

        self.hardware_text.setObjectName(
            "textPanel"
        )

        layout.addWidget(
            self.hardware_text
        )

        return page

    # ========================================================
    # EVIDENCE PAGE
    # ========================================================

    def create_evidence_page(self):

        page = QWidget()

        layout = QVBoxLayout(page)

        # Case section

        case_frame = QFrame()

        case_frame.setObjectName("panel")

        case_layout = QGridLayout(
            case_frame
        )

        case_name = QLabel("Case Name")

        self.case_name_input = QLineEdit()

        self.case_name_input.setPlaceholderText(
            "Enter case name"
        )

        investigator = QLabel(
            "Investigator"
        )

        self.investigator_input = QLineEdit()

        self.investigator_input.setPlaceholderText(
            "Investigator name"
        )

        description = QLabel(
            "Description"
        )

        self.description_input = QLineEdit()

        self.description_input.setPlaceholderText(
            "Case description"
        )

        create_case_button = QPushButton(
            "Create Case"
        )

        create_case_button.setObjectName(
            "primaryButton"
        )

        create_case_button.clicked.connect(
            self.create_case
        )

        case_layout.addWidget(
            case_name,
            0,
            0
        )

        case_layout.addWidget(
            self.case_name_input,
            0,
            1
        )

        case_layout.addWidget(
            investigator,
            1,
            0
        )

        case_layout.addWidget(
            self.investigator_input,
            1,
            1
        )

        case_layout.addWidget(
            description,
            2,
            0
        )

        case_layout.addWidget(
            self.description_input,
            2,
            1
        )

        case_layout.addWidget(
            create_case_button,
            3,
            0,
            1,
            2
        )

        layout.addWidget(
            case_frame
        )

        # Evidence controls

        evidence_frame = QFrame()

        evidence_frame.setObjectName(
            "panel"
        )

        evidence_layout = QHBoxLayout(
            evidence_frame
        )

        self.case_combo = QComboBox()

        self.case_combo.setMinimumWidth(300)

        evidence_layout.addWidget(
            self.case_combo
        )

        collect_button = QPushButton(
            "Select Evidence File"
        )

        collect_button.setObjectName(
            "primaryButton"
        )

        collect_button.clicked.connect(
            self.collect_evidence
        )

        evidence_layout.addWidget(
            collect_button
        )

        refresh_button = QPushButton(
            "Refresh"
        )

        refresh_button.clicked.connect(
            self.refresh_evidence_table
        )

        evidence_layout.addWidget(
            refresh_button
        )

        evidence_layout.addStretch()

        layout.addWidget(
            evidence_frame
        )

        # Evidence table

        self.evidence_table = QTableWidget()

        self.evidence_table.setColumnCount(6)

        self.evidence_table.setHorizontalHeaderLabels([
            "ID",
            "File Name",
            "Size",
            "SHA-256",
            "MD5",
            "Collected"
        ])

        self.evidence_table.horizontalHeader().setSectionResizeMode(
            QHeaderView.Stretch
        )

        self.evidence_table.setAlternatingRowColors(
            True
        )

        layout.addWidget(
            self.evidence_table
        )

        return page

    # ========================================================
    # ANALYSIS PAGE
    # ========================================================

    def create_analysis_page(self):

        page = QWidget()

        layout = QVBoxLayout(page)

        title = QLabel(
            "Forensic Evidence Analysis"
        )

        title.setObjectName(
            "sectionTitle"
        )

        layout.addWidget(title)

        panel = QFrame()

        panel.setObjectName("panel")

        panel_layout = QVBoxLayout(panel)

        info = QLabel(
            "Evidence Analysis Module"
        )

        info.setObjectName(
            "largeLabel"
        )

        panel_layout.addWidget(info)

        self.analysis_text = QTextEdit()

        self.analysis_text.setReadOnly(True)

        panel_layout.addWidget(
            self.analysis_text
        )

        layout.addWidget(panel)

        return page

    # ========================================================
    # REPORTS PAGE
    # ========================================================

    def create_reports_page(self):

        page = QWidget()

        layout = QVBoxLayout(page)

        title = QLabel(
            "Forensic Reports"
        )

        title.setObjectName(
            "sectionTitle"
        )

        layout.addWidget(title)

        panel = QFrame()

        panel.setObjectName("panel")

        panel_layout = QVBoxLayout(panel)

        text = QLabel(
            "Generate forensic investigation reports."
        )

        panel_layout.addWidget(text)

        html_button = QPushButton(
            "Generate HTML Report"
        )

        html_button.setObjectName(
            "primaryButton"
        )

        html_button.clicked.connect(
            self.generate_html_report
        )

        panel_layout.addWidget(
            html_button
        )

        csv_button = QPushButton(
            "Export Evidence CSV"
        )

        csv_button.clicked.connect(
            self.export_csv
        )

        panel_layout.addWidget(
            csv_button
        )

        layout.addWidget(panel)

        layout.addStretch()

        return page

    # ========================================================
    # SYSTEM INFORMATION
    # ========================================================

    def get_system_information(self):

        memory = psutil.virtual_memory()

        return {

            "Hostname":
                socket.gethostname(),

            "Username":
                getpass.getuser(),

            "Operating System":
                platform.system(),

            "OS Version":
                platform.version(),

            "Machine":
                platform.machine(),

            "Processor":
                platform.processor(),

            "RAM":
                f"{memory.total / (1024 ** 3):.2f} GB",

            "Python":
                platform.python_version()

        }

    # ========================================================
    # HARDWARE COLLECTION
    # ========================================================

    def collect_hardware(self):

        info = self.get_system_information()

        text = ""

        for key, value in info.items():

            text += f"{key}: {value}\n\n"

        # CPU

        text += "CPU CORES\n"
        text += f"Physical Cores: {psutil.cpu_count(logical=False)}\n"
        text += f"Logical Cores: {psutil.cpu_count(logical=True)}\n\n"

        # RAM

        memory = psutil.virtual_memory()

        text += "MEMORY\n"
        text += f"Total: {memory.total / (1024 ** 3):.2f} GB\n"
        text += f"Available: {memory.available / (1024 ** 3):.2f} GB\n"
        text += f"Used: {memory.percent}%\n\n"

        # Disks

        text += "STORAGE\n"

        for partition in psutil.disk_partitions():

            try:

                usage = psutil.disk_usage(
                    partition.mountpoint
                )

                text += (
                    f"{partition.device} | "
                    f"{partition.mountpoint} | "
                    f"{usage.total / (1024 ** 3):.2f} GB | "
                    f"{usage.percent}% used\n"
                )

            except Exception:
                pass

        text += "\nNETWORK INTERFACES\n"

        for name, addresses in psutil.net_if_addrs().items():

            text += f"\n{name}\n"

            for address in addresses:

                text += (
                    f"  {address.family}: "
                    f"{address.address}\n"
                )

        self.hardware_text.setText(text)

        # Store hardware snapshot

        connection = self.database.connect()

        cursor = connection.cursor()

        cursor.execute("""
            INSERT INTO hardware
            (
                hostname,
                username,
                operating_system,
                processor,
                ram,
                collected_at
            )
            VALUES (?, ?, ?, ?, ?, ?)
        """, (
            socket.gethostname(),
            getpass.getuser(),
            platform.platform(),
            platform.processor(),
            f"{memory.total / (1024 ** 3):.2f} GB",
            datetime.now().strftime(
                "%Y-%m-%d %H:%M:%S"
            )
        ))

        connection.commit()

        connection.close()

    # ========================================================
    # CREATE CASE
    # ========================================================

    def create_case(self):

        name = self.case_name_input.text().strip()

        investigator = (
            self.investigator_input.text().strip()
        )

        description = (
            self.description_input.text().strip()
        )

        if not name:

            QMessageBox.warning(
                self,
                "Missing Information",
                "Please enter a case name."
            )

            return

        self.database.add_case(
            name,
            investigator,
            description
        )

        QMessageBox.information(
            self,
            "Case Created",
            "Forensic case created successfully."
        )

        self.case_name_input.clear()

        self.investigator_input.clear()

        self.description_input.clear()

        self.refresh_dashboard()

        self.refresh_case_combo()

    # ========================================================
    # REFRESH CASE COMBO
    # ========================================================

    def refresh_case_combo(self):

        self.case_combo.clear()

        cases = self.database.get_cases()

        for case in cases:

            case_id = case[0]

            case_name = case[1]

            self.case_combo.addItem(
                f"{case_id} - {case_name}",
                case_id
            )

    # ========================================================
    # COLLECT EVIDENCE
    # ========================================================

    def collect_evidence(self):

        if self.case_combo.count() == 0:

            QMessageBox.warning(
                self,
                "No Case",
                "Create a case before collecting evidence."
            )

            return

        file_path, _ = QFileDialog.getOpenFileName(
            self,
            "Select Evidence File"
        )

        if not file_path:

            return

        case_id = self.case_combo.currentData()

        file_name = os.path.basename(
            file_path
        )

        file_size = os.path.getsize(
            file_path
        )

        self.statusBar().showMessage(
            "Calculating cryptographic hashes..."
        )

        QApplication.processEvents()

        sha256, md5 = calculate_hashes(
            file_path
        )

        self.database.add_evidence(
            case_id,
            file_name,
            file_path,
            file_size,
            sha256,
            md5
        )

        self.statusBar().showMessage(
            "Evidence collected successfully."
        )

        QMessageBox.information(
            self,
            "Evidence Collected",
            f"Evidence added successfully.\n\n"
            f"SHA-256:\n{sha256}\n\n"
            f"MD5:\n{md5}"
        )

        self.refresh_evidence_table()

        self.refresh_dashboard()

    # ========================================================
    # REFRESH EVIDENCE
    # ========================================================

    def refresh_evidence_table(self):

        self.refresh_case_combo()

        evidence = self.database.get_evidence()

        self.evidence_table.setRowCount(
            len(evidence)
        )

        for row, item in enumerate(evidence):

            evidence_id = item[0]

            file_name = item[1]

            file_size = item[3]

            sha256 = item[4]

            md5 = item[5]

            collected = item[6]

            values = [

                str(evidence_id),

                file_name,

                self.format_size(
                    file_size
                ),

                sha256,

                md5,

                collected

            ]

            for column, value in enumerate(values):

                self.evidence_table.setItem(
                    row,
                    column,
                    QTableWidgetItem(value)
                )

    # ========================================================
    # FORMAT FILE SIZE
    # ========================================================

    def format_size(self, size):

        if size < 1024:

            return f"{size} B"

        if size < 1024 ** 2:

            return f"{size / 1024:.2f} KB"

        if size < 1024 ** 3:

            return f"{size / (1024 ** 2):.2f} MB"

        return f"{size / (1024 ** 3):.2f} GB"

    # ========================================================
    # ANALYSIS
    # ========================================================

    def refresh_analysis(self):

        evidence = self.database.get_evidence()

        text = ""

        if not evidence:

            text = (
                "No evidence available for analysis."
            )

        else:

            text += "EVIDENCE ANALYSIS SUMMARY\n"
            text += "=" * 50
            text += "\n\n"

            for item in evidence:

                text += (
                    f"Evidence ID: {item[0]}\n"
                    f"File: {item[1]}\n"
                    f"Path: {item[2]}\n"
                    f"Size: {self.format_size(item[3])}\n"
                    f"SHA-256: {item[4]}\n"
                    f"MD5: {item[5]}\n"
                    f"Collected: {item[6]}\n"
                    "\n"
                    + "-" * 50
                    + "\n\n"
                )

        self.analysis_text.setText(
            text
        )

    # ========================================================
    # REPORT
    # ========================================================

    def generate_html_report(self):

        evidence = self.database.get_evidence()

        cases = self.database.get_cases()

        report_path, _ = QFileDialog.getSaveFileName(
            self,
            "Save Forensic Report",
            "forensic_report.html",
            "HTML Files (*.html)"
        )

        if not report_path:

            return

        html = """
<!DOCTYPE html>

<html>

<head>

<meta charset="UTF-8">

<title>Computer Hardware Forensic Report</title>

<style>

body {
    font-family: Arial;
    background: #f4f6f8;
    padding: 40px;
}

h1 {
    color: #172033;
}

table {
    width: 100%;
    border-collapse: collapse;
    background: white;
}

th, td {
    border: 1px solid #ddd;
    padding: 10px;
    text-align: left;
}

th {
    background: #172033;
    color: white;
}

</style>

</head>

<body>

<h1>Computer Hardware Forensic Report</h1>

"""

        html += f"""
<p>
Generated:
{datetime.now().strftime("%Y-%m-%d %H:%M:%S")}
</p>

<h2>System Information</h2>

<p>
Hostname: {socket.gethostname()}<br>
Username: {getpass.getuser()}<br>
Operating System: {platform.platform()}<br>
Processor: {platform.processor()}
</p>

<h2>Cases</h2>

<table>

<tr>
<th>ID</th>
<th>Case Name</th>
<th>Investigator</th>
<th>Created</th>
</tr>
"""

        for case in cases:

            html += f"""
<tr>
<td>{case[0]}</td>
<td>{case[1]}</td>
<td>{case[2]}</td>
<td>{case[3]}</td>
</tr>
"""

        html += """
</table>

<h2>Evidence</h2>

<table>

<tr>
<th>ID</th>
<th>File</th>
<th>Size</th>
<th>SHA-256</th>
<th>MD5</th>
<th>Collected</th>
</tr>
"""

        for item in evidence:

            html += f"""
<tr>

<td>{item[0]}</td>

<td>{item[1]}</td>

<td>{self.format_size(item[3])}</td>

<td>{item[4]}</td>

<td>{item[5]}</td>

<td>{item[6]}</td>

</tr>
"""

        html += """

</table>

</body>

</html>
"""

        try:

            with open(
                report_path,
                "w",
                encoding="utf-8"
            ) as file:

                file.write(html)

            QMessageBox.information(
                self,
                "Report Generated",
                "HTML forensic report generated successfully."
            )

        except Exception as error:

            QMessageBox.critical(
                self,
                "Error",
                str(error)
            )

    # ========================================================
    # CSV EXPORT
    # ========================================================

    def export_csv(self):

        evidence = self.database.get_evidence()

        if not evidence:

            QMessageBox.information(
                self,
                "No Evidence",
                "There is no evidence to export."
            )

            return

        path, _ = QFileDialog.getSaveFileName(
            self,
            "Export Evidence",
            "evidence.csv",
            "CSV Files (*.csv)"
        )

        if not path:

            return

        try:

            import csv

            with open(
                path,
                "w",
                newline="",
                encoding="utf-8"
            ) as file:

                writer = csv.writer(file)

                writer.writerow([
                    "ID",
                    "File Name",
                    "Path",
                    "Size",
                    "SHA-256",
                    "MD5",
                    "Collected"
                ])

                for item in evidence:

                    writer.writerow(item)

            QMessageBox.information(
                self,
                "Export Complete",
                "Evidence CSV exported successfully."
            )

        except Exception as error:

            QMessageBox.critical(
                self,
                "Export Error",
                str(error)
            )

    # ========================================================
    # LIVE MONITORING
    # ========================================================

    def start_monitoring(self):

        self.timer = QTimer()

        self.timer.timeout.connect(
            self.update_resources
        )

        self.timer.timeout.connect(
            self.update_clock
        )

        self.timer.start(2000)

        self.update_clock()

    def update_resources(self):

        cpu = psutil.cpu_percent()

        memory = psutil.virtual_memory().percent

        disk = psutil.disk_usage(
            os.path.abspath(
                os.sep
            )
        ).percent

        self.cpu_value.setText(
            f"{cpu:.1f}%"
        )

        self.memory_value.setText(
            f"{memory:.1f}%"
        )

        self.disk_value.setText(
            f"{disk:.1f}%"
        )

        self.cpu_progress.setValue(
            int(cpu)
        )

        self.memory_progress.setValue(
            int(memory)
        )

        self.disk_progress.setValue(
            int(disk)
        )

    def update_clock(self):

        current_time = datetime.now().strftime(
            "%d %b %Y  |  %H:%M:%S"
        )

        self.clock_label.setText(
            current_time
        )

    # ========================================================
    # DASHBOARD REFRESH
    # ========================================================

    def refresh_dashboard(self):

        cases = self.database.count_cases()

        evidence = self.database.count_evidence()

        self.active_cases_card.value_label.setText(
            str(cases)
        )

        self.evidence_card.value_label.setText(
            str(evidence)
        )


# ============================================================
# STYLE
# ============================================================

def apply_style(app):

    app.setStyleSheet("""

QMainWindow {

    background: #f5f7fb;

}

#sidebar {

    background: #172033;

}

#sidebarTitle {

    color: white;

    font-size: 22px;

    font-weight: bold;

}

#sidebarSubtitle {

    color: #aab4c7;

    font-size: 12px;

    line-height: 1.5;

}

#navButton {

    color: #d6ddea;

    background: transparent;

    border: none;

    border-radius: 8px;

    padding: 12px;

    text-align: left;

    font-size: 14px;

}

#navButton:hover {

    background: #26334d;

    color: white;

}

#systemOnline {

    color: #65d99a;

    font-size: 12px;

    font-weight: bold;

}

#content {

    background: #f5f7fb;

}

#pageTitle {

    color: #172033;

    font-size: 26px;

    font-weight: bold;

}

#clockLabel {

    color: #667085;

    font-size: 13px;

}

#metricCard {

    background: white;

    border: 1px solid #e4e7ec;

    border-radius: 12px;

}

#metricTitle {

    color: #667085;

    font-size: 11px;

    font-weight: bold;

}

#metricValue {

    color: #172033;

    font-size: 26px;

    font-weight: bold;

}

#sectionTitle {

    color: #172033;

    font-size: 18px;

    font-weight: bold;

    margin-top: 8px;

}

#panel {

    background: white;

    border: 1px solid #e4e7ec;

    border-radius: 12px;

}

#resourceTitle {

    color: #667085;

    font-size: 13px;

}

#resourceValue {

    color: #172033;

    font-size: 18px;

    font-weight: bold;

}

QProgressBar {

    border: none;

    background: #eaecf0;

    border-radius: 5px;

    height: 8px;

}

QProgressBar::chunk {

    background: #3b82f6;

    border-radius: 5px;

}

#infoKey {

    color: #667085;

    font-weight: bold;

}

#infoValue {

    color: #172033;

}

#primaryButton {

    background: #2563eb;

    color: white;

    border: none;

    border-radius: 7px;

    padding: 10px 18px;

    font-weight: bold;

}

#primaryButton:hover {

    background: #1d4ed8;

}

QPushButton {

    padding: 8px 15px;

    border-radius: 7px;

    border: 1px solid #d0d5dd;

    background: white;

}

QPushButton:hover {

    background: #f2f4f7;

}

QLineEdit {

    border: 1px solid #d0d5dd;

    border-radius: 7px;

    padding: 9px;

    background: white;

}

QComboBox {

    border: 1px solid #d0d5dd;

    border-radius: 7px;

    padding: 8px;

    background: white;

}

#textPanel {

    background: white;

    border: 1px solid #d0d5dd;

    border-radius: 8px;

    padding: 10px;

    font-family: Consolas;

}

QTableWidget {

    background: white;

    border: 1px solid #e4e7ec;

    border-radius: 8px;

    gridline-color: #eaecf0;

}

QHeaderView::section {

    background: #172033;

    color: white;

    padding: 9px;

    border: none;

    font-weight: bold;

}

QTableWidget::item {

    padding: 8px;

}

#largeLabel {

    font-size: 20px;

    font-weight: bold;

    color: #172033;

}

QStatusBar {

    color: #667085;

}

""")


# ============================================================
# APPLICATION ENTRY POINT
# ============================================================

def main():

    app = QApplication(sys.argv)

    app.setApplicationName(
        "Computer Hardware Forensics"
    )

    font = QFont("Segoe UI", 10)

    app.setFont(font)

    apply_style(app)

    window = ForensicApplication()

    window.show()

    sys.exit(
        app.exec()
    )


if __name__ == "__main__":

    main()