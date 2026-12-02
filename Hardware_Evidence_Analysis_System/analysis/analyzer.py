from pathlib import Path


class ForensicAnalyzer:

    EXECUTABLE_EXTENSIONS = {
        ".exe",
        ".dll",
        ".bat",
        ".cmd",
        ".ps1",
        ".vbs",
        ".js",
        ".scr",
        ".msi"
    }

    SCRIPT_EXTENSIONS = {
        ".ps1",
        ".vbs",
        ".js",
        ".py",
        ".bat",
        ".cmd"
    }

    def __init__(self, database):
        self.database = database

    def analyze_evidence(self, evidence):

        findings = []

        file_name = evidence["file_name"]

        file_path = evidence["file_path"]

        path = Path(file_path)

        extension = path.suffix.lower()

        file_size = evidence["file_size"]

        # -----------------------------------------
        # ZERO BYTE FILE
        # -----------------------------------------

        if file_size == 0:

            findings.append({

                "severity": "LOW",

                "title": "Zero-byte evidence file",

                "description":
                    "The evidence file contains no data."
            })

        # -----------------------------------------
        # EXECUTABLE
        # -----------------------------------------

        if extension in self.EXECUTABLE_EXTENSIONS:

            findings.append({

                "severity": "MEDIUM",

                "title":
                    "Executable file detected",

                "description":
                    f"The evidence item "
                    f"'{file_name}' has executable "
                    f"extension '{extension}'."
            })

        # -----------------------------------------
        # SCRIPT
        # -----------------------------------------

        if extension in self.SCRIPT_EXTENSIONS:

            findings.append({

                "severity": "MEDIUM",

                "title":
                    "Script file detected",

                "description":
                    f"The file '{file_name}' "
                    f"is a script-type file."
            })

        # -----------------------------------------
        # LARGE FILE
        # -----------------------------------------

        if file_size > 500 * 1024 * 1024:

            findings.append({

                "severity": "INFO",

                "title":
                    "Large evidence file",

                "description":
                    "The evidence file is larger "
                    "than 500 MB."
            })

        # -----------------------------------------
        # NORMAL FILE
        # -----------------------------------------

        if not findings:

            findings.append({

                "severity": "INFO",

                "title":
                    "No basic indicators detected",

                "description":
                    "No indicators were detected by "
                    "the basic forensic analysis rules."
            })

        # Save findings to database

        for finding in findings:

            self.database.add_finding(

                evidence_id=evidence["id"],

                severity=finding["severity"],

                title=finding["title"],

                description=finding["description"]
            )

        return findings

    def analyze_all(self):

        evidence_items = self.database.get_evidence()

        results = []

        for evidence in evidence_items:

            findings = self.analyze_evidence(
                evidence
            )

            results.append({

                "evidence":
                    evidence,

                "findings":
                    findings
            })

        return results