from pathlib import Path
from datetime import datetime
import html


class ReportGenerator:

    def __init__(self, database):
        self.database = database

    def generate_html(self, output_path):

        output = Path(output_path)

        cases = self.database.get_cases()

        evidence = self.database.get_evidence()

        findings = self.database.get_findings()

        custody = []

        for item in evidence:

            events = self.database.get_custody_events(
                item["id"]
            )

            for event in events:

                custody.append({
                    "evidence":
                        item["evidence_number"],

                    "action":
                        event["action"],

                    "investigator":
                        event["investigator"],

                    "notes":
                        event["notes"],

                    "timestamp":
                        event["timestamp"]
                })

        generated_time = datetime.now().strftime(
            "%Y-%m-%d %H:%M:%S"
        )

        html_content = f"""
<!DOCTYPE html>

<html>

<head>

<meta charset="UTF-8">

<title>
Computer Hardware Forensics Report
</title>

<style>

body {{
    font-family: Arial, sans-serif;
    margin: 40px;
    background: #f5f7fa;
    color: #222;
}}

h1 {{
    color: #13233f;
}}

h2 {{
    margin-top: 35px;
    color: #1c355e;
}}

.header {{
    background: #16233d;
    color: white;
    padding: 25px;
    border-radius: 10px;
}}

.card {{
    background: white;
    padding: 20px;
    margin-top: 20px;
    border-radius: 10px;
    border: 1px solid #ddd;
}}

table {{
    width: 100%;
    border-collapse: collapse;
    margin-top: 15px;
}}

th, td {{
    border: 1px solid #ddd;
    padding: 10px;
    text-align: left;
}}

th {{
    background: #e9edf3;
}}

.hash {{
    font-family: monospace;
    word-break: break-all;
}}

.footer {{
    margin-top: 50px;
    font-size: 12px;
    color: #666;
}}

</style>

</head>

<body>

<div class="header">

<h1>
COMPUTER HARDWARE FORENSICS SYSTEM
</h1>

<p>
Digital Forensic Investigation Report
</p>

<p>
Generated: {generated_time}
</p>

</div>


<div class="card">

<h2>Case Summary</h2>

<table>

<tr>
<th>ID</th>
<th>Case Number</th>
<th>Case Name</th>
<th>Investigator</th>
<th>Status</th>
<th>Created</th>
</tr>
"""

        for case in cases:

            html_content += f"""
<tr>

<td>{case["id"]}</td>

<td>
{html.escape(str(case["case_number"]))}
</td>

<td>
{html.escape(str(case["case_name"]))}
</td>

<td>
{html.escape(str(case["investigator"] or ""))}
</td>

<td>
{html.escape(str(case["status"]))}
</td>

<td>
{html.escape(str(case["created_at"]))}
</td>

</tr>
"""

        html_content += """
</table>

</div>


<div class="card">

<h2>Evidence Inventory</h2>

<table>

<tr>
<th>Evidence Number</th>
<th>File Name</th>
<th>Size</th>
<th>MD5</th>
<th>SHA-1</th>
<th>SHA-256</th>
</tr>
"""

        for item in evidence:

            html_content += f"""
<tr>

<td>
{html.escape(str(item["evidence_number"]))}
</td>

<td>
{html.escape(str(item["file_name"]))}
</td>

<td>
{item["file_size"]} bytes
</td>

<td class="hash">
{item["md5"]}
</td>

<td class="hash">
{item["sha1"]}
</td>

<td class="hash">
{item["sha256"]}
</td>

</tr>
"""

        html_content += """
</table>

</div>


<div class="card">

<h2>Forensic Findings</h2>

<table>

<tr>
<th>Evidence ID</th>
<th>Severity</th>
<th>Title</th>
<th>Description</th>
<th>Created</th>
</tr>
"""

        for finding in findings:

            html_content += f"""
<tr>

<td>
{finding["evidence_id"]}
</td>

<td>
{html.escape(str(finding["severity"]))}
</td>

<td>
{html.escape(str(finding["title"]))}
</td>

<td>
{html.escape(str(finding["description"]))}
</td>

<td>
{finding["created_at"]}
</td>

</tr>
"""

        html_content += """
</table>

</div>


<div class="card">

<h2>Chain of Custody</h2>

<table>

<tr>
<th>Evidence</th>
<th>Action</th>
<th>Investigator</th>
<th>Notes</th>
<th>Timestamp</th>
</tr>
"""

        for event in custody:

            html_content += f"""
<tr>

<td>
{html.escape(str(event["evidence"]))}
</td>

<td>
{html.escape(str(event["action"]))}
</td>

<td>
{html.escape(str(event["investigator"] or ""))}
</td>

<td>
{html.escape(str(event["notes"] or ""))}
</td>

<td>
{html.escape(str(event["timestamp"]))}
</td>

</tr>
"""

        html_content += """
</table>

</div>


<div class="footer">

Computer Hardware Forensics System<br>

This report documents data collected and processed
by the forensic application.

</div>

</body>

</html>
"""

        output.parent.mkdir(
            parents=True,
            exist_ok=True
        )

        output.write_text(
            html_content,
            encoding="utf-8"
        )

        return str(output.absolute())