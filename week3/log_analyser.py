#!/usr/bin/env python3
# ==========================================
# LOG_ANALYSER.PY — WEEK 3 LAB
# Analyst: OKECHUKWU OKOROAFOR JOHN
# Purpose: Analyse PayLiteNG logs for attack evidence
# ==========================================

import re
from datetime import datetime
from collections import Counter

LOG_FILE = "/home/chigo/TechRise_Assignment/week3/target.log"
OUTPUT_FILE = "/home/chigo/TechRise_Assignment/week3/python_timeline.txt"

def analyse_log(log_file):
    failed_logins = []
    successful_logins = []
    ftp_activity = []
    sql_attempts = []
    binwalk_activity = []
    exfiltration = []
    privilege_escalation = []
    attacking_ips = []

    with open(log_file, "r") as f:
        lines = f.readlines()

    for line in lines:
        if "Failed password" in line:
            failed_logins.append(line.strip())
            ip_match = re.search(r'from (\d+\.\d+\.\d+\.\d+)', line)
            if ip_match:
                attacking_ips.append(ip_match.group(1))

        if "Accepted password" in line:
            successful_logins.append(line.strip())

        if "vsftpd" in line or "anonymous" in line or "DOWNLOAD" in line:
            ftp_activity.append(line.strip())

        if "UNION SELECT" in line or "OR '1'='1" in line or "phpmyadmin" in line:
            sql_attempts.append(line.strip())

        if "binwalk" in line:
            binwalk_activity.append(line.strip())

        if "ALERT" in line or "exfiltration" in line:
            exfiltration.append(line.strip())

        if "sudo" in line or "uid=0" in line:
            privilege_escalation.append(line.strip())

    ip_counts = Counter(attacking_ips)

    report = []
    report.append("=" * 50)
    report.append("  PAYLITENG LOG ANALYSIS — PYTHON REPORT")
    report.append(f"  Analyst: Innocent Elendu")
    report.append(f"  Date: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    report.append(f"  Log File: {log_file}")
    report.append("=" * 50)

    report.append("\n--- FAILED LOGIN ATTEMPTS ---")
    for entry in failed_logins:
        report.append(entry)

    report.append("\n--- TOP ATTACKING IPs ---")
    for ip, count in ip_counts.most_common():
        report.append(f"  {ip} — {count} attempts")

    report.append("\n--- SUCCESSFUL LOGINS ---")
    for entry in successful_logins:
        report.append(entry)

    report.append("\n--- FTP ACTIVITY ---")
    for entry in ftp_activity:
        report.append(entry)

    report.append("\n--- SQL INJECTION ATTEMPTS ---")
    for entry in sql_attempts:
        report.append(entry)

    report.append("\n--- BINWALK ACTIVITY ---")
    for entry in binwalk_activity:
        report.append(entry)

    report.append("\n--- PRIVILEGE ESCALATION ---")
    for entry in privilege_escalation:
        report.append(entry)

    report.append("\n--- DATA EXFILTRATION ALERTS ---")
    for entry in exfiltration:
        report.append(entry)

    report.append("\n" + "=" * 50)
    report.append("SUMMARY")
    report.append("=" * 50)
    report.append(f"Total log entries:        {len(lines)}")
    report.append(f"Failed logins:            {len(failed_logins)}")
    report.append(f"Unique attacking IPs:     {len(ip_counts)}")
    report.append(f"Successful logins:        {len(successful_logins)}")
    report.append(f"FTP events:               {len(ftp_activity)}")
    report.append(f"SQL injection attempts:   {len(sql_attempts)}")
    report.append(f"Binwalk events:           {len(binwalk_activity)}")
    report.append(f"Privilege escalations:    {len(privilege_escalation)}")
    report.append(f"Exfiltration alerts:      {len(exfiltration)}")
    report.append("=" * 50)
    report.append("Analyst: Innocent Elendu")
    report.append(f"Report generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")

    return "\n".join(report)

if __name__ == "__main__":
    result = analyse_log(LOG_FILE)
    print(result)
    with open(OUTPUT_FILE, "w") as f:
        f.write(result)
    print(f"\nReport saved to {OUTPUT_FILE}")
