#!/bin/bash
# ==========================================
# ANALYSE_LOGS.SH — WEEK 3 LAB
# Analyst: OKECHUKWU OKOROAFOR JOHN
# Date: $(date)
# Purpose: Analyse PayLiteNG logs for attack evidence
# ==========================================

LOG="$HOME/TechRise_Assignment/week3/target.log"
OUTPUT="$HOME/TechRise_Assignment/week3/bash_timeline.txt"

{
echo "=========================================="
echo "  PAYliteng LOG ANALYSIS REPORT"
echo "  Analyst: Innocent Elendu"
echo "  Date: $(date)"
echo "  Log File: $LOG"
echo "=========================================="

echo ""
echo "--- FAILED LOGIN ATTEMPTS ---"
grep -i "failed password" "$LOG" | awk '{print $1,$2,$3,"| IP:",$11,"| User:",$9}'

echo ""
echo "--- ATTACKING IP ADDRESSES ---"
grep -i "failed password" "$LOG" | awk '{print $11}' | sort | uniq -c | sort -rn

echo ""
echo "--- ANONYMOUS FTP LOGINS ---"
grep -i "anonymous" "$LOG"

echo ""
echo "--- FILES DOWNLOADED VIA FTP ---"
grep -i "OK DOWNLOAD" "$LOG"

echo ""
echo "--- SQL INJECTION ATTEMPTS ---"
grep -i "UNION SELECT\|OR '1'='1\|phpmyadmin" "$LOG"

echo ""
echo "--- SUCCESSFUL LOGINS ---"
grep -i "Accepted password" "$LOG"

echo ""
echo "--- BINWALK ACTIVITY ---"
grep -i "binwalk" "$LOG"

echo ""
echo "--- PRIVILEGE ESCALATION ---"
grep -i "sudo\|uid=0" "$LOG"

echo ""
echo "--- DATA EXFILTRATION ALERTS ---"
grep -i "exfiltration\|ALERT" "$LOG"

echo ""
echo "--- FULL ATTACK TIMELINE ---"
awk '{print $1,$2,$3,"→",$0}' "$LOG" | sort

echo ""
echo "=========================================="
echo "SUMMARY"
echo "=========================================="
echo "Total log entries:      $(wc -l < $LOG)"
echo "Failed logins:          $(grep -c 'Failed password' $LOG)"
echo "Attacking IPs:          $(grep 'Failed password' $LOG | awk '{print $11}' | sort -u | wc -l)"
echo "Anonymous FTP logins:   $(grep -c 'anonymous' $LOG)"
echo "Files downloaded:       $(grep -c 'OK DOWNLOAD' $LOG)"
echo "SQL injection attempts: $(grep -c 'UNION SELECT\|OR' $LOG)"
echo "Successful logins:      $(grep -c 'Accepted password' $LOG)"
echo "Exfiltration alerts:    $(grep -c 'ALERT' $LOG)"
echo "=========================================="
echo "Analyst: Innocent Elendu"
echo "Report generated: $(date)"

} | tee "$OUTPUT"

echo ""
echo "Script complete! Report saved to $OUTPUT"
