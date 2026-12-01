#!/usr/bin/env python3
"""Analyze exported Windows Security event CSV (Python standard library only)."""
import argparse
import csv
import re
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

EVENT_NAMES = {
    "4624": "Successful logon",
    "4625": "Failed logon",
    "4740": "Account locked out",
    "4634": "Logoff",
}
IP_PATTERN = re.compile(r"Source Network Address:\s*([0-9a-fA-F:.]+)", re.IGNORECASE)

def analyze(input_path: Path, output_path: Path, threshold: int = 5) -> str:
    counts, failed_sources = Counter(), Counter()
    total, first_seen, last_seen = 0, None, None

    with input_path.open("r", encoding="utf-8-sig", newline="") as handle:
        reader = csv.DictReader(handle)
        if not reader.fieldnames or not {"Id", "Message"}.issubset(reader.fieldnames):
            raise ValueError("CSV must contain at least 'Id' and 'Message' columns.")
        for row in reader:
            event_id = str(row.get("Id", "")).strip()
            message = row.get("Message") or ""
            timestamp = (row.get("TimeCreated") or "").strip()
            total += 1
            counts[event_id] += 1
            if timestamp:
                first_seen = first_seen or timestamp
                last_seen = timestamp
            if event_id == "4625":
                match = IP_PATTERN.search(message)
                if match:
                    source = match.group(1)
                    if source not in {"-", "::1", "127.0.0.1"}:
                        failed_sources[source] += 1

    lines = [
        "MINI SOC - WINDOWS LOGIN INVESTIGATION REPORT",
        "=" * 48,
        f"Generated (UTC): {datetime.now(timezone.utc).isoformat(timespec='seconds')}",
        f"Input file: {input_path.name}",
        f"Events analyzed: {total}",
        f"First event timestamp: {first_seen or 'Not available'}",
        f"Last event timestamp:  {last_seen or 'Not available'}",
        "", "EVENT SUMMARY", "-" * 48,
    ]
    for event_id, label in EVENT_NAMES.items():
        lines.append(f"{event_id} - {label}: {counts[event_id]}")
    lines.extend(["", "FAILED-LOGIN SOURCE REVIEW", "-" * 48])
    if failed_sources:
        for source, count in failed_sources.most_common():
            flag = "REVIEW" if count >= threshold else "Observed"
            lines.append(f"{source}: {count} failed event(s) - {flag}")
    else:
        lines.append("No source IP could be extracted from failed-login messages.")
    lines.extend([
        "", "ANALYST NOTES", "-" * 48,
        f"Review threshold: {threshold} failed event(s) per source address.",
        "Repeated failures are an investigation indicator, not proof of an attack.",
        "Confirm account, host, logon type, time window, and source with other evidence.",
        "Some Windows events do not include a usable source network address.",
        "", "RECOMMENDED NEXT STEPS", "-" * 48,
        "1. Validate whether activity is expected (user typo, service, scheduled task).",
        "2. Review related events and affected accounts with an authorized administrator.",
        "3. Check account lockout policy and MFA coverage where applicable.",
        "4. Preserve relevant logs and follow your organization's incident process.", ""
    ])
    report = "\n".join(lines)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(report, encoding="utf-8")
    return report

def main():
    parser = argparse.ArgumentParser(description="Analyze Windows Security event CSV exports.")
    parser.add_argument("--input", type=Path, default=Path("logs/security_events.csv"))
    parser.add_argument("--output", type=Path, default=Path("reports/security_report.txt"))
    parser.add_argument("--threshold", type=int, default=5)
    args = parser.parse_args()
    if args.threshold < 1:
        parser.error("--threshold must be at least 1")
    if not args.input.exists():
        parser.error(f"Input file not found: {args.input}. Run collect_logs.ps1 or use sample CSV.")
    try:
        print(analyze(args.input, args.output, args.threshold))
        print(f"Report saved to: {args.output}")
    except (OSError, ValueError, csv.Error) as exc:
        parser.error(str(exc))

if __name__ == "__main__":
    main()
