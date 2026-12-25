#!/usr/bin/env python3
"""Summarize MK1AI Runtime Logger v0.2 logs; standard library only."""
from __future__ import annotations
import csv
import re
import sys
from collections import Counter, defaultdict
from pathlib import Path

LINE_RE = re.compile(r"^\[(?P<tick>\d+) ms\](?:\s+\[tid=(?P<tid>\d+)\])?\s+(?P<event>[A-Z_]+)(?:\s+(?P<fields>.*))?$")
FIELD_RE = re.compile(r'([A-Za-z_][A-Za-z0-9_]*)=("(?:[^"\\]|\\.)*"|\S+)')


def parse_line(line: str):
    match = LINE_RE.match(line.strip())
    if not match:
        return None
    row = {"tick_ms": match.group("tick"), "thread_id": match.group("tid") or "", "event": match.group("event")}
    for key, raw in FIELD_RE.findall(match.group("fields") or ""):
        row[key] = raw[1:-1] if raw.startswith('"') and raw.endswith('"') else raw
    return row


def main() -> int:
    if len(sys.argv) < 2:
        print("Usage: python analyze_log.py MK1AI_RuntimeLog_v2.txt")
        return 2
    source = Path(sys.argv[1])
    if not source.is_file():
        print(f"Log file not found: {source}")
        return 2

    rows = []
    event_counts = Counter()
    script_names = {}
    function_map = {}
    executed = Counter()
    variable_hashes = Counter()
    unresolved_exec = 0

    with source.open("r", encoding="utf-8", errors="replace") as handle:
        for line in handle:
            row = parse_line(line)
            if not row:
                continue
            rows.append(row)
            event = row["event"]
            event_counts[event] += 1

            if event == "SCRIPT_RESOLVE":
                script_names[row.get("script", "")] = row.get("name", "")
            elif event == "FUNCTION_HASH_LOOKUP":
                key = (row.get("script_name", row.get("script", "")), row.get("hash", ""))
                function_map[key] = (row.get("function_index", ""), row.get("function_name_candidate", ""))
            elif event == "ACTION_BUILD":
                script = row.get("script_name", row.get("script", ""))
                name = row.get("function_name_candidate", "<unresolved>")
                index = row.get("function_index", "?")
                executed_key = (script, name if name != "<unresolved>" else f"<index:{index}>")
                # Build frequency helps show which AI/script functions were prepared.
                executed[executed_key] += 0
            elif event == "EXECUTE_ACTION":
                script = row.get("script_name", row.get("script", "<unknown>"))
                name = row.get("function_name_candidate", "<unresolved>")
                index = row.get("function_index", "?")
                executed[(script, name if name != "<unresolved>" else f"<index:{index}>")] += 1
                if row.get("correlation") == "<unresolved>" or not row.get("function_index"):
                    unresolved_exec += 1
            elif event == "VARIABLE_READ":
                variable_hashes[(row.get("script_name", row.get("script", "")), row.get("hash", ""))] += 1

    csv_path = source.with_name(source.stem + "_events.csv")
    columns = sorted({key for row in rows for key in row})
    with csv_path.open("w", newline="", encoding="utf-8-sig") as handle:
        writer = csv.DictWriter(handle, fieldnames=columns)
        writer.writeheader()
        writer.writerows(rows)

    map_path = source.with_name(source.stem + "_function_map.csv")
    with map_path.open("w", newline="", encoding="utf-8-sig") as handle:
        writer = csv.writer(handle)
        writer.writerow(["script", "hash", "function_index", "function_name_candidate"])
        for (script, hash_value), (index, candidate) in sorted(function_map.items()):
            writer.writerow([script, hash_value, index, candidate])

    report_path = source.with_name(source.stem + "_summary.txt")
    with report_path.open("w", encoding="utf-8") as handle:
        handle.write("MK1 AI Runtime Logger v0.2 - Summary\n")
        handle.write("=====================================\n\n")
        handle.write(f"Parsed event rows: {len(rows)}\n")
        handle.write(f"Distinct script pointers: {len(script_names)}\n")
        handle.write(f"Distinct script/hash mappings: {len(function_map)}\n")
        handle.write(f"Uncorrelated EXECUTE_ACTION events: {unresolved_exec}\n\n")
        handle.write("Event counts\n------------\n")
        for event, count in event_counts.most_common():
            handle.write(f"{event}: {count}\n")
        handle.write("\nScript pointers\n----------------\n")
        for pointer, name in sorted(script_names.items()):
            handle.write(f"{pointer}\t{name}\n")
        handle.write("\nMost frequent executed functions\n---------------------------------\n")
        if executed:
            for (script, function), count in executed.most_common(100):
                handle.write(f"{count:>8}\t{script}\t{function}\n")
        else:
            handle.write("No EXECUTE_ACTION events were found.\n")
        handle.write("\nMost frequently sampled variable hashes\n----------------------------------------\n")
        for (script, hash_value), count in variable_hashes.most_common(100):
            handle.write(f"{count:>8}\t{script}\t{hash_value}\n")
        handle.write("\nCautions\n--------\n")
        handle.write("function_name_candidate is a runtime-memory hypothesis; validate it against mkoasm.\n")
        handle.write("VARIABLE_READ records first values and value changes, not every repeated read.\n")
        handle.write("This logger does not decode the VM opcode dispatch loop or every function_t instruction.\n")

    print(f"Parsed {len(rows)} events")
    print(f"Events CSV: {csv_path}")
    print(f"Function map CSV: {map_path}")
    print(f"Summary: {report_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
