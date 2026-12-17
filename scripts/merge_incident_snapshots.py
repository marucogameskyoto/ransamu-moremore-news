"""Merge a collection snapshot into the latest published incident data after a concurrent push."""
import json
import sys
from datetime import datetime, timezone
from pathlib import Path


def keys(event):
    result = set()
    if event.get("id"):
        result.add("id:" + str(event["id"]))
    urls = [event.get("source_url")]
    urls.extend(r.get("canonical_url") or r.get("source_url") for r in event.get("reports", []) if isinstance(r, dict))
    for url in urls:
        if url:
            result.add("url:" + url.split("#", 1)[0].rstrip("/"))
    return result


def main():
    destination, snapshot = map(Path, sys.argv[1:3])
    current = json.loads(destination.read_text(encoding="utf-8"))
    collected = json.loads(snapshot.read_text(encoding="utf-8"))
    events = current.setdefault("incidents", [])
    lookup = {key: event for event in events for key in keys(event)}
    for incoming in collected.get("incidents", []):
        matched = [lookup[key] for key in sorted(keys(incoming)) if key in lookup]
        if not matched:
            events.append(incoming)
            for key in keys(incoming):
                lookup[key] = incoming
            continue
        event = matched[0]
        reports = event.setdefault("reports", [])
        known = {r.get("canonical_url") or r.get("source_url") for r in reports if isinstance(r, dict)}
        for report in incoming.get("reports", []):
            if not isinstance(report, dict):
                continue
            url = report.get("canonical_url") or report.get("source_url")
            if url and url not in known:
                reports.append(report)
                known.add(url)
        if (incoming.get("date") or "") > (event.get("date") or ""):
            for field in ("name", "source", "issuer", "reported_org", "source_url", "official_host", "date", "detail", "incident_count", "incident_count_label", "affected_people", "leaked_records", "updated_at", "last_seen_at"):
                if field in incoming:
                    event[field] = incoming[field]
        for key in keys(event):
            lookup[key] = event
    current["updated_at"] = datetime.now(timezone.utc).isoformat()
    destination.write_text(json.dumps(current, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
