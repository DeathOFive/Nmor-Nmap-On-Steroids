"""Strict offline entry point for Nmor Alpha 4 saved reports."""
import argparse
import json
import subprocess
import sys
import tempfile
from pathlib import Path

ENGINE = Path(__file__).resolve().with_name("nmor-offline")
LIMIT = 16 * 1024 * 1024


def require(condition, message):
    if not condition:
        raise ValueError(message)


def unique(pairs):
    obj = dict(pairs)
    require(len(obj) == len(pairs), "duplicate JSON key")
    return obj


def mapping(value):
    require(isinstance(value, dict), "object expected")
    return value


def records(text):
    try:
        doc = mapping(json.loads(text, object_pairs_hook=unique))
    except json.JSONDecodeError:
        doc = None
    if doc is not None and "result" not in doc:
        require(doc.get("schema_version") == "1.0", "unsupported schema")
        require(isinstance(doc.get("hosts"), list), "missing hosts")
        for host in doc["hosts"]:
            require(mapping(host).get("event") == "host", "invalid host")
            yield host
        summary = mapping(doc.get("summary"))
        require(summary.get("event") == "summary", "missing summary")
        yield summary
        return
    versions = set()
    for line in text.split("\n"):
        if not line.strip():
            continue
        row = mapping(json.loads(line, object_pairs_hook=unique))
        require(row.get("schema_version") == "1.0", "unsupported schema")
        require("hosts" not in row and "summary" not in row, "ambiguous envelope")
        versions.add(row.get("nmor_version"))
        require(len(versions) == 1, "mixed JSONL versions")
        yield mapping(row.get("result"))


def validate(text):
    counts = dict.fromkeys(("open", "closed", "filtered", "errors",
                            "services_observed", "tls_errors"), 0)
    finished = False
    for item in records(text):
        require(not finished, "records after summary")
        if item.get("event") == "summary":
            for key, total in counts.items():
                value = item.get(key)
                require(type(value) is int and value == total,
                        f"missing or inconsistent summary field {key}")
            finished = True
            continue
        require(item.get("event") == "host", "unexpected event")
        ports = item.get("ports")
        require(isinstance(ports, list), "missing port list")
        require(not ports or item.get("scanned") is True, "ports on unscanned host")
        for port in ports:
            state = mapping(port).get("state")
            require(state in ("open", "closed", "filtered", "error"), "invalid state")
            counts["errors" if state == "error" else state] += 1
            service = port.get("service")
            if service is not None:
                counts["services_observed"] += mapping(service).get("confidence") == "observed"
                tls = service.get("tls")
                if tls is not None:
                    counts["tls_errors"] += mapping(tls).get("error") is not None
    require(finished, "missing final summary")


def snapshot(path, dest):
    require(not path.is_symlink() and path.is_file(), "expected regular file")
    with path.open("rb") as stream:
        data = stream.read(LIMIT + 1)
    require(len(data) <= LIMIT, "report exceeds 16 MiB")
    text = data.decode("utf-8-sig").strip()
    if not text.startswith("<"):
        validate(text)
    dest.write_bytes(data)


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--report", required=True, type=Path)
    parser.add_argument("--compare", type=Path)
    parser.add_argument("--format", choices=["text", "html", "csv", "json"], default="text")
    parser.add_argument("-o", "--output")
    args = parser.parse_args()
    try:
        with tempfile.TemporaryDirectory() as folder:
            command = [str(ENGINE)]
            for flag, path in [("--report", args.report), ("--compare", args.compare)]:
                if path is not None:
                    dest = Path(folder) / flag[2:]
                    snapshot(path, dest)
                    command.extend([flag, str(dest)])
            command.extend(["--format", args.format])
            if args.output is not None:
                command.extend(["-o", args.output])
            return subprocess.run(command, check=False).returncode
    except (OSError, ValueError, TypeError, RecursionError) as exc:
        message = str(exc) if type(exc) is ValueError else "invalid or inaccessible report or engine"
        print("Report rejected:", message, file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
