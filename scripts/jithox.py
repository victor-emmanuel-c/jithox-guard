#!/usr/bin/env python3
"""Lokale developer-CLI voor MCP-beleid, runtraces, lessen en wachtrijstatus."""
import argparse
from importlib import import_module
import json
from pathlib import Path
import sqlite3
import sys

if "--client-mode" in sys.argv:
    sys.dont_write_bytecode = True

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / "data-hub"), str(ROOT / "scripts")]

from jithox_paths import DATA_ROOT, DEFAULT_DB, GUARD_PACKAGE, INSTALLED

GUARD = ("Enforce an MCP tool policy, discover one from a local server, check it against attacks, and verify the "
         "audit log.")
PACKAGE_VERIFY = "usage: jithox verify policy POLICY --checks CHECKS\n"
ELSEWHERE = "every other verify mode comes with a source checkout"


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    # These commands own their argument grammar. In particular, keep the server argv after -- intact.
    if argv[:1] == ["init"]:
        return import_module(".discover", GUARD_PACKAGE).main(argv[1:])
    if argv[:1] == ["guard"]:
        return import_module(".mcp_proxy", GUARD_PACKAGE).main(argv[1:], prog="jithox guard")
    if argv[:1] == ["approve"]:
        return import_module(".approval", GUARD_PACKAGE).main(argv[1:], prog="jithox approve")
    if argv[:1] == ["scan"]:  # Reads a client config; starts nothing.
        return import_module(".scan", GUARD_PACKAGE).main(argv[1:], prog="jithox scan")
    if argv[:2] == ["verify", "policy"]:  # Judged from the policy alone: no data-hub and no sealed attempt.
        return import_module(".verify_policy", GUARD_PACKAGE).main(argv[2:], prog="jithox verify policy")
    if INSTALLED and argv[:1] == ["verify"]:
        if argv[1:2] in (["-h"], ["--help"]):
            print(PACKAGE_VERIFY + "\nCheck a policy against an attack set and a control set, without a server "
                  f"(jithox verify policy --help); {ELSEWHERE}.")
            return 0
        sys.stderr.write(f"{PACKAGE_VERIFY}jithox verify: the package checks a policy; {ELSEWHERE}.\n")
        return 2
    if not INSTALLED:  # The installed package holds the guard commands only, without data-hub.
        if argv[:1] == ["verify"]:
            return import_module(".cli", "verification").main(argv[1:])
        if argv[:1] == ["mcp-server"]:
            return import_module(".jithox_mcp_server", GUARD_PACKAGE).main(argv[1:])
        import trace_viewer
        if argv[:1] == ["traces"]:
            return trace_viewer.main(argv[1:], default_dirs=trace_viewer.default_trace_directories(DATA_ROOT), prog="jithox traces")
        import skill_memory

    parser = argparse.ArgumentParser(prog="jithox", description=GUARD if INSTALLED else __doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("init", help="Discover a local MCP server policy" if INSTALLED else
                        "Initialize a project or discover a local MCP server policy")
    commands.add_parser("quickstart", help="Run the bundled local echo server through the guard")
    commands.add_parser("demo", help="Check two changes of an example policy against the policy as it was, without a "
                        "server: removing approval is flagged, closing the tool is accepted")
    commands.add_parser("scan", help="Show how each MCP server of a client config runs and whether jithox guard "
                        "is in front of it, or list the tools of a server in an isolated container")
    commands.add_parser("verify", help="Check a policy against an attack set and a control set (verify policy)"
                        if INSTALLED else "Check a policy (verify policy), or run a verification contract or batch "
                        "and seal the evidence")
    verify = commands.add_parser("verify-log", help="Verify every record against the saved audit head")
    if INSTALLED:
        verify.add_argument("audit_log", type=Path, help="Audit JSONL")
    else:
        verify.add_argument("audit_log", type=Path, help="Audit JSONL or the linked steps.otlp.jsonl of a live attempt")
        verify.add_argument("--attempt-bundle", type=Path, help="Verify a sealed attempt and print its verdict and score")
    commands.add_parser("guard", help="Start de MCP stdio-proxy met een policy")
    commands.add_parser("approve", help="Allow one held tool call from your own terminal")
    if not INSTALLED:
        commands.add_parser("mcp-server", help="Serve policy, lesson and verification tools via stdio")
        commands.add_parser("traces", help="Lees traces, exporteer ze of push naar lokale Langfuse")
        lessons = commands.add_parser("lessons", help="Zoek op trefwoord binnen één geheugenbron")
        lessons.add_argument("--source", required=True)
        lessons.add_argument("--query", required=True, metavar="TEKST")
        lessons.add_argument("--root", type=Path, default=skill_memory.DEFAULT_ROOT, help="Geheugenmap")
        ingest = commands.add_parser("ingest-lessons", help="Sla feedback uit afgeronde lokale traces op per bron")
        ingest.add_argument("--traces-dir", action="append", type=Path, help="Tracemap (herhaalbaar)")
        ingest.add_argument("--root", type=Path, default=skill_memory.DEFAULT_ROOT, help="Geheugenmap")
        database = ingest.add_mutually_exclusive_group()
        database.add_argument("--db", type=Path, help="Read rule statistics from this hub database")
        database.add_argument("--rule-stats", type=Path, help="Hubdatabase of JSON-export van report.py --rule-stats")
        ingest.add_argument("--stats-source", help="Bron van een enkelbrons regelstatistiekbestand")
        report = commands.add_parser("learn-report", help="Toon ruisregels, guardrail-weigeringen en open faalgevallen")
        report.add_argument("--root", type=Path, default=skill_memory.DEFAULT_ROOT, help="Geheugenmap")
        report.add_argument("--source", help="Beperk het rapport tot één bron")
        report.add_argument("--json", action="store_true", help="Schrijf JSON")
        doctor = commands.add_parser("doctor", help="Check core modules, policy enforcement, storage and the local demo")
        doctor.add_argument("--db", type=Path)
        doctor.add_argument("--shell-resolution", help='Result of command -v jithox in the calling shell')
        commands.add_parser("status", help="Lees de huidige wachtrijstatus")
    if argv[:1] == ["--"]:  # Python 3.12 would read the word after -- as the command, and 3.9 would not.
        parser.error("the command comes first, without -- before it")
    args = parser.parse_args(argv)
    if args.command == "verify-log":
        verify = import_module(".audit", GUARD_PACKAGE).verify
        try:
            # The installed package checks audit logs; sealed attempts come with a source checkout.
            bundle_path = None if INSTALLED else args.attempt_bundle
            log = args.audit_log
            trace_input = not INSTALLED and log.name == "steps.otlp.jsonl"
            if trace_input:
                bundle_path = bundle_path or log.with_name("attempt_bundle.json")
                log = log.with_name("audit.jsonl")
            if bundle_path is None and not INSTALLED and args.audit_log.name == "audit.jsonl":
                adjacent = args.audit_log.with_name("attempt_bundle.json")
                if adjacent.exists():
                    bundle_path = adjacent
            if bundle_path:
                attempts = import_module(".attempts", GUARD_PACKAGE)
                bundle, _ = attempts.read_verified(bundle_path, log)
                if trace_input or "otlp_trace_hash" in bundle:
                    exporter = import_module(".trace_export", "evaluation")
                    exporter.verify(args.audit_log if trace_input else Path(bundle_path).with_name(exporter.FILENAME), bundle)
                print(json.dumps(dict(bundle, score=attempts.SCORES[bundle["verdict"]]), sort_keys=True))
                return
            seq, digest = verify(args.audit_log)
        except (OSError, ValueError, RecursionError) as exc:
            parser.exit(1, f"Audit verification failed: {exc}\n")
        print(f"Verified {seq} records. Head SHA-256 {digest}")
        return
    if args.command == "quickstart":
        package = "jithox_cli.examples.quickstart" if INSTALLED else "examples.quickstart"
        return import_module(".demo_mcp_server", package).demo()
    if args.command == "demo":
        package = "jithox_cli.examples.demo" if INSTALLED else "examples.demo"
        return import_module(".policy_demo", package).demo(import_module(".verify_policy", GUARD_PACKAGE).main)
    if args.command == "doctor":
        from doctor import check
        return check(args.db, args.shell_resolution)
    if args.command == "lessons":
        return skill_memory.main(["--root", str(args.root), "--source", args.source, "query", "--", args.query])
    if args.command == "ingest-lessons":
        paths = args.traces_dir or trace_viewer.default_trace_directories(DATA_ROOT)
        stats = args.rule_stats or args.db
        if stats is None and not args.traces_dir and DEFAULT_DB.is_file():
            stats = DEFAULT_DB
        if args.stats_source and stats is None:
            parser.error("--stats-source vereist regelstatistieken")
        try:
            result = skill_memory.ingest_lessons(args.root, paths, stats, args.stats_source)
        except (OSError, sqlite3.Error, ValueError, KeyError, TypeError, RecursionError) as exc:
            parser.exit(1, f"Lessenimport: {exc}\n")
        print(json.dumps(result, ensure_ascii=False))
        return
    if args.command == "learn-report":
        try:
            result = skill_memory.learn_report(args.root, args.source)
        except (OSError, sqlite3.Error, ValueError) as exc:
            parser.exit(1, f"Leerrapport: {exc}\n")
        print(json.dumps(result, ensure_ascii=False, sort_keys=True) if args.json else skill_memory.format_report(result))
        return
    if args.command == "status":
        from batch_metrics import show_status
        return show_status(DATA_ROOT)
    parser.error(f"{args.command} must be the first argument")  # Python 3.12 reads "-- init" as init.


if __name__ == "__main__":
    sys.exit(main())
