"""
AICM catalog mapper
===================
Look up CSA AICM lite controls and their published mappings to
ISO/IEC 42001 and NIST AI RMF / AI 600-1, plus analyst overlays
for NYDFS and MITRE ATLAS.

Mirrors the portfolio control_mapper.py pattern. Mapping text comes
from context/questionnaire.yaml (CSA AICM v1.1.1 / AI-CAIQ v1.1.0).
This is not a new taxonomy.

Usage:
    py -3.13 catalog_mapper.py              # interactive
    py -3.13 catalog_mapper.py MDS-01       # lookup
    py -3.13 catalog_mapper.py list
    py -3.13 catalog_mapper.py search poison
    py -3.13 catalog_mapper.py stats
"""

import os
import sys

import yaml

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
CATALOG_FILE = os.path.join(SCRIPT_DIR, "context", "questionnaire.yaml")


def load_catalog(filepath=CATALOG_FILE):
    with open(filepath, encoding="utf-8") as f:
        raw = yaml.safe_load(f)
    controls = {}
    for question in raw["questions"]:
        cid = question["aicm_control_id"]
        maps = question.get("framework_mappings") or {}
        controls[cid] = {
            "id": cid,
            "title": question["aicm_control_title"],
            "domain": question["aicm_domain"],
            "domain_title": question["aicm_domain_title"],
            "question_id": question["id"],
            "question": question["question"],
            "mappings": {
                "NIST AI RMF / AI 600-1": maps.get("nist_ai_rmf") or [],
                "ISO/IEC 42001:2023": maps.get("iso_iec_42001") or [],
                "NYDFS (analyst overlay)": maps.get("nydfs_ai") or [],
            },
            "atlas_context": question.get("atlas_context"),
            "sources": question.get("sources") or {},
        }
    return raw.get("catalog") or {}, controls


def lookup_control(controls, control_id):
    control_id = control_id.strip().upper()
    control = controls.get(control_id)
    if not control:
        print(f"\n  Control '{control_id}' not found.")
        print("  Use 'list' to see AICM IDs in this lite subset.\n")
        return
    print(f"\n  {'-' * 60}")
    print(f"  AICM {control['id']} - {control['title']}")
    print(f"  Domain: {control['domain']} {control['domain_title']}")
    print(f"  AI-CAIQ: {control['question_id']}")
    print(f"  {'-' * 60}")
    print(f"  {control['question']}\n")
    for framework, refs in control["mappings"].items():
        print(f"  {framework}:")
        if not refs:
            print("    (none in CSA mapping for this control)")
        else:
            for ref in refs:
                print(f"    -> {ref}")
        print()
    if control.get("atlas_context"):
        print(f"  MITRE ATLAS (analyst overlay):")
        print(f"    -> {control['atlas_context']}")
        print()
    src = control.get("sources") or {}
    if src.get("nist_iso_maps"):
        print(f"  CSA maps: {src['nist_iso_maps']}")
    if src.get("nydfs"):
        print(f"  NYDFS: {src['nydfs']}")
    print()


def list_controls(controls):
    print(f"\n  AICM / AI-CAIQ LITE CATALOG")
    print(f"  Controls: {len(controls)}")
    print(f"  {'-' * 60}")
    print(f"  {'ID':<10} {'Domain':<6} {'Title'}")
    print(f"  {'-'*10} {'-'*6} {'-'*40}")
    for cid in sorted(controls):
        c = controls[cid]
        print(f"  {cid:<10} {c['domain']:<6} {c['title']}")
    print()


def search_controls(controls, term):
    term = term.strip().lower()
    hits = []
    for cid, control in controls.items():
        blob = " ".join(
            [
                cid,
                control["title"],
                control["domain"],
                control["domain_title"],
                control["question"],
                control.get("atlas_context") or "",
                " ".join(sum(control["mappings"].values(), [])),
            ]
        ).lower()
        if term in blob:
            hits.append(control)
    if not hits:
        print(f"\n  No results for '{term}'.\n")
        return
    print(f"\n  Search '{term}': {len(hits)} match(es)")
    print(f"  {'-' * 60}")
    for control in hits:
        print(f"  {control['id']:<10} {control['title']}")
    print()


def print_stats(meta, controls):
    domains = {}
    for control in controls.values():
        domains[control["domain"]] = domains.get(control["domain"], 0) + 1
    print(f"\n  {meta.get('name', 'AICM lite')}")
    print(f"  AICM {meta.get('aicm_version')} / AI-CAIQ {meta.get('ai_caiq_version')}")
    print(f"  Source: {meta.get('source_url', '')}")
    print(f"  Controls in subset: {len(controls)}")
    print("  By domain:")
    for domain, count in sorted(domains.items()):
        print(f"    {domain}: {count}")
    print()
    print("  Mapping sources:")
    print("    ISO 42001 + NIST AI RMF: CSA machine-readable bundle")
    print("    NYDFS + ATLAS: analyst overlays (not CSA)")
    print()


def interactive_menu(meta, controls):
    print("\n  AICM Catalog Mapper")
    print("  CSA AICM v1.1.1 / AI-CAIQ v1.1.0 lite subset")
    while True:
        print("\n  Commands: lookup | list | search | stats | exit")
        choice = input("  Choice: ").strip().lower()
        if choice in ("exit", "quit", "0"):
            print("  Goodbye!")
            break
        if choice in ("list", "1"):
            list_controls(controls)
        elif choice in ("stats", "3"):
            print_stats(meta, controls)
        elif choice in ("search", "2"):
            term = input("  Search term: ").strip()
            if term:
                search_controls(controls, term)
        elif choice in ("lookup", "find") or choice.upper() in controls:
            cid = choice if choice.upper() in controls else input("  AICM ID: ").strip()
            lookup_control(controls, cid)
        else:
            lookup_control(controls, choice)


def main():
    meta, controls = load_catalog()
    args = sys.argv[1:]
    if not args:
        interactive_menu(meta, controls)
        return
    cmd = args[0]
    if cmd in ("list", "ls"):
        list_controls(controls)
    elif cmd == "stats":
        print_stats(meta, controls)
    elif cmd == "search" and len(args) > 1:
        search_controls(controls, " ".join(args[1:]))
    else:
        lookup_control(controls, cmd)


if __name__ == "__main__":
    main()
