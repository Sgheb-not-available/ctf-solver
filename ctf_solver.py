#!/usr/bin/env python3
"""
CTF Solver - Automates solving CyberChallenge.IT CTF challenges using opencode agents.

Usage:
  python ctf_solver.py                    # Solve all unsolved challenges
  python ctf_solver.py --list             # List all challenges
  python ctf_solver.py --id 42            # Solve specific challenge
  python ctf_solver.py --category crypto  # Solve crypto challenges only
  python ctf_solver.py --event 2025       # Solve challenges from 2025 events
"""

import os
import sys
import json
import re
import subprocess
import time
import argparse
from pathlib import Path
from datetime import datetime

from dotenv import load_dotenv
from ctf_api import CTFClient

load_dotenv()

BASE_URL = os.environ["BASE_URL"]
EMAIL = os.environ["EMAIL"]
PASSWORD = os.environ["PASSWORD"]
WORKSPACE = Path(os.environ.get("WORKSPACE", Path.cwd() / "challenges"))
PROGRESS_FILE = WORKSPACE / ".progress.json"
_default_opencode = "opencode"
_npm_opencode = Path(os.environ.get("APPDATA", "")) / "npm" / "node_modules" / "opencode-ai" / "bin" / "opencode.exe"
if not Path(_default_opencode).exists() and _npm_opencode.exists():
    _default_opencode = str(_npm_opencode)
OPENCODE_CMD = os.environ.get("OPENCODE_CMD", _default_opencode)
AGENT_TIMEOUT = int(os.environ.get("AGENT_TIMEOUT", "600000"))

FLAG_PATTERN = re.compile(
    r"FLAG:\s*(flag\{[^}]*\}|CCIT\{[^}]*\})",
    re.IGNORECASE,
)
FALLBACK_PATTERN = re.compile(
    r'(flag\{[^}]+\}|CCIT\{[^}]+\})',
    re.IGNORECASE,
)


def get_category_prompt(category: str, title: str, description: str,
                        file_names: list[str]) -> str:
    category_lower = category.lower().strip()
    files_text = "\n".join(f"  - {f}" for f in file_names) if file_names else "  (none)"

    instructions = (
        "You are a CTF challenge solver. You have access to all challenge files.\n"
        "Analyze the challenge, develop a solution, and find the flag.\n"
        "\n"
        "IMPORTANT: When you find the flag, output it on its own line starting with FLAG:\n"
        "  FLAG: flag{example_flag_here}\n"
        "  FLAG: CCIT{example_flag_here}\n"
        "\n"
        "Do NOT output the FLAG line unless you are confident you found the correct flag.\n"
    )

    base = f"""{instructions}

## Challenge: {title}
### Category: {category}

### Description
{description}

### Files Available
{files_text}

"""

    if "web" in category_lower:
        prompt = base + """### Approach
- Common vulns: SQLi, XSS, CSRF, SSRF, SSTI, LFI/RFI, IDOR, auth bypass, JWT attacks, command injection, XXE
- Use Python with `requests` library for HTTP interactions (curl may not be available)
- If source code is provided, examine it for vulnerabilities
- Write scripts to automate exploitation"""
    elif "crypto" in category_lower:
        prompt = base + """### Approach
- Common attacks: RSA (Wiener, Hastad, Fermat, Coppersmith), AES, hash length extension, XOR analysis, stream cipher reuse, padding oracle, discrete log, ECC
- Use Python with pycryptodome, sage, or similar
- Analyze the algorithm for weak parameters, nonce reuse, or implementation flaws
- If connecting to a remote server, use Python's `socket` module or `pwntools` (not nc/ncat - they may not be available)"""
    elif "reverse" in category_lower:
        prompt = base + """### Approach
- Analyze the binary/program logic
- Look for hardcoded strings, constants, or comparison logic
- Use Python to analyze data or implement decryption
- The flag is often constructed or checked within the code
- Try static analysis, tracing, or patching"""
    elif "pwn" in category_lower or "binary" in category_lower or "exploit" in category_lower:
        prompt = base + """### Approach
- Common vulns: buffer overflow, format string, heap, UAF, integer overflow, ROP, ret2libc
- Check binary security features
- Use Python with pwntools
- Connect to the remote service if specified (use Python's `socket` or `pwntools`, not nc)
- Get a shell or read the flag file"""
    elif "forensic" in category_lower or "stego" in category_lower:
        prompt = base + """### Approach
- Techniques: file carving, metadata analysis, hidden data in images/audio, PCAP analysis
- Use tools like binwalk, foremost, strings, exiftool, steghide, zsteg, tshark
- Look for embedded or encoded data"""
    elif "osint" in category_lower:
        prompt = base + """### Approach
- Research using web search and public information
- Follow clues in the description
- Search for people, places, events, or data mentioned"""
    elif "prog" in category_lower or "algorithm" in category_lower:
        prompt = base + """### Approach
- Write code to solve the algorithmic problem
- Connect to the server if needed, parse inputs, compute results
- The flag is usually returned after correct computation"""
    else:
        prompt = base + """### Approach
- Analyze the challenge and determine the solution approach
- Think creatively"""
    return prompt.strip()


def load_progress():
    if PROGRESS_FILE.exists():
        try:
            with open(PROGRESS_FILE) as f:
                return json.load(f)
        except json.JSONDecodeError:
            pass
    return {"solved": [], "solved_details": [], "failed": []}


def save_progress(progress):
    PROGRESS_FILE.parent.mkdir(parents=True, exist_ok=True)
    with open(PROGRESS_FILE, "w") as f:
        json.dump(progress, f, indent=2)


def extract_flag(output: str):
    for line in output.splitlines():
        line = line.strip()
        if line.startswith("{"):
            try:
                event = json.loads(line)
                if event.get("type") == "text":
                    text = event.get("part", {}).get("text", "")
                    for line2 in text.splitlines():
                        m = FLAG_PATTERN.search(line2)
                        if m:
                            return m.group(1)
            except json.JSONDecodeError:
                pass

        m = FLAG_PATTERN.search(line)
        if m:
            return m.group(1)

    for line in output.splitlines():
        for pat in [r'(flag\{[^}]+\})', r'(CCIT\{[^}]+\})']:
            m = re.search(pat, line, re.IGNORECASE)
            if m:
                return m.group(1)

    return None


def run_opencode(workspace_dir: Path, prompt: str, timeout_ms: int):
    cmd = [
        OPENCODE_CMD, "run",
        "--dir", str(workspace_dir),
        "--format", "json",
        "--dangerously-skip-permissions",
        prompt,
    ]
    env = os.environ.copy()
    env["OPENCODE_CLIENT"] = "cli"
    try:
        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            env=env,
        )
        return result.stdout + "\n" + result.stderr, result.returncode
    except FileNotFoundError:
        print(f"  [!] opencode not found at '{OPENCODE_CMD}'")
        print(f"      Install: npm install -g opencode-ai")
        sys.exit(1)


def setup_challenge_workspace(workspace: Path, event: str, section: str,
                              title: str, description: str,
                              chal_detail: dict, client: CTFClient) -> Path:
    safe_name = re.sub(r'[<>:"/\\|?*]', '_', title)
    chal_dir = workspace / event / section / safe_name
    chal_dir.mkdir(parents=True, exist_ok=True)

    with open(chal_dir / "README.md", "w", encoding="utf-8") as f:
        f.write(f"# {title}\n\n{description}\n")

    meta = {
        "id": chal_detail.get("id"),
        "title": title,
        "event": event,
        "section": section,
        "category": chal_detail.get("category", ""),
    }
    with open(chal_dir / "challenge.json", "w") as f:
        json.dump(meta, f, indent=2)

    files_dir = chal_dir / "files"
    for file_info in chal_detail.get("files", []):
        files_dir.mkdir(parents=True, exist_ok=True)
        client.download_file(file_info["url"], str(files_dir / file_info["name"]))

    return chal_dir


def solve_challenge(client: CTFClient, challenge: dict, event: str,
                    section: str, progress: dict, timeout_ms: int) -> bool:
    cid = challenge["id"]
    title = challenge["title"]

    print(f"\n{'='*60}")
    print(f"[*] Solving: {title} (ID: {cid})")
    print(f"{'='*60}")

    chal_detail = client.get_challenge_detail(cid)
    description = chal_detail.get("description", "No description provided.")
    tags = chal_detail.get("tags", [])
    category = tags[0] if tags else chal_detail.get("category", "unknown")
    files = chal_detail.get("files", [])

    chal_dir = setup_challenge_workspace(
        WORKSPACE, event, section, title, description, chal_detail, client
    )
    file_names = [f["name"] for f in files]
    prompt = get_category_prompt(category, title, description, file_names)

    print(f"  Category: {category}")
    print(f"  Workspace: {chal_dir}")
    print(f"  Files: {file_names}")
    print(f"  Running opencode agent (timeout: {timeout_ms/1000}s)...")

    debug_log = chal_dir / "opencode_output.log"

    start = time.time()
    output, rc = run_opencode(chal_dir, prompt, timeout_ms)
    elapsed = time.time() - start

    with open(debug_log, "w", encoding="utf-8") as f:
        f.write(output)

    flag = extract_flag(output)

    if flag:
        print(f"  [+] Found flag: {flag}")
        while True:
            choice = input(f"  [?] (T)ry flag, (S)ave as possible, (D)iscard: ").strip().lower()
            if choice in ("t", "try"):
                result = client.submit_flag(cid, flag)
                if result.get("valid") is True:
                    print(f"  [OK] CORRECT! {title} solved!")
                    progress["solved"].append(cid)
                    progress["solved_details"].append({
                        "id": cid, "title": title, "flag": flag,
                        "time": datetime.now().isoformat()
                    })
                    save_progress(progress)
                    return True
                else:
                    msg = result.get("message", "rejected")
                    print(f"  [X] Flag rejected: {msg}")
                    progress["failed"].append({
                        "id": cid, "title": title, "flag": flag,
                        "reason": msg, "time": datetime.now().isoformat()
                    })
                    save_progress(progress)
                    return False
            elif choice in ("s", "save"):
                flags_file = chal_dir / "possible_flags.txt"
                with open(flags_file, "a") as f:
                    f.write(flag + "\n")
                print(f"  [+] Saved to {flags_file}")
                break
            elif choice in ("d", "discard"):
                print(f"  [-] Flag discarded")
                break
            else:
                print(f"  [!] Invalid choice. Enter T, S, or D.")
    else:
        print(f"  [X] No flag found (elapsed: {elapsed:.1f}s)")
        progress["failed"].append({
            "id": cid, "title": title, "flag": None,
            "reason": "no_flag_found", "time": datetime.now().isoformat()
        })
        save_progress(progress)
        return False


def main():
    parser = argparse.ArgumentParser(
        description="CyberChallenge.IT CTF Solver using opencode agents"
    )
    parser.add_argument("--list", action="store_true",
                        help="List all challenges and exit")
    parser.add_argument("--id", type=int,
                        help="Solve specific challenge by ID")
    parser.add_argument("--category",
                        help="Solve challenges in this category (substring)")
    parser.add_argument("--event",
                        help="Solve challenges from this event (substring)")
    parser.add_argument("--timeout", type=int, default=AGENT_TIMEOUT,
                        help=f"Time limit per challenge in ms (default: {AGENT_TIMEOUT})")
    parser.add_argument("--reset-progress", action="store_true",
                        help="Reset progress tracking")
    parser.add_argument("--retry-failed", action="store_true",
                        help="Retry previously failed challenges")
    args = parser.parse_args()

    print("[*] Connecting to CTF platform...")
    client = CTFClient(BASE_URL, EMAIL, PASSWORD)
    print(f"[+] Authenticated (group: {client.group})")

    data = client.get_challenges()
    solved_api = set(client.get_solved_ids())
    print(f"[+] Platform shows {len(solved_api)} solved challenges")

    if args.reset_progress and PROGRESS_FILE.exists():
        PROGRESS_FILE.unlink()
        print("[*] Progress file reset")

    progress = load_progress()

    challenges_list = []
    for event in data.get("events", []):
        ev_name = event.get("name", "")
        if args.event and args.event.lower() not in ev_name.lower():
            continue
        for section in event.get("sections", []):
            sec_name = section.get("name", "")
            for ch in section.get("challenges", []):
                challenges_list.append((ev_name, sec_name, ch))

    if args.list:
        print(f"\n{'ID':<6} {'Category':<18} {'Title':<45} {'Status':<10}")
        print("-" * 85)
        for ev_name, sec_name, ch in challenges_list:
            cid = ch["id"]
            cat = ch.get("tags", ["?"])[0] if ch.get("tags") else "?"
            status = "SOLVED" if cid in solved_api else "PENDING"
            print(f"{cid:<6} {cat:<18} {ch['title'][:45]:<45} {status:<10}")
        return

    already_solved_locally = set(progress.get("solved", []))
    failed_ids = {f["id"] for f in progress.get("failed", [])}

    unsolved = []
    for ev, sec, ch in challenges_list:
        cid = ch["id"]
        if cid in solved_api:
            continue
        if not args.retry_failed and cid in already_solved_locally:
            continue
        if not args.retry_failed and cid in failed_ids:
            continue
        unsolved.append((ev, sec, ch))

    if args.category:
        unsolved = [
            (ev, sec, ch) for ev, sec, ch in unsolved
            if args.category.lower() in ch.get("tags", [""])[0].lower()
        ]

    if args.id:
        unsolved = [(ev, sec, ch) for ev, sec, ch in unsolved if ch["id"] == args.id]

    if not unsolved:
        print("[+] No unsolved challenges remaining! ")
        return

    print(f"[*] Challenges to solve: {len(unsolved)}")

    for ev_name, sec_name, ch in unsolved:
        ok = solve_challenge(client, ch, ev_name, sec_name, progress, args.timeout)
        print(f"  {'OK' if ok else 'X'} {ch['title']}")

    solved = len(progress.get("solved", []))
    failed = len(progress.get("failed", []))
    print(f"\n{'='*60}")
    print(f"[+] Session complete. Solved: {solved}, Failed: {failed}")


if __name__ == "__main__":
    main()
