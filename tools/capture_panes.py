#!/usr/bin/env python3
"""Ghostty pane context capture.

For every window/tab/pane: focus it, capture its viewport + full scrollback,
classify it, identify it (cwd + claude session id), and — for idle shell panes —
capture the shell command history.

Output: ~/agentic/gtab/session-<YYYY-MM-DD__HH-MM>/window-<N>/ with, per pane:
  t<tab>-p<pane>.scrollback.txt   whole buffer: scrollback + viewport  (read-only)
  t<tab>-p<pane>.history.txt      shell command history                (INJECTING)
Everything written to disk is run through a best-effort secret-redaction pass.
report.json records each pane's term_id + class + session_id so a later
"destructive" pass (e.g. ^C-exit) can build on this saved state.

Identity is keyed by stable win_id -> window-N (WIN_MAP), tab index, pane index.
Tab titles are never used as labels.

Read-only parts: focus, viewport read (write_screen_file), scrollback read
(write_scrollback_file). The ONLY non-read-only part is shell-history capture,
which runs `history -w <file>` *inside* idle shell panes (gated on a bare prompt).
It is ON by default; disable with --no-history (or --read-only). Disable
scrollback with --no-scrollback.
"""

import argparse
import datetime
import json
import os
import re
import subprocess
import sys
import time

BASE = os.path.expanduser("~/agentic/gtab")
PROJECTS = os.path.expanduser("~/.claude/projects")

WIN_MAP = {
    "tab-group-60000547aa30": 1,   # CSV rollout
    "tab-group-600001463720": 2,   # grafana / analytics
    "tab-group-60000545c480": 3,   # this session (gtab)
    "tab-group-600001452760": 4,   # doc-edit / mz-linear
    "tab-group-600005470120": 5,   # mz-installation / devin / alerts
}

KC_J = 38                        # write_screen_file:copy chord (whole buffer)
FOCUS_DELAY = 0.30
WRITE_DELAY = 0.45
INJECT_DELAY = 0.55


def sh(cmd, **kw):
    return subprocess.run(cmd, capture_output=True, text=True, **kw)


def osa(script):
    return sh(["osascript", "-e", script])


def apple_escape(s):
    return s.replace("\\", "\\\\").replace('"', '\\"')


# Best-effort secret scrubbing applied to EVERYTHING written to disk. Captures
# of scrollback + shell history inevitably contain whatever was on screen or in
# a command line; this removes the obvious credential shapes. Over-redaction is
# intentional (safer than leaking); treat captures as sensitive regardless.
SECRET_PATTERNS = [
    re.compile(r"sk-ant-[A-Za-z0-9_-]{10,}"),
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}"),
    re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"),  # JWT
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----", re.S),
]
SECRET_ASSIGN = re.compile(
    r"(?i)\b([A-Z0-9_]*(?:TOKEN|API[_-]?KEY|KEY|SECRET|PASSWORD|PASSWD|CREDENTIAL)"
    r"[A-Z0-9_]*\s*[=:]\s*)(\S+)")
REDACTED = "«REDACTED»"


def redact(text):
    if not text:
        return text
    for pat in SECRET_PATTERNS:
        text = pat.sub(REDACTED, text)
    return SECRET_ASSIGN.sub(lambda m: m.group(1) + REDACTED, text)


def redact_file(path):
    try:
        with open(path, errors="replace") as fh:
            t = fh.read()
        with open(path, "w", errors="replace") as fh:
            fh.write(redact(t))
    except OSError:
        pass


# ---------------------------------------------------------------------------
# Classification + content extraction.
# ---------------------------------------------------------------------------
CLAUDE_FOOTER = re.compile(
    r"shift\+tab to cycle|bypass permissions on|accept edits on|plan mode on"
    r"|Model:\s*(Opus|Sonnet|Haiku|Fable)")
WORKING = re.compile(
    r"esc to interrupt"
    r"|·\s*[↑↓]\s*[\d.]+k?\s*tokens"
    r"|^\s*[✶✻✷✸✹✺✦✧⊹]\s+\S.*…\s*\(\d", re.M)
APPROVAL = re.compile(
    r"Do you want to (proceed|make|create|run)"
    r"|❯\s*1\.\s*Yes|No, and tell|Yes, and (don|allow)")
SHELL_PROMPT = re.compile(r"JC3:(\S+)\s+jc[#$]")
BARE_PROMPT = re.compile(r"JC3:\S+\s+jc[#$]\s*$")


def classify(screen):
    if screen is None:
        return "unknown", []
    sig = []
    # screen is now the WHOLE buffer (scrollback + viewport). Current-state
    # signals (working spinner, approval prompt, live input box, shell prompt)
    # are judged on the tail only, so a stale spinner up in scrollback can't
    # produce a false "working".
    tail = "\n".join([l for l in screen.splitlines() if l.strip()][-60:])
    is_claude = bool(CLAUDE_FOOTER.search(tail))
    working = bool(WORKING.search(tail))
    approval = bool(APPROVAL.search(tail))
    has_box = "❯" in tail
    shell = bool(SHELL_PROMPT.search(tail))
    for name, on in (("claude-footer", is_claude), ("working", working),
                     ("approval", approval), ("prompt-box", has_box),
                     ("shell-prompt", shell)):
        if on:
            sig.append(name)
    if is_claude:
        if working:
            return "claude-working", sig
        if approval:
            return "claude-awaiting-approval", sig
        if has_box:
            return "claude-idle", sig
        return "claude-other", sig
    if shell:
        return "shell", sig
    return "other", sig


def at_bare_prompt(screen):
    lines = [l for l in (screen or "").splitlines() if l.strip()]
    return bool(lines) and bool(BARE_PROMPT.search(lines[-1]))


def shell_cwd(screen):
    found = SHELL_PROMPT.findall(screen or "")
    return found[-1] if found else None


# ---- claude transcript binding -------------------------------------------
UI_MARKERS = ("bypass permissions", "shift+tab to cycle", "Model:", "Session:",
              "Weekly:", "esc to interrupt", "for agents")
ASCII_RUN = re.compile(r"[\x20-\x7e]{35,}")


def distinctive_fragments(screen):
    frags = []
    for line in (screen or "").splitlines():
        s = line.strip().lstrip("⏺⎿│└├─❯ ⊹✻✶·*•>").strip()
        if not s or any(m in s for m in UI_MARKERS):
            continue
        if set(s) <= set("─-=_ "):
            continue
        for run in ASCII_RUN.findall(s):
            run = run.strip()
            if len(run) >= 35 and any(c.isalpha() for c in run):
                frags.append(run)
    frags.sort(key=len, reverse=True)
    seen, out = set(), []
    for f in frags:
        if f not in seen:
            seen.add(f)
            out.append(f)
    return out[:5]


def _frag_session(frag):
    r = sh(["grep", "-rlF", "--include=*.jsonl", frag, PROJECTS])
    files = [f for f in r.stdout.splitlines() if f]
    if not files:
        return None
    sids = {os.path.basename(f)[:-6] for f in files}
    if len(sids) != 1:
        return None
    return sids.pop(), files


def cwd_from_jsonl(path):
    try:
        with open(path, errors="replace") as f:
            for _ in range(40):
                line = f.readline()
                if not line:
                    break
                try:
                    o = json.loads(line)
                except ValueError:
                    continue
                if isinstance(o, dict) and o.get("cwd"):
                    return o["cwd"]
    except OSError:
        pass
    return None


def newest_session(cwd):
    d = os.path.join(PROJECTS, re.sub(r"[^A-Za-z0-9]", "-", cwd))
    try:
        files = [f for f in os.listdir(d) if f.endswith(".jsonl")]
    except OSError:
        return None
    if not files:
        return None
    files.sort(key=lambda f: os.path.getmtime(os.path.join(d, f)), reverse=True)
    return files[0][:-6]


def cwd_for_session(sid):
    """Resolve the cwd of a session id by locating its transcript."""
    if not sid:
        return None
    r = sh(["find", PROJECTS, "-name", sid + ".jsonl"])
    files = [f for f in r.stdout.splitlines() if f]
    return cwd_from_jsonl(files[0]) if files else None


def transcript_match(screen, claude_pool):
    hits = []
    for frag in distinctive_fragments(screen):
        res = _frag_session(frag)
        if res:
            hits.append(res)
        if len({h[0] for h in hits}) >= 2:
            break
    sids = {h[0] for h in hits}
    if len(sids) != 1 or not hits:
        return None, None, "unbound"
    sid = sids.pop()
    files = sorted(hits[0][1], key=os.path.getmtime, reverse=True)
    cwd = cwd_from_jsonl(files[0])
    in_pool = cwd in claude_pool
    if len(hits) >= 2 and in_pool:
        return sid, cwd, "confirmed"
    if len(hits) >= 2:
        return sid, cwd, "consensus"
    if in_pool:
        return sid, cwd, "cwd-verified"
    return sid, cwd, "weak"


def _affinity(cand, mate):
    if not cand or not mate:
        return 0
    if cand == mate:
        return 100
    if os.path.basename(cand) in (mate, os.path.basename(mate)):
        return 80
    a, b = cand.split("/"), mate.split("/")
    n = 0
    for x, y in zip(a, b):
        if x == y:
            n += 1
        else:
            break
    return n


def infer_unbound(panes, claude_pool):
    matched = {p["cwd"] for p in panes if p["class"].startswith("claude") and p["cwd"]}
    unmatched = list(claude_pool - matched)
    # never re-touch panes already bound by claude-capture (authoritative)
    unbound = [p for p in panes if p["class"].startswith("claude")
               and not p["cwd"] and p.get("bind") != "claude-capture"]
    by_tab = {}
    for p in panes:
        if p["cwd"]:
            by_tab.setdefault((p["window"], p["tab"]), []).append(p["cwd"])
    scored = []
    for p in unbound:
        mates = by_tab.get((p["window"], p["tab"]), [])
        for cand in unmatched:
            s = max((_affinity(cand, m) for m in mates), default=0)
            if s > 0:
                scored.append((s, p["key"], cand))
    scored.sort(reverse=True)
    chosen, used = {}, set()
    for s, key, cand in scored:
        if key in chosen or cand in used:
            continue
        chosen[key] = (cand, "inferred-sibling")
        used.add(cand)
    left_p = [p for p in unbound if p["key"] not in chosen]
    left_c = [c for c in unmatched if c not in used]
    if len(left_p) == 1 and len(left_c) == 1:
        chosen[left_p[0]["key"]] = (left_c[0], "inferred-elimination")
    for p in unbound:
        if p["key"] in chosen:
            cand, how = chosen[p["key"]]
            p["cwd"], p["bind"] = cand, how
            p["session_id"] = newest_session(cand)


# ---------------------------------------------------------------------------
# Process side (reference cross-check).
# ---------------------------------------------------------------------------
def find_ghostty_pid():
    out = sh(["ps", "-axo", "pid=,command="]).stdout
    for line in out.splitlines():
        p = line.split(None, 1)
        if len(p) == 2 and p[1].endswith("Ghostty.app/Contents/MacOS/ghostty"):
            return int(p[0])
    return None


def process_side(gpid):
    ps = sh(["ps", "-axo", "pid=,ppid=,tty=,command="]).stdout
    procs, children = {}, {}
    for line in ps.splitlines():
        p = line.split(None, 3)
        if len(p) < 3:
            continue
        pid, ppid, tty = int(p[0]), int(p[1]), p[2]
        procs[pid] = {"ppid": ppid, "tty": tty, "cmd": p[3] if len(p) > 3 else ""}
        children.setdefault(ppid, []).append(pid)
    desc, stack = set(), [gpid]
    while stack:
        for c in children.get(stack.pop(), []):
            if c not in desc:
                desc.add(c)
                stack.append(c)
    per = {}
    for pid in desc:
        info = procs[pid]
        tty = info["tty"]
        if tty in ("??", "-", ""):
            continue
        rec = per.setdefault(tty, {"tty": tty, "bash_pid": None, "app": "idle-bash",
                                   "session_id": None, "wrapper": None})
        cmd = info["cmd"]
        if cmd.startswith("-") and "bash" in cmd:
            rec["bash_pid"] = pid
        if "specstory" in cmd:
            rec["wrapper"] = "specstory"
        if "claude" in cmd:
            rec["app"] = "claude"
    for rec in per.values():
        if rec["bash_pid"]:
            out = sh(["lsof", "-a", "-d", "cwd", "-p", str(rec["bash_pid"]), "-Fn"]).stdout
            rec["cwd"] = next((l[1:] for l in out.splitlines() if l.startswith("n")), "")
        else:
            rec["cwd"] = ""
    return per


# ---------------------------------------------------------------------------
# Ghostty layout + capture/inject.
# ---------------------------------------------------------------------------
def enumerate_panes():
    script = r'''set D to (ASCII character 9)
tell application "Ghostty"
  set out to {}
  repeat with w in windows
    set wid to id of w
    set tabList to tabs of w
    repeat with ti from 1 to count of tabList
      set t to item ti of tabList
      set termList to every terminal of t
      repeat with pi from 1 to count of termList
        set term to item pi of termList
        set end of out to wid & D & (ti as text) & D & (pi as text) & D & (id of term)
      end repeat
    end repeat
  end repeat
  set AppleScript's text item delimiters to linefeed
  return out as text
end tell'''
    out = osa(script).stdout
    rows = []
    for line in out.splitlines():
        if not line.strip():
            continue
        f = line.split("\t", 3)
        if len(f) < 4:
            continue
        rows.append({"win_id": f[0], "tab": int(f[1]), "pane": int(f[2]), "term_id": f[3]})
    return rows


def window_numbering(rows):
    nm = dict(WIN_MAP)
    nxt = max(WIN_MAP.values(), default=0) + 1
    for wid in sorted({r["win_id"] for r in rows}):
        if wid not in nm:
            nm[wid] = nxt
            nxt += 1
    return nm


def front_window_id():
    return osa('tell application "Ghostty" to get id of front window').stdout.strip()


def focus_pane(term_id):
    safe = term_id.replace('"', '')
    return osa(f'''tell application "Ghostty"
  activate
  repeat with w in windows
    repeat with t in tabs of w
      repeat with term in terminals of t
        if (id of term) is "{safe}" then
          focus term
          return "ok"
        end if
      end repeat
    end repeat
  end repeat
  return "notfound"
end tell''').stdout.strip()


CAPTURE_SENTINEL = "__gtab_capture_pending__"


def capture_via_key(keycode):
    # Seed the clipboard with a sentinel. write_screen_file:copy overwrites it
    # with the temp-file path; if the keybind does NOT fire (e.g. a modal
    # close-confirm sheet is over the surface, swallowing the keystroke), the
    # clipboard is unchanged -> report a failed read instead of silently reusing
    # the PREVIOUS pane's path (which produced identical stale captures).
    subprocess.run(["pbcopy"], input=CAPTURE_SENTINEL, text=True)
    osa(f'tell application "System Events" to key code {keycode} '
        f'using {{command down, control down, shift down}}')
    time.sleep(WRITE_DELAY)
    path = sh(["pbpaste"]).stdout.strip()
    if not path or path == CAPTURE_SENTINEL:
        return None
    if os.path.isfile(path):
        with open(path, errors="replace") as fh:
            return fh.read()
    return None


def dismiss_close_sheets():
    """Click Close on any pending Ghostty close-confirm sheets. Leftover popups
    sit modal over their surface and block screen captures, so clear them first."""
    osa('''tell application "System Events" to tell process "Ghostty"
  repeat 12 times
    set did to false
    repeat with w in windows
      try
        repeat with s in (sheets of w)
          click (button "Close" of s)
          set did to true
        end repeat
      end try
    end repeat
    if not did then exit repeat
    delay 0.2
  end repeat
end tell''')


def inject_history(term_id, dest):
    safe = term_id.replace('"', '')
    cmd = apple_escape(f"history -w '{dest}'")
    out = osa(f'''tell application "Ghostty"
  repeat with w in windows
    repeat with t in tabs of w
      repeat with term in terminals of t
        if (id of term) is "{safe}" then
          input text "{cmd}" to term
          send key "enter" to term
          return "ok"
        end if
      end repeat
    end repeat
  end repeat
  return "notfound"
end tell''').stdout.strip()
    return out


def save(path, text):
    with open(path, "w", errors="replace") as fh:
        fh.write(redact(text or ""))


RESUME_RE = re.compile(r"--resume\s+([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})")


def send_ctrl_c():
    osa('tell application "System Events" to key code 8 using {control down}')


def close_pane(term_id):
    safe = term_id.replace('"', '')
    out = osa(f'''tell application "Ghostty"
  repeat with w in windows
    repeat with t in tabs of w
      repeat with term in terminals of t
        if (id of term) is "{safe}" then
          close term
          return "ok"
        end if
      end repeat
    end repeat
  end repeat
  return "notfound"
end tell''').stdout.strip()
    # Ghostty's confirm-close-surface (default on) pops a Cancel/Close sheet for
    # any surface with a running process (a shell counts). Confirm it so the
    # close actually completes.
    time.sleep(0.3)
    osa('''tell application "System Events" to tell process "Ghostty"
  repeat with w in windows
    try
      repeat with s in (sheets of w)
        click (button "Close" of s)
      end repeat
    end try
  end repeat
end tell''')
    return out


def claude_capture(term_id):
    """DESTRUCTIVE: ^C-exit an idle claude pane, return (resume_id, status).

    Re-verifies the pane is STILL claude-idle live before sending anything — the
    driving session is always claude-working while this runs, so it is never a
    target, and this closes the TOCTOU gap for the rest.
    """
    if focus_pane(term_id) != "ok":
        return None, "gone"
    time.sleep(FOCUS_DELAY)
    cls, _ = classify(capture_via_key(KC_J))
    if cls != "claude-idle":
        return None, f"skipped-{cls}"   # changed since the snapshot -> do not touch
    send_ctrl_c()
    time.sleep(0.4)
    send_ctrl_c()
    ids = []
    for _ in range(5):                  # claude flushes + prints the resume line
        time.sleep(1.2)
        after = capture_via_key(KC_J)
        ids = RESUME_RE.findall(after or "")
        if ids:
            break
    return (ids[-1], "exited") if ids else (None, "exited-no-id")


# ---------------------------------------------------------------------------
def main():
    ap = argparse.ArgumentParser(description="Ghostty pane context capture")
    ap.add_argument("--no-history", action="store_true",
                    help="skip shell-history capture (an injecting step)")
    ap.add_argument("--read-only", action="store_true",
                    help="no injecting steps (implies --no-history and --no-claude-capture)")
    ap.add_argument("--no-scrollback", action="store_true",
                    help="skip full-scrollback capture (read-only either way)")
    ap.add_argument("--claude-capture", action="store_true",
                    help="DESTRUCTIVE (default off): ^C-exit each idle claude pane and "
                         "record its resume session id; re-verifies idle live first")
    ap.add_argument("--close-pane", action="store_true",
                    help="DESTRUCTIVE (default off): after capturing a pane, close it if it "
                         "is idle — a bare-prompt shell, or an idle claude pane (which is "
                         "first ^C-exited to capture its resume id). Never closes a "
                         "working/driver pane, a running program (other), or a busy shell.")
    args = ap.parse_args()
    do_history = not (args.no_history or args.read_only)
    do_scroll = not args.no_scrollback
    do_claude_capture = args.claude_capture and not args.read_only
    do_close = args.close_pane and not args.read_only

    now = datetime.datetime.now().strftime("%Y-%m-%d %H:%M")
    store = os.path.join(BASE, "data")
    os.makedirs(store, exist_ok=True)
    existing, store_json = {}, os.path.join(store, "report.json")
    if os.path.isfile(store_json):
        try:
            existing = json.load(open(store_json))
        except (ValueError, OSError):
            existing = {}
    by_key = {p["key"]: p for p in existing.get("panes", [])}
    window_map_acc = dict(existing.get("window_map", {}))

    gpid = find_ghostty_pid()
    if not gpid:
        print("Ghostty not running", file=sys.stderr)
        sys.exit(1)
    print(f"store {store}  (accumulating; {len(by_key)} panes already known)")
    print(f"history: {'ON' if do_history else 'off'}  scrollback: {'ON' if do_scroll else 'off'}  "
          f"claude-capture: {'ON (DESTRUCTIVE)' if do_claude_capture else 'off'}  "
          f"close-pane: {'ON (DESTRUCTIVE)' if do_close else 'off'}")
    dismiss_close_sheets()   # clear leftover close-confirm popups that block captures
    pside = process_side(gpid)
    claude_pool = {r["cwd"] for r in pside.values() if r["app"] == "claude" and r["cwd"]}
    base_index = {}
    for r in pside.values():
        if r["cwd"]:
            base_index.setdefault(os.path.basename(r["cwd"]), set()).add(r["cwd"])

    rows = enumerate_panes()
    nm = window_numbering(rows)
    print(f"{len(rows)} panes across {len({r['win_id'] for r in rows})} windows")

    orig_clip = sh(["pbpaste"]).stdout
    orig_front = front_window_id()

    panes = []
    for r in rows:
        wn = nm[r["win_id"]]
        key = f"window-{wn}-t{r['tab']}-p{r['pane']}"
        wdir = os.path.join(store, f"window-{wn}")
        os.makedirs(wdir, exist_ok=True)
        stem = f"t{r['tab']}-p{r['pane']}"

        focus = focus_pane(r["term_id"])
        time.sleep(FOCUS_DELAY)
        # write_screen_file captures the WHOLE buffer (scrollback + current
        # viewport); write_scrollback_file is a strict subset, so we use this.
        screen = capture_via_key(KC_J) if focus == "ok" else None
        cls, sig = classify(screen)

        scroll_rel = ""
        if do_scroll and screen is not None:
            dest = os.path.join(wdir, stem + ".scrollback.txt")
            save(dest, screen)                       # redacted inside save()
            scroll_rel = os.path.relpath(dest, store)

        cwd = sid = None
        bind = None
        if cls.startswith("claude"):
            sid, cwd, bind = transcript_match(screen, claude_pool)
        elif cls == "shell":
            base = shell_cwd(screen)
            if base:
                full = base_index.get(base)
                if full and len(full) == 1:
                    cwd, bind = next(iter(full)), "prompt+proc"
                else:
                    cwd, bind = base, "prompt-basename"
            else:
                bind = "unbound"

        # shell-history capture (injecting) -- gated on idle bash at a bare prompt
        history_rel, hist_status = "", "n/a"
        if cls == "shell":
            if not do_history:
                hist_status = "disabled"
            elif at_bare_prompt(screen):
                dest = os.path.join(wdir, stem + ".history.txt")
                if inject_history(r["term_id"], dest) == "ok":
                    time.sleep(INJECT_DELAY)
                    if os.path.isfile(dest):
                        redact_file(dest)            # scrub secrets the shell wrote
                        history_rel = os.path.relpath(dest, store)
                        hist_status = "captured"
                    else:
                        hist_status = "failed"
                else:
                    hist_status = "failed"
            else:
                hist_status = "skipped-not-at-prompt"

        # claude-capture (DESTRUCTIVE) -- ^C-exit idle claude panes, record resume id
        # Pass 1 is capture-only: no closing / ^C / sheet-clicking here, so screen
        # reads stay clean (interleaving destructive actions thrashes focus and
        # corrupts the next pane's capture). Destructive actions run in pass 2.
        panes.append({"key": key, "window": wn, "win_id": r["win_id"],
                      "tab": r["tab"], "pane": r["pane"], "term_id": r["term_id"],
                      "class": cls, "signals": sig, "cwd": cwd, "session_id": sid,
                      "bind": bind, "scrollback_file": scroll_rel,
                      "history_file": history_rel, "history_status": hist_status,
                      "claude_capture": "n/a", "close_status": "n/a",
                      "focus": focus})
        print(f"  [capture] {key:22s} {cls:24s} hist={hist_status:18s} {cwd or sid or ''}")

    # ---- Pass 2: destructive actions on a clean snapshot (re-verify each) ----
    if do_claude_capture or do_close:
        for rec in panes:
            cls, tid = rec["class"], rec["term_id"]
            if cls == "claude-idle":
                rid, cc = claude_capture(tid)          # re-verifies idle live, then ^C
                rec["claude_capture"] = cc
                if rid:
                    rec["session_id"], rec["bind"] = rid, "claude-capture"
                    rec["cwd"] = cwd_for_session(rid) or rec["cwd"]
                if do_close:
                    if cc.startswith("exited"):
                        rec["close_status"] = "closed" if close_pane(tid) == "ok" else "close-failed"
                        time.sleep(0.3)
                    else:
                        rec["close_status"] = f"kept-{cc}"
            elif do_close and cls == "shell":
                if focus_pane(tid) == "ok":            # re-read before closing
                    time.sleep(FOCUS_DELAY)
                    scr = capture_via_key(KC_J)
                    c2, _ = classify(scr)
                    if c2 == "shell" and at_bare_prompt(scr):
                        rec["close_status"] = "closed" if close_pane(tid) == "ok" else "close-failed"
                        time.sleep(0.3)
                    else:
                        rec["close_status"] = f"kept-{c2}"
                else:
                    rec["close_status"] = "kept-gone"
            elif do_close:
                rec["close_status"] = f"kept-{cls}"
            if rec["claude_capture"] != "n/a" or rec["close_status"] != "n/a":
                print(f"  [act] {rec['key']:22s} cc={rec['claude_capture']:14s} "
                      f"close={rec['close_status']}")

    subprocess.run(["pbcopy"], input=orig_clip, text=True)
    if orig_front:
        safe = orig_front.replace('"', '')
        osa(f'tell application "Ghostty" to focus '
            f'(first terminal of first tab of (first window whose id is "{safe}"))')

    infer_unbound(panes, claude_pool)

    # merge this run into the persistent store -- accumulate, never wipe
    seen = set()
    for rec in panes:
        seen.add(rec["key"])
        prev = by_key.get(rec["key"]) if isinstance(by_key.get(rec["key"]), dict) else None

        # glitch guard: a failed/unknown read must not clobber a good prior record
        if rec["class"] == "unknown" and prev and prev.get("class") not in (None, "unknown"):
            merged_rec = dict(prev)
            merged_rec["read_failed"] = now
        else:
            merged_rec = rec
            merged_rec["first_seen"] = prev.get("first_seen", now) if prev else now
        merged_rec["last_seen"] = now
        merged_rec["seen_this_run"] = True

        # session ledger: preserve last-known claude session info for this pane,
        # even after it becomes a shell. Update only when we have a fresh id.
        if merged_rec.get("class", "").startswith("claude") and merged_rec.get("session_id"):
            merged_rec["last_claude"] = {
                "session_id": merged_rec["session_id"], "cwd": merged_rec.get("cwd"),
                "bind": merged_rec.get("bind"), "claude_capture": merged_rec.get("claude_capture"),
                "seen_at": now}
        elif prev and prev.get("last_claude"):
            merged_rec["last_claude"] = prev["last_claude"]
        else:
            merged_rec.setdefault("last_claude", None)

        by_key[rec["key"]] = merged_rec
    for k, rec in by_key.items():
        if k not in seen:
            rec["seen_this_run"] = False   # keep its data + older last_seen
    window_map_acc.update(nm)
    merged = sorted(by_key.values(),
                    key=lambda p: (p.get("window", 0), p.get("tab", 0), p.get("pane", 0)))

    doc = {"store": store, "updated_at": now, "ghostty_pid": gpid,
           "history_capture": do_history, "scrollback_capture": do_scroll,
           "claude_capture": do_claude_capture, "window_map": window_map_acc,
           "last_process_side": sorted(pside.values(), key=lambda x: x["tty"]),
           "pane_count": len(merged), "seen_this_run": len(seen), "panes": merged}
    with open(store_json, "w") as fh:
        json.dump(doc, fh, indent=2)
        fh.write("\n")
    write_reports(doc, store)
    print("\nWrote", os.path.join(store, "report.md"))
    summarize(merged, len(seen))


def summarize(panes, seen_count):
    c = {}
    for p in panes:
        c[p["class"]] = c.get(p["class"], 0) + 1
    print("Classes: " + ", ".join(f"{k}={v}" for k, v in sorted(c.items())))
    cc = sum(1 for p in panes if p.get("claude_capture") == "exited")
    closed = sum(1 for p in panes if p.get("close_status") == "closed" and p.get("seen_this_run"))
    print(f"store: {len(panes)} panes ({seen_count} seen this run, "
          f"{len(panes) - seen_count} stale); "
          f"cwd resolved: {sum(1 for p in panes if p.get('cwd'))}; "
          f"histories captured this run: "
          f"{sum(1 for p in panes if p.get('history_status') == 'captured' and p.get('seen_this_run'))}"
          + (f"; claude sessions exited: {cc}" if cc else "")
          + (f"; panes closed: {closed}" if closed else ""))


def _loc(p, home):
    cwd = (p["cwd"] or "").replace(home, "~")
    if p["session_id"]:
        return f"{cwd}<br>`{p['session_id']}`" if cwd else f"`{p['session_id']}`"
    return cwd or "—"


def write_reports(doc, store):
    home = os.path.expanduser("~")
    by_win = {}
    for p in doc["panes"]:
        by_win.setdefault(p["window"], []).append(p)
    stale = sum(1 for p in doc["panes"] if not p.get("seen_this_run", True))

    # master
    L = ["# Ghostty pane context store", "",
         f"Updated {doc['updated_at']}. Persistent store — accumulates across runs; "
         "panes not seen in the latest run are kept and marked stale. Identity = "
         "(window-N via stable win_id, tab, pane); tab titles never used as labels.",
         f"history capture: **{'on' if doc['history_capture'] else 'off'}**, "
         f"scrollback: **{'on' if doc['scrollback_capture'] else 'off'}**, "
         f"claude-capture: **{'on' if doc.get('claude_capture') else 'off'}**.", ""]
    c = {}
    for p in doc["panes"]:
        c[p["class"]] = c.get(p["class"], 0) + 1
    L.append(f"**{doc['pane_count']} panes** ({doc.get('seen_this_run', '?')} seen this run, "
             f"{stale} stale) — " + ", ".join(f"{k} {v}" for k, v in sorted(c.items())))
    L.append("")

    claude = [p for p in doc["panes"] if p["class"].startswith("claude")]
    L.append(f"## Claude panes ({len(claude)})")
    L.append("")
    L.append("| Pane | Class | cwd | session id | bind | cc | last seen |")
    L.append("|------|-------|-----|------------|------|----|-----------|")
    for p in claude:
        cwd = (p["cwd"] or "").replace(home, "~")
        ls = p.get("last_seen", "?") + ("" if p.get("seen_this_run", True) else " (stale)")
        L.append(f"| `{p['key']}` | {p['class']} | {cwd or '—'} "
                 f"| {('`'+p['session_id']+'`') if p['session_id'] else '—'} "
                 f"| {p['bind'] or '—'} | {p.get('claude_capture', '—')} | {ls} |")
    L.append("")

    for wn in sorted(by_win):
        L.append(f"## window-{wn}  (`{by_win[wn][0]['win_id']}`)")
        L.append("")
        L.append("| Pane | Class | cwd / session | bind | history | close | last seen |")
        L.append("|------|-------|---------------|------|---------|-------|-----------|")
        for p in by_win[wn]:
            ls = p.get("last_seen", "?") + ("" if p.get("seen_this_run", True) else " (stale)")
            L.append(f"| `{p['key']}` | {p['class']} | {_loc(p, home)} "
                     f"| {p['bind'] or '—'} | {p.get('history_status', '—')} "
                     f"| {p.get('close_status', '—')} | {ls} |")
        L.append("")
    L.append("## Resume commands")
    L.append("")
    L.append("Uses each pane's current claude session, else its last-known session "
             "from the ledger (so panes that have since become shells still resume).")
    L.append("")
    for p in doc["panes"]:
        sid, cwd, bind, src = p.get("session_id"), p.get("cwd"), p.get("bind"), "current"
        if not sid and p.get("last_claude"):
            lc = p["last_claude"]
            sid, cwd, bind, src = lc.get("session_id"), lc.get("cwd"), lc.get("bind"), "ledger"
        if not sid:
            continue
        tags = (["inferred"] if str(bind).startswith("inferred") else []) \
            + (["last-known"] if src == "ledger" else [])
        tag = f" _({', '.join(tags)})_" if tags else ""
        cwds = (cwd or "").replace(home, "~")
        L.append(f"- `{p['key']}` ({bind}) — `cd {cwds or '?'} && claude --resume {sid}`{tag}")
    L.append("")
    with open(os.path.join(store, "report.md"), "w") as fh:
        fh.write("\n".join(L))

    # per-window
    for wn, ps in by_win.items():
        W = [f"# window-{wn}  (`{ps[0]['win_id']}`)", "",
             "| Pane | Class | cwd / session | artifacts |",
             "|------|-------|---------------|-----------|"]
        for p in ps:
            arts = []
            for kind, fld in (("scrollback", "scrollback_file"),
                              ("history", "history_file")):
                if p[fld]:
                    arts.append(f"{kind}: `{os.path.basename(p[fld])}`")
            W.append(f"| `{p['key']}` | {p['class']} | {_loc(p, home)} | {'<br>'.join(arts) or '—'} |")
        W.append("")
        wdir = os.path.join(store, f"window-{wn}")
        os.makedirs(wdir, exist_ok=True)
        with open(os.path.join(wdir, "report.md"), "w") as fh:
            fh.write("\n".join(W))


if __name__ == "__main__":
    main()
