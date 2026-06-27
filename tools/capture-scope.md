# Capture scope: scrollback + shell history (deferred)

Companion to `tools/capture_panes.py`. Per "no point capturing yet", neither
capture below is wired into the tool run — this scopes how each would work.

## Status

- **Scrollback keybind: added + verified live.**
  `~/.config/ghostty/config` now has
  `keybind = super+ctrl+shift+k=write_scrollback_file:copy,plain`
  (mirrors Ghostty's default `write_screen_file:copy` on `super+ctrl+shift+j`).
  Confirmed it produces a temp file (`history.txt`) distinct from the viewport
  `screen.txt`. Capture not yet wired into the tool.
- **Shell history: not implemented.** Scoped below; needs a destructive pass.

## Scrollback capture (read-only — ready to wire in)

Mechanism, per pane, identical pattern to the existing viewport read:
1. `focus` the pane by terminal UUID.
2. Trigger the keybind via System Events. Send by **key code** (`k` = 40,
   `{command, control, shift}`) after `activate`-ing Ghostty — char-based
   `keystroke` for punctuation/after-reload was unreliable; key code is robust.
3. `pbpaste` → temp file path → read = full scrollback, plain text.
4. Save to `panes/scrollback/window-N-tT-pP.txt`.

Caveats (unchanged from prior discussion):
- Bounded by `scrollback-limit` (default ~10 MB/pane).
- A claude pane's scrollback is TUI redraw frames, not a clean log; the real
  history is the `.jsonl` transcript (recovered via the session id).
- Scrollback is **not restorable** in any terminal — only re-displayable.
- Read-only: one extra keystroke + clipboard read per pane (clipboard is
  already saved/restored by the tool).

## Shell command history capture (DESTRUCTIVE — Phase 2 only)

bash readline history lives in process memory. The only way to extract a live
shell's history is to run a command **inside** that shell, which is why this
cannot live in the read-only sweep:

- Requires the shell to be at a prompt → **idle `shell` panes only**. A claude
  pane's bash is blocked behind claude; capturing it would require `^C`-exiting
  claude first, after which the bash history is just the launch command
  (`claude …`) — no value.
- It perturbs the pane: the injected command runs, emits output, and itself
  enters that shell's history.

Mechanism:
1. **Gate strictly.** Only panes classified `shell` with a confirmed prompt
   tail (`JC3:… jc$`). Never inject into `claude` / `other` / `unknown`.
2. **Inject by UUID, not focus.** Ghostty `input text "history -w <file>\n" to
   <term whose id is UUID>` targets the exact surface (no focus race, cleaner
   than System Events keystrokes). `history -w` writes the whole in-memory list.
3. **Confirm + read.** Wait for `<file>` to appear, read it, attach to the pane
   record. File: `panes/history/window-N-tT-pP.history`.
4. **Pollution.** The `history -w` line enters that shell's history
   (`HISTCONTROL` unset, so a leading space won't suppress it). Acceptable; note
   it in output.

Restore side (reconstruction): new shell runs `history -r <file>` (or points
`HISTFILE` at it) so up-arrow recall works.

Explicitly out of scope:
- `~/.bash_history` — shared across panes, last-writer-wins, written only on
  exit; not per-pane, not live.
- Reading readline memory externally — no fd/file exists until `history -w`.

## Placement

Scrollback capture can be a flag on the read-only tool. Shell-history capture
belongs in the gated Phase-2 pass (the same pass that does the `^C` exit), since
both are destructive/injecting and share the strict idle-`shell` gate.

## Status: implemented (destructive pass)

Both destructive steps now exist as a separate **pass 2** (pass 1 is capture-only,
so screen reads stay clean):

- `--claude-capture` — `^C`-exit each idle claude pane, scrape its `--resume` id
  (re-verifies idle live first; the working driver is never a target).
- `--close-pane` — close idle panes once their state is captured: a bare-prompt
  shell, or an idle claude pane (which is `^C`-exited first to get its resume id).
  Never closes a working/driver pane, a running program (`other`), or a busy shell.

Two capture-reliability lessons baked into the code:

- **Ghostty `confirm-close-surface` (default on)** pops a `Cancel`/`Close` sheet
  for any surface with a running process (a shell counts). `close_pane` clicks
  `Close` to confirm; `dismiss_close_sheets()` clears leftover popups at startup.
- **A modal sheet over a surface swallows the `write_screen_file` keystroke**, so
  the capture never fires and `pbpaste` returns the *previous* pane's path —
  producing identical stale captures. `capture_via_key` seeds the clipboard with
  a sentinel and treats "unchanged" as a failed read (→ `unknown` → the merge
  glitch-guard keeps the good prior record; nothing gets closed on a bad read).
