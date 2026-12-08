# shellcheck shell=bash
# The installer's screen (sourced by get.sh and install.sh): a title bar, one line per finished step with its
# time, and a moving progress bar for the step that is running. The details of every command go to a log file
# (/var/log/wsa/install-*.log); the screen shows them only when something goes wrong.
# Not a terminal (the web interface's Update now, CI, a pipe): plain step lines, and the full output as before.
#
# get.sh starts the screen and hands it on to install.sh in WSA_UI_* variables, so the two read as one.

UI_TTY=0
[ -t 1 ] && [ "${TERM:-dumb}" != dumb ] && UI_TTY=1
[ "${WSA_UI_PLAIN:-0}" = 1 ] && UI_TTY=0
if [ $UI_TTY = 1 ]; then
  C_RESET=$'\e[0m'; C_BOLD=$'\e[1m'; C_DIM=$'\e[2m'
  C_GREEN=$'\e[32m'; C_YELLOW=$'\e[33m'; C_RED=$'\e[31m'; C_CYAN=$'\e[36m'; C_WHITE=$'\e[97m'
  BG_TITLE=$'\e[44m'; BG_OK=$'\e[42m'; BG_WARN=$'\e[41m'
else
  C_RESET=''; C_BOLD=''; C_DIM=''; C_GREEN=''; C_YELLOW=''; C_RED=''; C_CYAN=''; C_WHITE=''
  BG_TITLE=''; BG_OK=''; BG_WARN=''
fi
# Block characters on a UTF-8 terminal (the Linux console's font has them too); a braille spinner where the
# font is likely to have it (not the Linux console). Status marks in plain letters: every font has them.
UI_UTF8=0
case "${LC_ALL:-${LC_CTYPE:-${LANG:-}}}" in *[Uu][Tt][Ff]-8*|*[Uu][Tt][Ff]8*) UI_UTF8=1 ;; esac
UI_TICK='[ OK ]'; UI_WARNSIGN='[ !! ]'; UI_CROSS='[FAIL]'; UI_SKIP='[ -- ]'
UI_SPIN=('|' '/' '-' '\')
UI_FULL='#'; UI_EMPTY='.'
if [ $UI_UTF8 = 1 ]; then
  UI_FULL=$'\xe2\x96\x88'; UI_EMPTY=$'\xe2\x96\x91'
  [ "${TERM:-}" = linux ] || UI_SPIN=(⠋ ⠙ ⠹ ⠸ ⠼ ⠴ ⠦ ⠧ ⠇ ⠏)
fi

ui_cols() {
  local c
  c=$(stty size 2>/dev/null </dev/tty | cut -d' ' -f2)
  [ "${c:-0}" -ge 40 ] 2>/dev/null && echo "$c" || echo 80
}
ui_repeat() { local i out=''; for ((i = 0; i < $2; i++)); do out+="$1"; done; printf '%s' "$out"; }
ui_mmss() { printf '%d:%02d' $(($1 / 60)) $(($1 % 60)); }
# the screen: fd 3 once ui_start has run (stdout before that)
ui_out() { if { true >&3; } 2>/dev/null; then cat >&3; else cat; fi; }

# a full-width coloured bar with text
ui_bar() { # background text
  local cols pad
  cols=$(ui_cols)
  pad=$((cols - ${#2}))
  [ $pad -lt 0 ] && pad=0
  printf '%s%s%s%*s%s\n' "$1" "$C_BOLD$C_WHITE" "$2" "$pad" '' "$C_RESET" | ui_out
}
ui_banner() { # subtitle
  [ $UI_TTY = 1 ] && printf '\e[H\e[2J' | ui_out
  echo | ui_out
  ui_bar "$BG_TITLE" "  Cairnstone Web Filter  -  Installer"
  [ -z "$1" ] || printf '%s  %s%s\n' "$C_DIM" "$1" "$C_RESET" | ui_out
  echo | ui_out
}
ui_ok() { printf '  %s%s%s %s\n' "$C_GREEN" "$UI_TICK" "$C_RESET" "$1" | ui_out; }
ui_warn() { printf '  %s%s %s%s\n' "$C_YELLOW" "$UI_WARNSIGN" "$1" "$C_RESET" | ui_out; }
ui_err() { printf '  %s%s %s%s\n' "$C_RED$C_BOLD" "$UI_CROSS" "$1" "$C_RESET" | ui_out; }
ui_note() { printf '%s%s%s\n' "$C_DIM" "$1" "$C_RESET" | ui_out; }

# ui_start [steps already done elsewhere]: from here on the commands' output goes to the log; the screen is fd 3.
# Steps: one per `ui_step "` line in the files named in UI_FILES.
UI_STEP=${WSA_UI_STEP:-0}
UI_TOTAL=${WSA_UI_TOTAL:-0}
UI_START=${WSA_UI_START:-$(date +%s)}
UI_LOG=${WSA_UI_LOG:-}
UI_TITLE=""
UI_STEP_START=0
UI_LOGPOS=0
UI_TICKER=""
UI_TEE=""
UI_INSTALLING=""
UI_TICKFILE=""
UI_MAINPID=$$
ui_start() {
  if [ -z "$UI_LOG" ]; then
    install -d -m 750 /var/log/wsa
    UI_LOG=/var/log/wsa/install-$(date +%Y%m%d-%H%M%S).log
    # keep the last ten
    # shellcheck disable=SC2012
    ls -1t /var/log/wsa/install-*.log 2>/dev/null | tail -n +10 | xargs -r rm -f || true
  fi
  ( umask 077; touch "$UI_LOG" )
  UI_LOGPOS=$(stat -c %s "$UI_LOG" 2>/dev/null || echo 0)
  if [ -n "${WSA_UI_LOG:-}" ] && { true >&3; } 2>/dev/null; then
    :  # handed on by get.sh: the screen (fd 3) and the log are set up already
  elif [ $UI_TTY = 1 ]; then
    exec 3>&1 >> "$UI_LOG" 2>&1
  else
    # not a terminal: everything stays on the screen (journal, CI), in order, and goes into the log as well
    exec 4>&1 > >(tee -a "$UI_LOG") 2>&1 3>&1
    UI_TEE=$!
  fi
  UI_TICKFILE=$(mktemp /tmp/wsa-install-step.XXXXXX)
  UI_INSTALLING=1
  trap ui_exit EXIT
}

ui_draw() { # spinner-frame
  local cols width pct filled elapsed total room title times
  cols=$(ui_cols)
  width=$((cols / 4)); [ $width -lt 10 ] && width=10; [ $width -gt 30 ] && width=30
  pct=$(((UI_STEP - 1) * 100 / UI_TOTAL)); [ $pct -gt 99 ] && pct=99
  filled=$((pct * width / 100))
  elapsed=$(($(date +%s) - UI_STEP_START))
  total=$(($(date +%s) - UI_START))
  times="$(ui_mmss $elapsed)  (total $(ui_mmss $total))"
  room=$((cols - width - 16 - ${#UI_STEP} - ${#UI_TOTAL} - ${#times} - 4))
  title=$UI_TITLE
  [ ${#title} -gt $room ] && title="${title:0:$((room - 3))}..."
  printf '\r\e[K %s%s%s%s%s %3d%%  %d/%d  %s%s%s %-*s %s%s%s' \
    "$C_GREEN" "$(ui_repeat "$UI_FULL" $filled)" "$C_DIM" "$(ui_repeat "$UI_EMPTY" $((width - filled)))" "$C_RESET" \
    "$pct" "$UI_STEP" "$UI_TOTAL" "$C_CYAN" "$1" "$C_RESET" "$room" "$title" "$C_DIM" "$times" "$C_RESET" >&3
}
ui_ticker_stop() {
  [ -n "$UI_TICKER" ] || return 0
  echo 0 2>/dev/null > "$UI_TICKFILE" || true
  kill "$UI_TICKER" 2>/dev/null || true
  local _
  for _ in 1 2 3 4 5 6 7 8 9 10; do kill -0 "$UI_TICKER" 2>/dev/null || break; sleep 0.05; done
  kill -9 "$UI_TICKER" 2>/dev/null || true
  UI_TICKER=""
  return 0
}
# what the step logged as a warning, an error or a failed download (shown under its line)
UI_FOUND=""
ui_found() {
  local size
  UI_FOUND=""
  [ -n "$UI_LOG" ] && [ -f "$UI_LOG" ] || return 0
  size=$(stat -c %s "$UI_LOG" 2>/dev/null || echo 0)
  [ "$size" -gt "$UI_LOGPOS" ] || return 0
  UI_FOUND=$(tail -c +$((UI_LOGPOS + 1)) "$UI_LOG" | head -c "$((size - UI_LOGPOS))" | sed 's/\x1b\[[0-9;]*m//g' \
    | grep -E '^(Warning|WARNING|Error|E): ' | head -5) || true
  UI_LOGPOS=$size
}
ui_end_step() { # [mark: ok, skip or fail] [note]
  ui_ticker_stop
  [ -n "$UI_TITLE" ] || return 0
  local took=$(($(date +%s) - UI_STEP_START)) found mark color w
  ui_found
  found=$UI_FOUND
  case "${1:-ok}" in
    skip) mark=$UI_SKIP; color=$C_DIM ;;
    fail) mark=$UI_CROSS; color=$C_RED$C_BOLD ;;
    *) if [ -n "$found" ]; then mark=$UI_WARNSIGN; color=$C_YELLOW; else mark=$UI_TICK; color=$C_GREEN; fi ;;
  esac
  [ $UI_TTY = 1 ] && printf '\r\e[K' >&3
  printf '  %s%s%s %s%s %s(%s)%s\n' "$color" "$mark" "$C_RESET" "$UI_TITLE" "${2:+  ${C_DIM}$2$C_RESET}" \
    "$C_DIM" "$(ui_mmss $took)" "$C_RESET" >&3
  if [ -n "$found" ] && [ $UI_TTY = 1 ]; then
    while IFS= read -r w; do
      printf '         %s%s%s\n' "$C_YELLOW" "${w:0:$(($(ui_cols) - 12))}" "$C_RESET" >&3
    done <<< "$found"
  fi
  UI_TITLE=""
}
# ui_step "Title": ends the step before it and starts this one
ui_step() {
  ui_end_step
  UI_STEP=$((UI_STEP + 1))
  [ $UI_STEP -gt $UI_TOTAL ] && UI_TOTAL=$UI_STEP
  UI_TITLE=$1
  UI_STEP_START=$(date +%s)
  printf '\n-- [%d/%d] %s\n' "$UI_STEP" "$UI_TOTAL" "$1"   # in the log (and, not on a terminal, the screen)
  if [ $UI_TTY = 1 ]; then
    echo "$UI_STEP" > "$UI_TICKFILE"
    (
      trap 'exit 0' TERM
      i=0
      while [ "$(cat "$UI_TICKFILE" 2>/dev/null)" = "$UI_STEP" ] && kill -0 "$UI_MAINPID" 2>/dev/null; do
        ui_draw "${UI_SPIN[$((i % ${#UI_SPIN[@]}))]}"
        i=$((i + 1))
        sleep 0.15
      done
    ) &
    UI_TICKER=$!
  fi
}
# the rest of this step does not apply (a fresh install has no previous version to keep, ...)
ui_skip() { ui_end_step skip "$1"; }
# hand the screen on to install.sh (get.sh)
ui_handoff() {
  ui_end_step
  ui_ticker_stop
  export WSA_UI_STEP=$UI_STEP WSA_UI_TOTAL=$UI_TOTAL WSA_UI_START=$UI_START WSA_UI_LOG=$UI_LOG
  UI_INSTALLING=""
}
ui_done() {
  ui_end_step
  local width total
  width=$(($(ui_cols) / 4)); [ $width -lt 10 ] && width=10; [ $width -gt 30 ] && width=30
  total=$(($(date +%s) - UI_START))
  printf '\n %s%s%s 100%%  %sall %d steps done in %s%s\n' "$C_GREEN" "$(ui_repeat "$UI_FULL" $width)" "$C_RESET" \
    "$C_BOLD" "$UI_STEP" "$(ui_mmss $total)" "$C_RESET" >&3
  UI_INSTALLING=""
}
# an installation that stops early says so on the screen, with the end of its log
ui_exit() {
  local rc=$? title=$UI_TITLE
  ui_ticker_stop
  [ -z "$UI_TICKFILE" ] || rm -f "$UI_TICKFILE"
  if [ -n "$UI_INSTALLING" ] && [ $rc != 0 ]; then
    [ -z "$title" ] || ui_end_step fail
    if [ $UI_TTY = 1 ]; then
      printf '\n' >&3
      ui_bar "$BG_WARN" "  Stopped${title:+ at: $title}"
      printf '\n%s' "$C_DIM" >&3
      { tail -n 15 "$UI_LOG" | grep -v '^-- \[' | sed 's/\x1b\[[0-9;]*m//g' | sed 's/^/  /' >&3; } || true
      printf '%s\n' "$C_RESET" >&3
    fi
    printf '  The whole log: %s\n\n' "$UI_LOG" >&3
  fi
  # (not a terminal: let tee write the last lines before the shell prompt comes back)
  if [ -n "$UI_TEE" ]; then exec >&4 2>&4 3>&4; wait "$UI_TEE" 2>/dev/null || true; fi
  return $rc
}

# The summary at the end: a green bar and label/value lines
ui_summary_bar() { echo | ui_out; ui_bar "$BG_OK" "  $1"; echo | ui_out; }
ui_kv() { printf '  %s%-20s%s %s\n' "$C_DIM" "$1" "$C_RESET" "$2" | ui_out; }
ui_cmd() { printf '  %-20s %s%s%s\n' '' "$C_CYAN" "$1" "$C_RESET" | ui_out; }
