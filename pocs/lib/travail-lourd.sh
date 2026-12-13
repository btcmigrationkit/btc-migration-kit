# Shared heavy-job lock of this machine (a cargo build or test, WebAssembly build, node, smoke test
# or Chrome for Testing, shared with the other sessions). Several jobs may run at once: the lock has
# slots.
#
#   source travail-lourd.sh; heavy_lock "what runs"
#
# How many slots: TRAVAIL_LOURD_SLOTS, else the number written in the file beside the lock
# (.travail-lourd.slots), else 3. Slot 1 is the directory the single lock always was, so a job that
# sourced the one-slot version still counts; slot k is the same name with .k before .d.
#
# Takes a free slot (a directory: mkdir is atomic), waits 30 s between tries (TRAVAIL_LOURD_WAIT),
# and releases it on exit, even on failure, but only if it is still this job's (`qui` names this
# process). A caller that already holds a slot exports TRAVAIL_LOURD_HELD=1 and nothing is taken or
# released here. A slot is never broken: if the first is older than 3 hours, say so and keep waiting.
TRAVAIL_LOURD_LOCK="${TRAVAIL_LOURD_LOCK:-/Users/moon/work/remix/.travail-lourd.lock.d}"

# The number of slots, read at each try so that it can change while jobs wait.
heavy_slots() {
  local n="${TRAVAIL_LOURD_SLOTS:-}"
  if [ -z "$n" ]; then
    n="$(cat "${TRAVAIL_LOURD_LOCK%.lock.d}.slots" 2>/dev/null)"
  fi
  case "$n" in
    '' | *[!0-9]* | 0) n=3 ;;
  esac
  echo "$n"
}

# The directory of slot $1.
heavy_slot_dir() {
  if [ "$1" = 1 ]; then
    echo "$TRAVAIL_LOURD_LOCK"
  else
    echo "${TRAVAIL_LOURD_LOCK%.d}.$1.d"
  fi
}

heavy_lock() {
  # zsh runs an EXIT trap set in a function when the function returns: the lock would be released at
  # once and the job would run without it (09/12, 16:34). sh and bash keep the trap until the shell
  # exits.
  if [ -n "${ZSH_VERSION:-}" ]; then
    echo "travail-lourd.sh: run this script with sh or bash, not zsh" >&2
    exit 2
  fi
  if [ "${TRAVAIL_LOURD_HELD:-}" = 1 ]; then
    return 0
  fi
  local what="${1:-heavy job}" warned=0 k dir
  TRAVAIL_LOURD_DIR=""
  while [ -z "$TRAVAIL_LOURD_DIR" ]; do
    k=1
    while [ "$k" -le "$(heavy_slots)" ]; do
      dir="$(heavy_slot_dir "$k")"
      if mkdir "$dir" 2>/dev/null; then
        TRAVAIL_LOURD_DIR="$dir"
        break
      fi
      k=$((k + 1))
    done
    if [ -z "$TRAVAIL_LOURD_DIR" ]; then
      if [ "$warned" = 0 ] && [ -n "$(find "$TRAVAIL_LOURD_LOCK" -maxdepth 0 -mmin +180 2>/dev/null)" ]; then
        echo "heavy lock: held for more than 3 hours by: $(cat "$TRAVAIL_LOURD_LOCK/qui" 2>/dev/null); not broken, waiting" >&2
        warned=1
      fi
      sleep "${TRAVAIL_LOURD_WAIT:-30}"
    fi
  done
  TRAVAIL_LOURD_MINE="agent kit: $what, $(date '+%d/%m %H:%M') [pid $$]"
  echo "$TRAVAIL_LOURD_MINE" > "$TRAVAIL_LOURD_DIR/qui"
  export TRAVAIL_LOURD_HELD=1
  trap 'heavy_unlock' EXIT
  trap 'exit 130' INT TERM
}

# Releases the slot only if it is still this job's: a slot removed by another session and taken
# again by someone else is never removed here.
heavy_unlock() {
  if heavy_still_mine; then
    rm -rf "$TRAVAIL_LOURD_DIR"
  fi
}

# Whether this job still holds its slot (another session may have removed it meanwhile).
heavy_still_mine() {
  [ -n "${TRAVAIL_LOURD_MINE:-}" ] && [ -n "${TRAVAIL_LOURD_DIR:-}" ] && [ "$(cat "$TRAVAIL_LOURD_DIR/qui" 2>/dev/null)" = "$TRAVAIL_LOURD_MINE" ]
}
