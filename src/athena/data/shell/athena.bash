# Athena terminal assistant. While an Athena assistant is running, this sends each command you
# run (never its output) to Athena, on this machine only. If you've turned on tips, it also writes
# commands to a private file in memory. When this terminal closes, it adds your aliases and the names
# of your functions, so a tip is never about a name that means something else here. Athena reduces
# it all to shapes and deletes the files. A command starting with a space, or that looks like it
# holds a secret, isn't written. If you've turned on athena background, its warnings appear above your first prompt.
# Remove it with: athena assist uninstall
case ":${HISTCONTROL:-}:" in
  *:ignorespace:*|*:ignoreboth:*) ;;
  *) HISTCONTROL="${HISTCONTROL:+$HISTCONTROL:}ignorespace" ;;
esac
_athena_last=""
_athena_tips_on="${XDG_CONFIG_HOME:-$HOME/.config}/athena/tips-on"
_athena_tips_dir="${XDG_RUNTIME_DIR:-}/athena-tips"
_athena_tips_pause="${XDG_CONFIG_HOME:-$HOME/.config}/athena/tips-pause"
_athena_tips_count=0
_athena_warn() {
  [[ -z "$_athena_warned" ]] || return 0
  _athena_warned=1
  local file="${XDG_DATA_HOME:-$HOME/.local/share}/athena/background/next-warning"
  [[ -s "$file" && -z "$SSH_CONNECTION" && "$EUID" != 0 && "$TERM" != dumb && -t 1 ]] || return 0
  printf '%s\n' "$(<"$file")"
  rm -f "$file"
}
_athena_prompt() {
  local code=$?
  _athena_warn
  local line number command dir="${XDG_RUNTIME_DIR:-}/athena-assist"
  local tips=""
  [[ -n "$XDG_RUNTIME_DIR" && -e "$_athena_tips_on" && "${ATHENA_TIPS:-1}" != 0 ]] && tips=1
  # Checked first, so a prompt starts no process at all when neither is in use.
  if [[ -z "$XDG_RUNTIME_DIR" || ( ! -e "$dir/on" && -z "$tips" ) ]]; then
    _athena_last=""
    return $code
  fi
  [[ -n "$tips" ]] && _athena_tips_show
  line=$(HISTTIMEFORMAT='' builtin history 1 2>/dev/null)
  if [[ $line =~ ^[[:space:]]*([0-9]+)[*]?[[:space:]]+(.*)$ ]]; then
    number=${BASH_REMATCH[1]}
    command=${BASH_REMATCH[2]}
    # The first prompt only records where history starts, so old commands aren't sent.
    if [[ -n "$_athena_last" && "$number" != "$_athena_last" ]]; then
      if [[ -e "$dir/on" ]]; then
        printf '%s\x1f%s\x1f%s\x1f%s\x1e' "$$" "$code" "$PWD" "$command" \
          >> "$dir/commands" 2>/dev/null
      fi
      [[ -n "$tips" ]] && _athena_tips_record "$code" "$command"
    fi
    _athena_last=$number
  fi
  return $code
}
_athena_tips_record() {
  (( _athena_tips_count < 5000 )) || return 0
  _athena_tips_paused && return 0
  [[ "${2,,}" =~ pass|token|secret|key|auth|://.*@ || "$2" == *$'\n'* ]] && return 0
  [[ -d "$_athena_tips_dir" ]] || (umask 077; mkdir -p "$_athena_tips_dir") 2>/dev/null
  (( _athena_tips_count += 1 ))
  printf '%s\t%s\n' "$1" "$2" >> "$_athena_tips_dir/session-$$" 2>/dev/null
}
_athena_tips_paused() {
  [[ -e "$_athena_tips_pause" ]] || return 1
  local ends=""
  read -r ends < "$_athena_tips_pause" 2>/dev/null
  # Without a clock or a readable time, stay paused: recording less is the safe mistake.
  [[ "$ends" =~ ^[0-9]+$ && -n "${EPOCHSECONDS:-}" ]] || return 0
  (( EPOCHSECONDS < ends ))
}
_athena_tips_show() {
  [[ -z "$_athena_tips_seen" ]] || return 0
  _athena_tips_seen=1
  [[ -z "$SSH_CONNECTION" && "$EUID" != 0 && "$TERM" != dumb && -z "$CI" && -t 1 ]] || return 0
  local tip="${XDG_DATA_HOME:-$HOME/.local/share}/athena/learn/next-tip"
  [[ -s "$tip" ]] || return 0
  printf '%s\n' "$(<"$tip")"
  rm -f "$tip"
}
_athena_tips_exit() {
  [[ -n "$XDG_RUNTIME_DIR" && -e "$_athena_tips_on" && -e "$_athena_tips_dir/session-$$" ]] || return 0
  alias >| "$_athena_tips_dir/aliases-$$" 2>/dev/null
  declare -F >| "$_athena_tips_dir/functions-$$" 2>/dev/null
  setsid -f athena tips session-end "$$" </dev/null >/dev/null 2>&1
}
# Your own EXIT trap wins. Athena then learns from this terminal after the next one closes.
if [[ -z "$(trap -p EXIT)" ]]; then
  trap _athena_tips_exit EXIT
fi
case ";${PROMPT_COMMAND:-};" in
  *";_athena_prompt;"*) ;;
  *) PROMPT_COMMAND="_athena_prompt${PROMPT_COMMAND:+;$PROMPT_COMMAND}" ;;
esac
