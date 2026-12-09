# Athena terminal assistant. While an Athena assistant is running, this sends each command you
# run (never its output) to Athena, on this machine only. If you've turned on tips, it also writes
# commands to a private file in memory. When this terminal closes, it adds your aliases and the names
# of your functions, so a tip is never about a name that means something else here. Athena reduces
# it all to shapes and deletes the files. A command starting with a space, or that looks like it
# holds a secret, isn't written. If you've turned on athena background, its warnings appear above your first prompt.
# Remove it with: athena assist uninstall
_athena_preexec() { _athena_cmd="$1"; }
_athena_warn() {
  [[ -z "$_athena_warned" ]] || return 0
  _athena_warned=1
  local file="${XDG_DATA_HOME:-$HOME/.local/share}/athena/background/next-warning"
  [[ -s "$file" && -z "$SSH_CONNECTION" && "$EUID" != 0 && "$TERM" != dumb && -t 1 ]] || return 0
  print -r -- "$(<"$file")"
  rm -f "$file"
}
_athena_precmd() {
  local code=$?
  _athena_warn
  local dir="${XDG_RUNTIME_DIR:-}/athena-assist"
  if [[ -n "$XDG_RUNTIME_DIR" && -n "$_athena_cmd" && "$_athena_cmd" != " "* \
        && -e "$dir/on" ]]; then
    printf '%s\x1f%s\x1f%s\x1f%s\x1e' "$$" "$code" "$PWD" "$_athena_cmd" \
      >> "$dir/commands" 2>/dev/null
  fi
  _athena_tips_record "$code"
  _athena_cmd=""
}
_athena_tips_on="${XDG_CONFIG_HOME:-$HOME/.config}/athena/tips-on"
_athena_tips_dir="${XDG_RUNTIME_DIR:-}/athena-tips"
_athena_tips_pause="${XDG_CONFIG_HOME:-$HOME/.config}/athena/tips-pause"
_athena_tips_count=0
_athena_tips_record() {
  [[ -n "$XDG_RUNTIME_DIR" && -e "$_athena_tips_on" && "${ATHENA_TIPS:-1}" != 0 ]] || return 0
  _athena_tips_show
  [[ -n "$_athena_cmd" && "$_athena_cmd" != " "* && "$_athena_cmd" != *$'\n'* ]] || return 0
  (( _athena_tips_count < 5000 )) || return 0
  _athena_tips_paused && return 0
  [[ "${(L)_athena_cmd}" == *(pass|token|secret|key|auth|://*@)* ]] && return 0
  [[ -d "$_athena_tips_dir" ]] || (umask 077; mkdir -p "$_athena_tips_dir") 2>/dev/null
  (( _athena_tips_count += 1 ))
  printf '%s\t%s\n' "$1" "$_athena_cmd" >> "$_athena_tips_dir/session-$$" 2>/dev/null
}
_athena_tips_paused() {
  [[ -e "$_athena_tips_pause" ]] || return 1
  local ends=""
  read -r ends < "$_athena_tips_pause" 2>/dev/null
  # Without a clock or a readable time, stay paused: recording less is the safe mistake.
  local now=${(%):-%D{%s}}
  [[ "$ends" =~ '^[0-9]+$' && "$now" =~ '^[0-9]+$' ]] || return 0
  (( now < ends ))
}
_athena_tips_show() {
  [[ -z "$_athena_tips_seen" ]] || return 0
  _athena_tips_seen=1
  [[ -z "$SSH_CONNECTION" && "$EUID" != 0 && "$TERM" != dumb && -z "$CI" && -t 1 ]] || return 0
  local tip="${XDG_DATA_HOME:-$HOME/.local/share}/athena/learn/next-tip"
  [[ -s "$tip" ]] || return 0
  print -r -- "$(<"$tip")"
  rm -f "$tip"
}
_athena_tips_exit() {
  [[ -n "$XDG_RUNTIME_DIR" && -e "$_athena_tips_on" && -e "$_athena_tips_dir/session-$$" ]] || return 0
  alias -L >| "$_athena_tips_dir/aliases-$$" 2>/dev/null
  print -rl -- ${(k)functions} >| "$_athena_tips_dir/functions-$$" 2>/dev/null
  setsid -f athena tips session-end "$$" </dev/null >/dev/null 2>&1
}
autoload -Uz add-zsh-hook
setopt extended_glob 2>/dev/null
add-zsh-hook preexec _athena_preexec
add-zsh-hook precmd _athena_precmd
add-zsh-hook zshexit _athena_tips_exit
