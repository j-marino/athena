# Athena terminal assistant. While an Athena assistant is running, this sends each command you
# run (never its output) to Athena, on this machine only. A command starting with a space is
# skipped. Remove it with: athena assist uninstall
_athena_preexec() { _athena_cmd="$1"; }
_athena_precmd() {
  local code=$?
  local dir="${XDG_RUNTIME_DIR:-}/athena-assist"
  if [[ -n "$XDG_RUNTIME_DIR" && -n "$_athena_cmd" && "$_athena_cmd" != " "* \
        && -e "$dir/on" ]]; then
    printf '%s\x1f%s\x1f%s\x1f%s\x1e' "$$" "$code" "$PWD" "$_athena_cmd" \
      >> "$dir/commands" 2>/dev/null
  fi
  _athena_cmd=""
}
autoload -Uz add-zsh-hook
add-zsh-hook preexec _athena_preexec
add-zsh-hook precmd _athena_precmd
