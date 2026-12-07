# Athena terminal assistant. While an Athena assistant is running, this sends each command you
# run (never its output) to Athena, on this machine only. A command starting with a space is
# skipped. Remove it with: athena assist uninstall
case ":${HISTCONTROL:-}:" in
  *:ignorespace:*|*:ignoreboth:*) ;;
  *) HISTCONTROL="${HISTCONTROL:+$HISTCONTROL:}ignorespace" ;;
esac
_athena_last=""
_athena_prompt() {
  local code=$?
  local line number command dir="${XDG_RUNTIME_DIR:-}/athena-assist"
  line=$(HISTTIMEFORMAT='' builtin history 1 2>/dev/null)
  if [[ $line =~ ^[[:space:]]*([0-9]+)[*]?[[:space:]]+(.*)$ ]]; then
    number=${BASH_REMATCH[1]}
    command=${BASH_REMATCH[2]}
    # The first prompt only records where history starts, so old commands aren't sent.
    if [[ -n "$XDG_RUNTIME_DIR" && -n "$_athena_last" && "$number" != "$_athena_last" \
          && -e "$dir/on" ]]; then
      printf '%s\x1f%s\x1f%s\x1f%s\x1e' "$$" "$code" "$PWD" "$command" \
        >> "$dir/commands" 2>/dev/null
    fi
    _athena_last=$number
  fi
  return $code
}
case ";${PROMPT_COMMAND:-};" in
  *";_athena_prompt;"*) ;;
  *) PROMPT_COMMAND="_athena_prompt${PROMPT_COMMAND:+;$PROMPT_COMMAND}" ;;
esac
