# Athena terminal assistant. While an Athena assistant is running, this sends each command you
# run (never its output) to Athena, on this machine only. A command starting with a space is
# skipped. Remove it with: athena assist uninstall
function _athena_postexec --on-event fish_postexec
    set -l code $status
    set -q XDG_RUNTIME_DIR; or return
    set -l dir $XDG_RUNTIME_DIR/athena-assist
    test -e $dir/on; or return
    string match -q -- ' *' $argv[1]; and return
    printf '%s\x1f%s\x1f%s\x1f%s\x1e' $fish_pid $code $PWD $argv[1] >> $dir/commands 2>/dev/null
end
