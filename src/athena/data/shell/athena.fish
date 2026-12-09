# Athena terminal assistant. While an Athena assistant is running, this sends each command you
# run (never its output) to Athena, on this machine only. If you've turned on tips, it also writes
# commands to a private file in memory. When this terminal closes, it adds your aliases and the names
# of your functions, so a tip is never about a name that means something else here. Athena reduces
# it all to shapes and deletes the files. A command starting with a space, or that looks like it
# holds a secret, isn't written. If you've turned on athena background, its warnings appear above your first prompt.
# Remove it with: athena assist uninstall
function _athena_postexec --on-event fish_postexec
    set -l code $status
    set -q XDG_RUNTIME_DIR; or return
    string match -q -- ' *' $argv[1]; and return
    set -l dir $XDG_RUNTIME_DIR/athena-assist
    if test -e $dir/on
        printf '%s\x1f%s\x1f%s\x1f%s\x1e' $fish_pid $code $PWD $argv[1] >> $dir/commands 2>/dev/null
    end
    _athena_tips_enabled; or return
    _athena_tips_show
    string match -qir 'pass|token|secret|key|auth|://.*@' -- $argv[1]; and return
    test (count (string split \n -- $argv[1])) -eq 1; or return
    set -q _athena_tips_count; or set -g _athena_tips_count 0
    set -g _athena_tips_count (math $_athena_tips_count + 1)
    test $_athena_tips_count -le 5000; or return
    # fish has no clock of its own, so a pause lasts until Athena sees that it ended.
    _athena_tips_paused; and return
    set -l tips $XDG_RUNTIME_DIR/athena-tips
    if not test -d $tips
        mkdir -m 700 -p $tips 2>/dev/null
    end
    printf '%s\t%s\n' $code $argv[1] >> $tips/session-$fish_pid 2>/dev/null
end
function _athena_tips_enabled
    set -q ATHENA_TIPS; and test "$ATHENA_TIPS" = 0; and return 1
    set -l config $HOME/.config
    set -q XDG_CONFIG_HOME; and set config $XDG_CONFIG_HOME
    test -e $config/athena/tips-on
end
function _athena_tips_paused
    set -l config $HOME/.config
    set -q XDG_CONFIG_HOME; and set config $XDG_CONFIG_HOME
    test -e $config/athena/tips-pause
end
function _athena_tips_show
    set -q _athena_tips_seen; and return
    set -g _athena_tips_seen 1
    set -q SSH_CONNECTION; and return
    set -q CI; and return
    test "$TERM" = dumb; and return
    isatty stdout; or return
    set -l data $HOME/.local/share
    set -q XDG_DATA_HOME; and set data $XDG_DATA_HOME
    set -l tip $data/athena/learn/next-tip
    test -s $tip; or return
    cat $tip
    rm -f $tip
end
function _athena_tips_exit --on-event fish_exit
    set -q XDG_RUNTIME_DIR; or return
    _athena_tips_enabled; or return
    set -l tips $XDG_RUNTIME_DIR/athena-tips
    test -e $tips/session-$fish_pid; or return
    alias > $tips/aliases-$fish_pid 2>/dev/null
    functions -n > $tips/functions-$fish_pid 2>/dev/null
    setsid -f athena tips session-end $fish_pid </dev/null >/dev/null 2>&1
end
function _athena_warn --on-event fish_prompt
    functions -e _athena_warn
    set -q SSH_CONNECTION; and return
    test "$TERM" = dumb; and return
    isatty stdout; or return
    set -l data $HOME/.local/share
    set -q XDG_DATA_HOME; and set data $XDG_DATA_HOME
    set -l file $data/athena/background/next-warning
    test -s $file; or return
    cat $file
    rm -f $file
end
