#!/bin/bash
# Only a guard against mistakes: see the note at the top of Athena's containers.py.
real=@REAL@
me=${0##*/}
no_value=" -d --detach -i --interactive -t --tty --rm --init --read-only -q --quiet --replace "
no_value+=" --no-healthcheck --rmi --sig-proxy --oom-kill-disable --no-hosts --help -h "

refuse() {
  printf '%s: %s\n' "$me" "$1" >&2
  exit 125
}

bind_source() {
  local source=$1 full
  case $source in
    /*|./*|../*|.|..|*/*) ;;
    *) printf '%s' "$source"; return ;;
  esac
  full=$(realpath -m -- "$source") || exit 125
  case $full in
    /lab) printf '%s' "$ATHENA_LAB_REAL" ;;
    /lab/*) printf '%s' "$ATHENA_LAB_REAL${full#/lab}" ;;
    *) refuse "Only folders inside this level can be mounted, and '$source' isn't one." ;;
  esac
}

# A refusal inside $(...) only ends that subshell, so each caller has to stop on it too.
fix_volume() {
  local source
  case $1 in
    *:*)
      source=$(bind_source "${1%%:*}") || exit 125
      printf '%s:%s' "$source" "${1#*:}"
      ;;
    *) printf '%s' "$1" ;;
  esac
}

fix_mount() {
  local item result="" kind=volume source
  local -a items
  IFS=, read -ra items <<<"$1"
  for item in "${items[@]}"; do
    case $item in
      type=*) kind=${item#type=} ;;
    esac
  done
  for item in "${items[@]}"; do
    case $item in
      source=*|src=*)
        if [ "$kind" = bind ]; then
          source=$(bind_source "${item#*=}") || exit 125
          item="source=$source"
        fi
        ;;
    esac
    result+="${result:+,}$item"
  done
  printf '%s' "$result"
}

check_network() {
  case $1 in
    host|pasta*|slirp4netns*|bridge|podman|ns:*|private)
      refuse "This lab only allows networks you made with '$me network create', or none." ;;
  esac
}

check_publish() {
  case $1 in
    127.0.0.1:*) ;;
    *) refuse "Publish on this machine only, like -p 127.0.0.1:8080:80. On its own, -p 8080:80 would open the port to your whole network." ;;
  esac
}

check_shared() {
  [ "$2" = host ] && refuse "This lab doesn't let a container share $1 with your own system."
}

scan() {
  out=()
  local arg value
  while (($#)); do
    arg=$1
    case $arg in
      --) out+=("$@"); return ;;
      -v|--volume) value=$(fix_volume "$2") || exit 125; out+=(-v "$value"); shift 2; continue ;;
      --volume=*) value=$(fix_volume "${arg#*=}") || exit 125; out+=(-v "$value"); shift; continue ;;
      --mount) value=$(fix_mount "$2") || exit 125; out+=(--mount "$value"); shift 2; continue ;;
      --mount=*) value=$(fix_mount "${arg#*=}") || exit 125; out+=(--mount "$value"); shift; continue ;;
      -p|--publish) check_publish "$2"; out+=("$1" "$2"); shift 2; continue ;;
      --publish=*) check_publish "${arg#*=}"; out+=("$arg"); shift; continue ;;
      -P|--publish-all|--publish-all=*) refuse "Publish one port at a time here, like -p 127.0.0.1:8080:80." ;;
      --network|--net) check_network "$2"; out+=("$1" "$2"); shift 2; continue ;;
      --network=*|--net=*) check_network "${arg#*=}"; out+=("$arg"); shift; continue ;;
      --pid|--ipc|--uts|--userns|--cgroupns) check_shared "${arg#--}" "$2"; out+=("$1" "$2"); shift 2; continue ;;
      --pid=*|--ipc=*|--uts=*|--userns=*|--cgroupns=*)
        value=${arg%%=*}; check_shared "${value#--}" "${arg#*=}"; out+=("$arg"); shift; continue ;;
      --privileged|--privileged=*|--device|--device=*|--rootfs|--security-opt|--security-opt=*|--cgroup-parent|--cgroup-parent=*|--env-host)
        refuse "This lab doesn't allow ${arg%%=*}, because it reaches past the container." ;;
      --*=*) out+=("$arg"); shift; continue ;;
      -*)
        if [[ $no_value == *" $arg "* || $arg =~ ^-[ditq]+$ ]]; then
          out+=("$arg"); shift; continue
        fi
        out+=("$arg")
        shift
        if (($#)); then out+=("$1"); shift; fi
        continue
        ;;
      *) out+=("$@"); return ;;
    esac
  done
}

scan_build() {
  local arg network=
  out=()
  while (($#)); do
    arg=$1
    case $arg in
      --network|--net) check_network "$2"; network=1; out+=("$1" "$2"); shift 2; continue ;;
      --network=*|--net=*) check_network "${arg#*=}"; network=1 ;;
      -v|--volume|--volume=*) refuse "This lab doesn't allow mounting folders during a build." ;;
    esac
    out+=("$arg")
    shift
  done
  [ -n "$network" ] || out=(--network=none "${out[@]}")
}

no_internet="This lab has no internet, so only images already here can be used. '$me images' lists them."
case ${1:-} in
  ""|-h|--help|--version|-v) exec "$real" --remote "$@" ;;
  -*) refuse "Put options after the command, like: $me ps -a" ;;
  run|create) sub=$1; shift; scan "$@"; exec "$real" --remote "$sub" "${out[@]}" ;;
  build) shift; scan_build "$@"; exec "$real" --remote build "${out[@]}" ;;
  container)
    case ${2:-} in
      run|create) sub=$2; shift 2; scan "$@"; exec "$real" --remote container "$sub" "${out[@]}" ;;
    esac
    ;;
  image)
    case ${2:-} in
      build) shift 2; scan_build "$@"; exec "$real" --remote image build "${out[@]}" ;;
      pull|push) refuse "$no_internet" ;;
    esac
    ;;
  network)
    if [ "${2:-}" = create ]; then shift 2; exec "$real" --remote network create --internal "$@"; fi
    ;;
  volume)
    if [ "${2:-}" = create ]; then
      for arg in "$@"; do
        case $arg in
          -o|--opt|--opt=*|-o?*|-d|--driver|--driver=*)
            refuse "This lab only makes plain named volumes." ;;
        esac
      done
    fi
    ;;
  pull|push|login|logout|search) refuse "$no_internet" ;;
  compose|buildx|context|machine|kube|play|generate|unshare|farm|quadlet)
    refuse "This lab doesn't have '$1'." ;;
  system)
    case ${2:-} in
      df|prune|info|events|"") ;;
      *) refuse "This lab only has '$me system df', 'prune', 'info' and 'events'." ;;
    esac
    ;;
esac
exec "$real" --remote "$@"
