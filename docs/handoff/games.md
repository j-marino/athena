# Handoff: games review, Docker and Kubernetes

Written on 2026-12-09, when the owner asked for this work to stop early. **It isn't finished.** The Docker and Kubernetes engines work, but each has only one level. The review covered about half of the subjects.

## What I was doing

Three things: reviewing every existing level against current sources and fixing what was wrong, adding levels where there were gaps, and building Docker and Kubernetes (plan sections 7.3.3, 7.3.4, 7.4, phases G4 and G5).

## Level counts

| Subject | Before | After | State |
|---|---|---|---|
| git | 30 | 40 | Reviewed and fixed |
| ssh | 6 | 11 | Reviewed and fixed |
| sql | 9 | 16 | Reviewed and fixed, no checkpoint yet |
| linux | 13 | 13 | **Not changed.** Findings below |
| regex | 8 | 8 | **Not changed.** Findings below |
| bash | 8 | 8 | **Not changed.** Findings below |
| networking | 8 | 8 | **Not changed.** Findings below |
| security | 5 | 5 | **Not changed.** Findings below |
| systemd | 6 | 6 | **Not changed.** Findings below |
| docker | 0 | 1 | Engine done, levels not written |
| kubernetes | 0 | 1 | Engine done, levels not written |
| **Total** | **93** | **117** | |

No level ID was renamed. Every ID in `practice.json` still exists.

## What's finished

**Engine**

- Levels can have `[explain].links`, a top-level `wrong_answer`, a `checkpoint = true` flag, and the `answer.matches` check.
- The blocks after solving show one at a time. Athena's proxy holds back the rest of the reply, so Enter shows the next block, and any other key skips them and reaches the shell as typed.
- `athena games list` shows "skipped by you" for a chapter. The TUI page doesn't show it, because that page doesn't show chapters.
- A lab this system can't run says so plainly (`lab_unavailable`, `lab_need_nft`), and tests skip it instead of failing. `networking/firewall-rule` uses this now.
- `backend = "read"` runs nothing at all. `lab.why_not(level)` is now the one place that says why a level can't be played.
- `athena games get SUBJECT [--yes] [--remove]`, in `downloads.py`.
- The `container` backend (`containers.py`, `data/lab-docker.sh`) and the `cluster` backend (`cluster.py`, `data/cluster-stages.yaml`).
- `[setup].seed` runs once, the first time a live lab starts. `[setup].boot` runs every time.
- Levels you add can't use `container` or `cluster`. Any level file from outside the package counts as yours, even through `athena games verify`.

**Levels:** see the commit messages for git, ssh and sql. Some changes that came from sources:

- `git/secret-in-history` no longer offers `filter-branch`, because git's own manual warns against it ([git-filter-branch](https://git-scm.com/docs/git-filter-branch)). It now says changing the password is the real fix.
- `git/merge-conflict` used to pass with conflict markers still in the file. `git/clone-and-push` used to accept any upstream. `git/find-bug` could be finished in the middle of a bisect. All three are fixed.
- `git/rejected-push` still accepts a merge, and `git/second-folder` still accepts `stash --index`. Both are deliberate, since only the end state counts, and the text now says so.
- `ssh/first-key` explains ed25519 ([OpenSSH 9.5 release notes](https://www.openssh.org/releasenotes.html)). `ssh/changed-host-key` compares the fingerprint first, instead of trusting `ssh-keyscan` output.
- SSH setup keys with no `-C` showed the owner's real username inside the lab, as `jman@athena-lab`. Fixed in SSH. **Other subjects' setup scripts haven't been checked for this.**
- `sql/add-index` no longer accepts an index made only for the one customer in the goal. `sql/remove-duplicates` no longer accepts a partial unique index.

## What the spikes found

Measured on this laptop (14 GB, Fedora, kernel 7.3, podman 6.2.1, systemd 262) with other work running. **One machine and one distro only.** The plan asked for a second distro, and that wasn't done.

### Docker: passed

| What | Measured |
|---|---|
| Service start, to the socket being ready | 65 ms |
| `podman --remote` from inside bubblewrap | Works, 230 ms for a `run` |
| Image download, `podman save` file | 3.85 MB compressed, 8.7 MB file |
| Loading the image into a new store | 222 ms |
| `build`, small Dockerfile | 0.87 s, then 0.34 s from cache |
| Service memory | 35 MB idle, about 80 MB with several containers |
| `athena games verify` on the one level | 3.6 s |

Checked working: `run`, `-d`, `ps`, `logs`, `exec`, `stop`, `rm`, `build`, `history`, build cache, named volumes, bind mounts, `--memory` with a real OOM kill (exit 137), `--restart on-failure`, networks with DNS by container name, and publishing a port.

The owner's real store wasn't touched. Its modified time didn't change across the runs, and a test checks that. The real pause process (PID 5163, the owner's) was left alone.

What surprised me, and what depends on it:

- **Long paths hang `-p` forever.** Rootlessport uses a Unix socket under podman's tmpdir, and a long path blocks the whole service. So the run folder is `/tmp/ath-<uid>-<hash>`. Keep it short.
- **That folder's name can't be random.** Podman's database remembers it and refuses a different one. It's made fresh each time, which is also how podman learns its containers have stopped.
- **A normal network has internet, and can reach the host** (seen fetching from 1.1.1.1). `docker network create` in a lab always adds `--internal`, where DNS by name still works. Containers use `netns = "none"` by default, and builds get `--network=none`. Registries are blocked too.
- **`--internal` plus `-p` still works,** and it opens a real port on the host's 127.0.0.1. The learner's shell has no network, so it can't reach that port itself. A level has to test from another container, or with `docker port`.
- **`--health-cmd` fails** with "unable to get systemd connection", because the private setup has no bus. Avoid live healthcheck levels. `HEALTHCHECK` in a Dockerfile is fine to read about.
- **Alpine 3.23 has no `httpd`.** Use `nc` for a small server, like `while :; do printf 'HTTP/1.0 200 OK\r\n\r\npage\n' | nc -l -p 80 >/dev/null; done`.
- **Netavark's `systemd-run` needed a shim,** or DNS fails with no user bus. A small script earlier on the service's PATH runs the program directly, inside the scope.
- **Exec sessions leave `conmon` processes behind** for up to 5 minutes, so killing the service isn't enough. Everything runs in one systemd scope, and stopping means sending that scope SIGKILL. A polite stop took 45 s. So these levels need the user's systemd, and systems without it can't play them.
- **`additionalimagestores` showed no images** when I tried it, and I didn't find out why. So each level loads the image into its own store.
- **A plain `rm` can't delete a store,** because of files owned by other IDs. `containers.wipe` uses `podman unshare rm -rf`, and `store/overlay` reports busy there, which is harmless. `rm --one-file-system` skipped all of it, so don't add that flag.

The socket gap from plan 7.3.3 is real: `-v /etc/hostname:/x` worked over the raw socket. The wrapper refuses that, but `/usr/bin/podman --remote` in the lab goes round it. The README says so.

### Kubernetes: passed, well under the plan's thresholds

| What | Measured | Plan's limit |
|---|---|---|
| API ready | 3.5 s | |
| Node Ready | 3.9 s | |
| Deployment's pods Running, from a cold start | 10.2 s | 30 s |
| Peak memory (cgroup) | 438 MB | 2 GB |
| Steady memory | 421 MB, 102 tasks | |
| Download | 403.5 MB, 64 s | |
| `athena games verify` on one level (5 cluster starts) | 50 s | |

Versions: Kubernetes v1.37.4, etcd v3.7.4, KWOK v0.8.0. All SHA-256 values for amd64 were checked against upstream by a real download. The arm64 values come from the same upstream pages, but **nothing has been downloaded or run on arm64.**

Seen working in the sandbox with no network: `apply`, `create deployment`, `expose`, EndpointSlices filling in, `scale`, Jobs completing, `auth can-i --as`, taints giving a real `FailedScheduling` event, `delete`, and secrets and configmaps. Coming back to a level keeps what you made (etcd's data is in the state folder).

**Rollouts weren't really seen.** My spike's `set image` used the wrong container name, so the update failed. `rollout undo` and `rollout history` still need to be tried, and the plan's rollback level depends on them.

What depends on it:

- The API server refuses a loopback advertise address. It uses `192.0.2.10` with `--endpoint-reconciler-type=none`.
- KWOK won't start without stages, so they're in `data/cluster-stages.yaml`. The first five are KWOK's own, unchanged.
- `ulimit -v` would stop the Go servers, so this backend only limits memory by cgroup. Without systemd there's no memory limit.
- **`kubectl exec` would run in the lab itself** if KWOK's `ClusterExec` were set up, which would be a lie. So it's left out, and `exec` fails. Keep it that way.
- `kubectl logs` needs CRI format. A plain text file gives "unsupported log format". `cluster_logs` writes that format.

## Not finished

**Docker and Kubernetes levels.** The owner wanted about 15 each. The plans are below. `seed` and `live.script` do almost all of the work, and `docker/first-run` and `kubernetes/first-look` are the examples.

- *Docker:* stop the right container; clean up stopped ones while keeping one; read logs to find why it failed; `exec` to find a value; OOM kill then raise the limit; `-e` and why secrets in env show in `inspect`; `.dockerignore` keeping `.env` out of the image; named volume outliving its container; read-only bind mount; `docker cp` before removing; first Dockerfile; layer order (test the cache for real by building twice from a copy in `/tmp`); `USER`; multi-stage; exec-form `CMD`, checked by exit code from `docker stop`; two containers talking over a network; `-p 127.0.0.1:`; `system df` and `image prune`; a checkpoint. Read levels: `latest` against a pinned digest, why mounting the Docker socket is root.
- *Kubernetes:* namespaces and `-A`; first Deployment; fix a manifest the API rejects (`--dry-run=server`); scale and keep the file the same; a Service whose selector matches nothing; bad image then `rollout undo`; undo to a chosen revision; Secrets are only base64; Role and RoleBinding checked with `auth can-i`; a ServiceAccount limited to one namespace; pending from a taint; no node has the label; a request too large; drain a node; OOM (scripted); read `logs --previous` (scripted); ResourceQuota; switch context; a checkpoint. Read levels: readiness against liveness, and NetworkPolicy, which nothing here enforces.
- Each level says "no real containers" at the start, because `opening_text` adds it. If a level can't be honest under that limit, don't ship it. Test each one with `ATHENA_GAMES_DOWNLOADS` set to a scratch folder.

**Review not done, with what was found but not applied**

- *systemd:* the levels still expect empty `verify` output, tested only on 262. Plan: parse the unit by section, count only `verify` lines starting with the file's path and a line number, use `--man=no`, ignore the exit code. `write-unit` and `weekday-timer` feedback match exact messages that may differ by version. `nightly-job`'s title says Checkpoint, but it isn't flagged as one. Gaps: drop-ins including clearing `ExecStart=`, `After=` with `Wants=` for network-online.target, `Type=` choices, hardening, secrets in `Environment=`, cron to `OnCalendar`.
- *linux:* `tidy-logs` needs a reset if resumed 5 or more days later. Fix by recording setup's time in the secret folder and working out ages at check time. Its title also says Checkpoint without the flag. `run-script` passes `chmod 775` although the goal says other users can't edit. `changed-after-deploy` uses `-mtime -5`, which goes stale, and its setup uses `for file in $(find ...)`. `disk-hog` and `pack-release` should use `-print0`. `split-output` has badly worded feedback.
- *regex:* `sum-one-user`'s wrong-column test can pass by chance. Give sam sizes of 61 to 900, so 12 rows total at least 732, above the seconds maximum of 720. `strip-tags` should say `.*?` isn't lazy in sed.
- *bash:* `spaces` feedback fires wrongly. `stop-on-failure` hints lead only to `set -e`. Offer `|| exit` too, and link [BashFAQ/105](https://mywiki.wooledge.org/BashFAQ/105).
- *networking and security:* `verify-checksums` doesn't say MD5 and SHA-1 aren't enough. `verify-signature` should teach what a signature proves, perhaps with a lookalike key. `secret-in-history` should mention `git log --all`.
- *Generic "That's not it":* still on `linux/changed-after-deploy`, `linux/busiest-client`, `regex/real-config-lines`, `regex/sum-one-user`, `networking/read-redirects`, `networking/json-field`, `networking/whats-listening`, `security/secret-in-history`, `security/read-certificate`.
- *No links yet:* linux, regex, bash, networking, security, systemd.
- *New subject:* not built. jq is recommended (nested paths, `group_by`, `@csv`, `//` treating false as missing, the truncation trap, `--arg`). make isn't, because its useful core is about 4 or 5 levels. Both were judgement, with no usage figures.
- *Git gaps:* `git/undo-rebase` and `git/force-with-lease` were written, failed verification and were removed, so nothing teaches those yet.
- *SQL:* the `upkeep` chapter has no checkpoint.

## Not tested

- **Nano and `git add -p` still haven't been driven by anyone.** `tests/games/test_git_interactive.py` wasn't written. New git levels added nano key instructions that no one has followed.
- **The three scripted failures in `cluster-stages.yaml`** (image pull, crash loop, OOM kill) have only been loaded by KWOK, and never triggered. Neither has `cluster_logs`, or `previousLogsFile` in it. Expect to fix these when writing the levels that use them.
- `play_read`, the terminal side of read levels, hasn't been driven, and no shipped level uses it. Only `verify` and unit tests cover the backend.
- The store's 2 GB limit, and the "already open somewhere else" message.
- The watchdog, which stops the scope if Athena is killed, hasn't been tried by killing Athena.
- The `docker` wrapper was tested against a stand-in for podman, and only in part against the real one.
- `verify.problems` covers solutions, but no one has played a new level by hand in a real terminal. Only `docker/first-run` and `kubernetes/first-look` were driven in a pty. Some wrong-answer feedback isn't asserted by any test.
- Older versions of git, OpenSSH, SQLite and systemd. `sqlite3` isn't installed here, so SQL ran through `python3 -m sqlite3`.
- Some statements in new SQL text come from knowledge, not a test: `-bail`, `ON_ERROR_STOP`, psycopg's `%s`, version floors. The agent's list was: sqlite3 and psql continuing past an error, `--single-transaction`, MySQL's `ON DUPLICATE KEY UPDATE`, InnoDB's foreign keys, older `SCAN TABLE`, `IS DISTINCT FROM` needing 3.39, window functions needing 3.25, and `cp` on a live database.
- A few git text additions weren't checked against a page: `merge.conflictStyle zdiff3`, `cherry-pick -x`, `--ignore-revs-file`, and the 30-day reflog default.

## Tests for the live backends

Normal test runs skip Docker and Kubernetes levels, because they need the downloads. To run them:

```sh
export ATHENA_GAMES_DOWNLOADS=/some/scratch/folder
export XDG_CONFIG_HOME=/scratch/c XDG_DATA_HOME=/scratch/d XDG_CACHE_HOME=/scratch/h
uv run athena games get docker --yes
uv run athena games get kubernetes --yes
uv run pytest -q tests/games/test_live_backends.py
uv run pytest -q tests/games/test_levels.py -k 'docker/ or kubernetes/'
```

At about 10 s per cluster start, and about 5 starts per level, 15 Kubernetes levels will take about 15 minutes.

## Pick up here

1. Write the Docker levels in `packages/games/src/athena/tools/games/levels/docker/`. Start with the running chapter. Add flag notes for `docker` and `kubectl` to `src/athena/data/flag_notes.json`. Neither has any yet, and `test_the_flags_in_its_solutions_are_explained` will insist.
2. Try a real rollout in the cluster, then write the Kubernetes levels. Try the scripted stages as soon as a level needs them.
3. Do the linux, regex and bash fixes listed above. They're small and already worked out.
4. Do the systemd `verify` fix.
5. Do networking and security, then new levels.
6. Drive nano and `git add -p`.
7. Update the README's counts with each batch. They're hand-written, and so are the sizes in `downloads.describe`.

## Fragile

- **To update a version:** the pins are in `downloads.py`. KWOK stages are copied from its repository, so check them when KWOK moves. Podman versions may change how `netavark` finds `systemd-run`, which the shim depends on.
- **The wrapper's flag list** (`no_value` in `lab-docker.sh`) decides where the image name is. An unknown no-value flag before the image makes the scan read one word too far, which is harmless, but a refusal could then fire on the container's own command.
- **`$(...)` in `lab-docker.sh`:** a refusal inside one only ends that subshell, and this was a real bug that let a mount through. Keep `value=$(...) || exit 125`.
- **`/tmp/ath-*`** holds the socket and run folder, and a tmpfs `/tmp` holds them in memory (small). The store is in the cache, so a level can use up to 2 GB of disk.
- **Port numbers in a publish level** open on the real host. Use unusual high ones, or a learner's real service could clash.
- **TOML:** a top-level key written after a `[[checks]]` table silently becomes part of that check. I did this twice. Put `wrong_answer` before the first table.
- **Reference to `/run/user/<uid>/bus`:** `containers._real_runtime` looks there because tests point `XDG_RUNTIME_DIR` elsewhere.
- **Pane imports:** `pane.py` shows `lab.why_not` in the level details, which runs a systemd scope once per process for container levels (it's cached).
