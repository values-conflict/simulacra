#!/usr/bin/env bash
set -Eeuo pipefail

# Runner "shell" for the `docker-*` legs of the `test` matrix
# (.github/workflows/ci.yml).  GHA writes each step's command to a temp file
# and invokes the configured shell with that path as the final argument
# (the {0} placeholder); the first argument is the matrix.go value
# (e.g. `docker-max-lockdown`).  This script re-executes the step inside a
# `docker run` container at the confinement level named by that value --
# the deployment modes documented in SECURITY.md -- so each step runs
# unchanged at every level and no step is duplicated.
#
# Supported values (one per confinement level; see SECURITY.md):
#
#   docker-default       plain `docker run`: Moby's default capabilities +
#                        default seccomp profile (the baseline level); the
#                        image's own user, which is root
#
#   docker-386           docker-default's confinement on a 32-bit userland
#                        (`--platform linux/386`: the runner's x86-64 kernel runs
#                        32-bit programs natively, with no emulator), which is
#                        where the 386 build supervises programs of its own
#                        architecture, its shell and C compiler's output
#                        included; not a confinement level, and so not in
#                        SECURITY.md
#
#   docker-standard      SECURITY.md "Standard": non-root, as the user who runs
#                        this script (--user "$(id -u):$(id -g)", so what the
#                        container writes belongs to that user), plus
#                        --security-opt no-new-privileges.  Refused when that
#                        user is root: a root run is not this level
#
#   docker-max-lockdown  SECURITY.md "Maximal Docker lockdown": --cap-drop
#                        ALL (no capabilities re-added), --read-only, and
#                        standard's flags, as an arbitrary non-root user and
#                        group: a uid and gid of 65536 and up, chosen once per
#                        job (from GITHUB_RUN_ID, so a failed run's ids can be
#                        recomputed, and every step of a job shares them) or at
#                        random outside CI.  Nothing, tests included, may come
#                        to depend on a particular real uid or gid, which a
#                        fixed value invites; the ids are printed, and
#                        SIMULACRA_CI_UID and SIMULACRA_CI_GID set them to
#                        reproduce a run
#
#   docker-max-simulation  SECURITY.md "Maximal simulation lockdown", without the
#                        seccomp profile of `simulacra operator seccomp-profile`,
#                        which comes with Phase 5: --cap-add SYS_ADMIN
#                        --cap-add NET_RAW, as the image's own user (root), which is
#                        what the supervisor needs to mount a tmpfs (Phase 4.5's
#                        mount backend).  AppArmor is left out of it
#                        (--security-opt apparmor=unconfined): the profile that
#                        Docker gives a container denies mount(2) to a process that
#                        has the capability, and the runner has it
#
# A future level (not yet runnable in CI): `docker-unconfined`
# (--security-opt seccomp=unconfined) is trivial to add when it earns it.

mode="${1:?usage: ci-shell-docker-run.sh <docker-...> [step script]}"
shift

dir="$(dirname "$BASH_SOURCE")"
dir="$(dirname "$dir")"
dir="$(cd "$dir" && pwd -P)"
go="$(awk '$1 == "go" { print $2; exit }' "$dir/go.mod")"
if [[ "$go" == *.*.* ]]; then
	go="${go%.*}" # strip to just X.Y
fi
img="golang:$go"

args=(
	--rm
	--mount "type=bind,src=$dir,dst=$dir,ro"
	--workdir "$dir"
	--interactive
	--tmpfs '/tmp:mode=1777,exec'

	--env GIT_CONFIG_COUNT=1
	--env GIT_CONFIG_KEY_0='safe.directory'
	--env GIT_CONFIG_VALUE_0="$dir"
)
if [ -t 0 ] && [ -t 1 ]; then
	args+=( --tty )
fi

case "$mode" in
	docker-default)
		;;

	docker-386)
		args+=( --platform linux/386 )
		;;

	docker-max-simulation)
		args+=(
			--cap-add SYS_ADMIN
			--cap-add NET_RAW
			--security-opt apparmor=unconfined
		)
		;;

	docker-standard | docker-max-lockdown)
		if [ "$mode" = 'docker-max-lockdown' ]; then
			if [ -n "${SIMULACRA_CI_UID:-}" ] || [ -n "${SIMULACRA_CI_GID:-}" ]; then
				uid="${SIMULACRA_CI_UID:?SIMULACRA_CI_UID and SIMULACRA_CI_GID go together}"
				gid="${SIMULACRA_CI_GID:?SIMULACRA_CI_UID and SIMULACRA_CI_GID go together}"
			elif [ -n "${GITHUB_RUN_ID:-}" ]; then
				# the same for every step of the job, so that they share what they write; different between runs, attempts, and legs
				seed="$GITHUB_RUN_ID/${GITHUB_RUN_ATTEMPT:-1}/$mode"
				uid=$(( 65536 + $(printf '%s/uid' "$seed" | cksum | cut -d' ' -f1) % 1073741824 ))
				gid=$(( 65536 + $(printf '%s/gid' "$seed" | cksum | cut -d' ' -f1) % 1073741824 ))
			else
				uid=$(( 65536 + ((RANDOM << 15) | RANDOM) ))
				gid=$(( 65536 + ((RANDOM << 15) | RANDOM) ))
			fi
			case "$uid:$gid" in
				*[!0-9:]* | 0:* | :* | *:) >&2 echo "ci-shell-docker-run.sh: '$uid:$gid' is not a numeric, non-root uid:gid"; exit 2 ;;
			esac
			>&2 echo "ci-shell-docker-run.sh: $mode runs as uid $uid, gid $gid (SIMULACRA_CI_UID and SIMULACRA_CI_GID reproduce it)"
		else
			uid="$(id -u)"
			gid="$(id -g)"
			if [ "$uid" = 0 ]; then
				>&2 echo "ci-shell-docker-run.sh: '$mode' runs as the user who runs this script, and it is meant to be non-root; this one is root (uid 0), which would make it no more confined than docker-default"
				exit 2
			fi
		fi
		args+=(
			--user "$uid:$gid"
			--security-opt no-new-privileges
			--tmpfs "/go:mode=1777,uid=$uid,gid=$gid,exec"
			--env HOME=/tmp
		)
		if [ "$mode" = 'docker-max-lockdown' ]; then
			args+=(
				--read-only
				--cap-drop ALL # no capabilities re-added: fakeroot does not require any effective capability (ownership goes to the Residual, mknod never creates a real device node -- see DESIGN.md "fakeroot and Permission Virtualization"), so --cap-drop ALL leaves the bounding set empty and nothing can ever be gained
			)
		fi
		;;

	*)
		>&2 echo "ci-shell-docker-run.sh: unsupported docker confinement level '$mode' (supported: docker-default, docker-386, docker-standard, docker-max-lockdown, docker-max-simulation; see SECURITY.md Deployment modes)"
		exit 2
		;;
esac

# GHA's custom-shell contract: the step script path is the final argument
cmd=( bash )
if [ -n "${1:-}" ]; then
	script="$1"
	shift

	cmd+=( -Eeuo pipefail -x )
	if [ -s "$script" ]; then
		args+=( --mount "type=bind,src=$script,dst=$script,ro" )
		cmd+=( -- "$script" )
	else
		cmd+=( -c "$script" )
	fi
fi

if [ -n "${GOCOVERDIR:-}" ] && { [ -d "$GOCOVERDIR" ] || [ ! -e "$GOCOVERDIR" ]; }; then
	mkdir -p "$GOCOVERDIR"
	if [ "$mode" = 'docker-max-lockdown' ]; then
		chmod 1777 "$GOCOVERDIR" # an arbitrary uid has to be able to write where the runner's own user made the directory
	fi
	args+=(
		--mount "type=bind,src=$GOCOVERDIR,dst=$GOCOVERDIR"
		--env "GOCOVERDIR=$GOCOVERDIR"
	)
fi

exec docker run "${args[@]}" "$img" "${cmd[@]}"
