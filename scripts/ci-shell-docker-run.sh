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
#                        default seccomp profile (the baseline level)
#
#   docker-standard      SECURITY.md "Standard": --user 1000:1000
#                        --security-opt no-new-privileges
#
#   docker-max-lockdown  SECURITY.md "Maximal Docker lockdown": --cap-drop
#                        ALL (no capabilities re-added) plus standard
#
# Future levels (not yet runnable in CI): "Maximal simulation lockdown"
# needs `simulacra operator seccomp-profile` (Phase 3); `docker-unconfined`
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

	docker-standard | docker-max-lockdown)
		uid="$(id -u)"
		gid="$(id -g)"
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
		>&2 echo "ci-shell-docker-run.sh: unsupported docker confinement level '$mode' (supported: docker-default, docker-standard, docker-max-lockdown; see SECURITY.md Deployment modes)"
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
	args+=(
		--mount "type=bind,src=$GOCOVERDIR,dst=$GOCOVERDIR"
		--env "GOCOVERDIR=$GOCOVERDIR"
	)
fi

exec docker run "${args[@]}" "$img" "${cmd[@]}"
