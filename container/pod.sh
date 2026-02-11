#!/usr/bin/env bash
set -euo pipefail; IFS=$'\n\t'
# set -x  # debug tracing


# Starts a new container based on the DEV image or attaches to an already
# running DEV container.
#
# Programs run as non-root-user inside the container for security reasons.
#
# The container mounts the project directory via bind-mount. Only a single
# container (and the host) can access the project files (`:Z` uppercase).
#
# The container uses named volumes for persisting cache files to speed up the
# development process. Multiple containers can access the cache volumes
# simultaneously (`:z` lowercase).

readonly local script_dir="$( cd "$( dirname "${BASH_SOURCE[0]:-${(%):-%x}}" )" && pwd )"
readonly local parent_dir="$(dirname "${script_dir}")"

# Container user: uid=1000(appuser) gid=1000(appuser) groups=1000(appuser)
readonly local uid=1000
readonly local gid=1000

cleanup() {
    podman pod rm \
        --force \
            "$(basename ${parent_dir})-pod"
}
trap cleanup EXIT

# TODO: How to run one container as root and the other as custom user in a pod?
#     --userns keep-id:uid=${uid},gid=${gid} \
#     --user ${uid}:${gid} \
podman pod create \
    --name="$(basename ${parent_dir})-pod" \
    --publish 1025:1025 \
    --publish 8025:8025


podman container run \
    --detach \
    --name="$(basename ${parent_dir})-smtp" \
    --pod="$(basename ${parent_dir})-pod" \
    --pull=newer \
    --rm \
        docker.io/axllent/mailpit


# Use --publish <host_port>:<container_port> to enable networking.
# Use --rm to remove the container after exit.
# Use --env-file "${parent_dir}/.env" to read environment variables from a file.
#     --user ${uid}:${gid} \
#     --userns keep-id:uid=${uid},gid=${gid} \

# TODO: is --user=root needed? yes for bind mount access?
podman container start --attach --interactive "$(basename ${parent_dir})" 2>/dev/null || podman container run \
    --interactive \
    --name="$(basename ${parent_dir})" \
    --pod="$(basename ${parent_dir})-pod" \
    --pull=newer \
    --rm \
    --tty \
    --user=root \
    --volume "${HOME}/.cache/gem:/root/.cache/gem:z,rw" \
    --volume "${HOME}/.cache/huggingface:/root/.cache/huggingface:z,rw" \
    --volume "${HOME}/.cache/pip:/root/.cache/pip:z,rw" \
    --volume "${HOME}/.cache/pre-commit:/root/.cache/pre-commit:z,rw" \
    --volume "${HOME}/.cache/rattler:/root/.cache/rattler:z,rw" \
    --volume "${HOME}/.cache/uv:/root/.cache/uv:z,rw" \
    --volume "${HOME}/.cargo:/root/.cargo:z,rw" \
    --volume "${HOME}/.pixi:/root/.pixi:z,rw" \
    --volume "${HOME}/.rustup:/root/.rustup:z,rw" \
    --volume "${parent_dir}:/home/appuser/$(basename ${parent_dir}):Z,rw" \
    --workdir "/home/appuser/$(basename ${parent_dir})" \
        "localhost/$(basename ${parent_dir}):latest"
