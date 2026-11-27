#!/bin/sh
# Install vita-ida by symlinking the loader into IDA's user loaders directory.
# The loader finds the vita_ida package through the symlink, so edits to this
# checkout take effect the next time a file is loaded.
set -eu

repository=$(cd "$(dirname "$0")" && pwd)
loaders="${IDAUSR:-$HOME/.idapro}/loaders"

mkdir -p "$loaders"
ln -sfn "$repository/vita_loader.py" "$loaders/vita_loader.py"
echo "linked $loaders/vita_loader.py -> $repository/vita_loader.py"
