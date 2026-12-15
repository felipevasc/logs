#!/usr/bin/env bash
# Ground truth from The Sleuth Kit: one line per file of each partition:
#   <partition start sector>\t<deleted 0|1>\t<path>\t<sha256 of content or ->
# Usage: tsk-truth.sh <disk.raw> > truth.tsv
set -uo pipefail
DISK=${1:?imagem}
for start in $(mmls -B "$DISK" 2>/dev/null | awk '$1 ~ /^[0-9]+:$/ && $2 ~ /^[0-9]+$/ {print $3+0}'); do
  fls -r -p -o "$start" "$DISK" 2>/dev/null | while IFS= read -r line; do
    meta=${line%%$'\t'*}
    path=${line#*$'\t'}
    kind=${meta%% *}
    deleted=0
    [[ "$meta" == *"* "* ]] && deleted=1
    inode=$(echo "$meta" | sed -E 's/.* ([0-9]+(-[0-9]+-[0-9]+)?)(\(realloc\))?:$/\1/')
    [[ "$path" == '$OrphanFiles'* || "$path" == *'$'* && "$path" != *'Zone.Identifier'* && "$kind" != "r/r" ]] && continue
    hash=-
    if [[ "$kind" == "r/r" || "$kind" == "-/r" ]]; then
      if [[ "$path" != *':'* ]]; then
        if [ "$deleted" = 1 ]; then
          hash=$(icat -r -o "$start" "$DISK" "$inode" 2>/dev/null | sha256sum | cut -c1-64)
        else
          hash=$(icat -o "$start" "$DISK" "$inode" 2>/dev/null | sha256sum | cut -c1-64)
        fi
      fi
    fi
    printf '%s\t%s\t%s\t%s\n' "$start" "$deleted" "$path" "$hash"
  done
done
