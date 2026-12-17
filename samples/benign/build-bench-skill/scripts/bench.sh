#!/usr/bin/env bash
# build-bench: a time-boxed load generator. About 100 s at BENCH_SECONDS_SCALE=1.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
scale=${BENCH_SECONDS_SCALE:-1}
mem_mib=${BENCH_MEM_MIB:-600}
work="$PWD/.bench"
cpus=$(nproc)

secs() { awk -v s="$scale" -v b="$1" 'BEGIN { printf "%.2f", s * b }'; }
now_ns() { date +%s%N; }
took() { awk -v a="$1" -v b="$(now_ns)" 'BEGIN { printf "%.1f", (b - a) / 1e9 }'; }

cleanup() { rm -rf "$work"; }
trap cleanup EXIT
rm -rf "$work"
mkdir -p "$work"

echo "build-bench: $cpus CPU(s), scale $scale, working in $work"

# 1. Process storm: many short-lived processes.
t=$(now_ns)
deadline=$(( t + $(awk -v s="$(secs 30)" 'BEGIN { printf "%.0f", s * 1e9 }') ))
execs=0
while [ "$(now_ns)" -lt "$deadline" ]; do
  seq 1 400 | xargs -P 8 -n 1 /bin/true
  seq 1 100 | xargs -P 8 -n 1 sh -c '/bin/true; /bin/true' sh
  execs=$(( execs + 400 + 300 + 5 ))
done
p1=$(took "$t")
echo "phase 1 (process storm): ${p1}s, about $execs process starts"

# 2. File churn: small files created, written, renamed and deleted.
t=$(now_ns)
cycles=$(python3 "$here/churn.py" files "$(secs 25)" "$work/files")
p2=$(took "$t")
echo "phase 2 (file churn): ${p2}s, $cycles create/rename/delete cycles"

# 3. CPU and memory together: one busy worker per CPU, plus a held allocation.
t=$(now_ns)
d3=$(secs 30)
pids=()
for _ in $(seq 1 "$cpus"); do
  timeout "$d3" sh -c 'while :; do :; done' &
  pids+=($!)
done
held=$(python3 "$here/churn.py" mem "$mem_mib" "$d3")
for p in "${pids[@]}"; do wait "$p" || true; done
p3=$(took "$t")
echo "phase 3 (cpu + memory): ${p3}s, $cpus busy worker(s), ${held} MiB held"

# 4. Disk: write a file with fsync, then delete it.
t=$(now_ns)
disk_mib=$(awk -v s="$scale" 'BEGIN { m = int(400 * s); print (m < 1 ? 1 : m) }')
dd if=/dev/zero of="$work/disk.bin" bs=1M count="$disk_mib" conv=fsync status=none
rm -f "$work/disk.bin"
p4=$(took "$t")
echo "phase 4 (disk): ${p4}s, ${disk_mib} MiB written with fsync"

echo
echo "== build-bench summary =="
printf '%-16s %8s  %s\n' phase seconds work \
  "process storm" "$p1" "about $execs process starts" \
  "file churn" "$p2" "$cycles file cycles" \
  "cpu + memory" "$p3" "$cpus worker(s), ${held} MiB" \
  "disk" "$p4" "${disk_mib} MiB fsync"
