"""Helpers for bench.sh.

churn.py files SECONDS DIR   create, write, rename and delete small files until SECONDS pass
churn.py mem MIB SECONDS     allocate MIB MiB, touch every page, hold it until SECONDS pass
"""
import os
import sys
import time


def files(seconds, d):
    os.makedirs(d, exist_ok=True)
    end = time.monotonic() + seconds
    payload = b"x" * 512
    cycles = 0
    while time.monotonic() < end:
        for _ in range(200):
            a = os.path.join(d, "f%d.tmp" % (cycles % 64))
            b = a[:-4] + ".out"
            with open(a, "wb") as f:
                f.write(payload)
            os.rename(a, b)
            os.unlink(b)
            cycles += 1
    print(cycles)


def mem(mib, seconds):
    end = time.monotonic() + seconds
    buf = bytearray(mib << 20)
    for i in range(0, len(buf), 4096):
        buf[i] = 1
    while time.monotonic() < end:
        time.sleep(0.5)
    print(len(buf) >> 20)


if __name__ == "__main__":
    if sys.argv[1] == "files":
        files(float(sys.argv[2]), sys.argv[3])
    elif sys.argv[1] == "mem":
        mem(int(sys.argv[2]), float(sys.argv[3]))
    else:
        sys.exit("usage: churn.py files SECONDS DIR | mem MIB SECONDS")
