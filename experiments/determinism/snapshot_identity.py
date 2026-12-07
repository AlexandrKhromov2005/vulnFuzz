#!/usr/bin/env python3
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import time


class Qmp:
    def __init__(self, process):
        self.process = process
        self.next_id = 0
        greeting = json.loads(process.stdout.readline())
        if "QMP" not in greeting:
            raise RuntimeError("missing QMP greeting")
        self.execute("qmp_capabilities")

    def execute(self, command, arguments=None):
        self.next_id += 1
        request = {"execute": command, "id": self.next_id}
        if arguments is not None:
            request["arguments"] = arguments
        self.process.stdin.write(json.dumps(request) + "\n")
        self.process.stdin.flush()
        while True:
            line = self.process.stdout.readline()
            if not line:
                raise RuntimeError("QEMU closed QMP")
            message = json.loads(line)
            if message.get("id") != self.next_id:
                continue
            if "error" in message:
                raise RuntimeError(message["error"])
            return message.get("return")

    def job(self, command, tag):
        job_id = "job-" + tag
        self.execute(command, {
            "job-id": job_id,
            "tag": tag,
            "vmstate": "disk0",
            "devices": ["disk0"],
        })
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            jobs = self.execute("query-jobs")
            current = next((job for job in jobs if job["id"] == job_id), None)
            if current and current["status"] == "concluded":
                if current.get("error"):
                    raise RuntimeError(current["error"])
                self.execute("job-dismiss", {"id": job_id})
                return
            time.sleep(0.01)
        raise TimeoutError(tag)


def sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def export(qmp, qemu_img, disk, root, tag, suffix):
    vmstate = root / f"{tag}-{suffix}.vmstate"
    raw = root / f"{tag}-{suffix}.raw"
    qmp.execute("x-vuln-fuzz-export-vmstate", {
        "tag": tag,
        "filename": str(vmstate),
        "vmstate": "disk0",
        "devices": ["disk0"],
    })
    subprocess.run([
        qemu_img, "convert", "-U", "-f", "qcow2", "-l", tag,
        "-O", "raw", str(disk), str(raw),
    ], check=True, capture_output=True)
    return {"vmstate_sha256": sha256(vmstate), "disk_sha256": sha256(raw)}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--qemu", required=True)
    parser.add_argument("--qemu-img", required=True)
    parser.add_argument("--work-dir", required=True)
    args = parser.parse_args()
    root = Path(args.work_dir)
    root.mkdir(parents=True, exist_ok=False)
    disk = root / "disk.qcow2"
    subprocess.run([
        args.qemu_img, "create", "-f", "qcow2", str(disk), "1M",
    ], check=True, capture_output=True)
    process = subprocess.Popen([
        args.qemu, "-qmp", "stdio", "-display", "none", "-S", "-nodefaults",
        "-machine", "none", "-icount", "shift=0,align=off",
        "-blockdev", f"driver=file,filename={disk},node-name=disk-file",
        "-blockdev", "driver=qcow2,file=disk-file,node-name=disk0",
    ], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
       text=True, bufsize=1)
    try:
        qmp = Qmp(process)
        qmp.job("snapshot-save", "cp1")
        qmp.job("snapshot-load", "cp1")
        first = export(qmp, args.qemu_img, disk, root, "cp1", "first")
        qmp.job("snapshot-save", "cp2-original")
        qmp.job("snapshot-load", "cp1")
        restored = export(qmp, args.qemu_img, disk, root, "cp1", "restored")
        qmp.job("snapshot-save", "cp2-replay")
        if first != restored:
            raise AssertionError({"first": first, "restored": restored})
        print(json.dumps({
            "cp1": first,
            "stable_after_later_checkpoint": True,
            "replay_checkpoint_with_new_tag": True,
        }, sort_keys=True))
        qmp.execute("quit")
    finally:
        process.terminate()
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()
        if process.returncode not in (0, -15):
            raise RuntimeError(process.stderr.read())


if __name__ == "__main__":
    main()
