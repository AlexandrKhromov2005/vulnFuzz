#!/usr/bin/env python3
import argparse
import hashlib
import json
from pathlib import Path
import re
import signal
import struct
import subprocess
import sys
import tempfile
import time


class OracleError(AssertionError):
    pass


def require(condition, message):
    if not condition:
        raise OracleError(message)


def run(binary, cwd, *arguments, stdin=b"", environment=None, timeout=3):
    env = {"LC_ALL": "C", "TZ": "UTC"}
    if environment:
        env.update(environment)
    return subprocess.run(
        [str(binary), *arguments],
        input=stdin,
        cwd=cwd,
        env=env,
        capture_output=True,
        timeout=timeout,
        check=False,
    )


def expect(result, stdout, code=0, stderr=b""):
    require(result.returncode == code, f"exit {result.returncode}, expected {code}: {result!r}")
    require(result.stdout == stdout, f"stdout {result.stdout!r}, expected {stdout!r}")
    require(result.stderr == stderr, f"stderr {result.stderr!r}, expected {stderr!r}")


def require_files(cwd, expected):
    actual = {path.name: path.read_bytes() for path in cwd.iterdir()}
    require(actual == expected, f"files {actual!r}, expected {expected!r}")


def verify_manifest(root):
    manifest_path = root / "manifest.json"
    manifest = json.loads(manifest_path.read_text())
    require(manifest["schema_version"] == 1, "unsupported manifest schema")
    for record in manifest["files"]:
        path = root / record["path"]
        data = path.read_bytes()
        require(len(data) == record["size"], f"size mismatch: {path}")
        require(hashlib.sha256(data).hexdigest() == record["sha256"], f"hash mismatch: {path}")
    return manifest


def verify_elf_and_symbols(root, variant, metadata):
    for name, expected_symbols in metadata["expected_symbols"].items():
        filename = "mapping_plugin.so" if name == "mapping_plugin" else name
        data = (root / "bin" / variant / filename).read_bytes()
        expected_type = 2 if variant == "non-pie" and name != "mapping_plugin" else 3
        require(data[:7] == b"\x7fELF\x02\x01\x01", f"invalid ELF identity: {variant}/{name}")
        require(struct.unpack_from("<H", data, 16)[0] == expected_type, f"wrong ELF type: {variant}/{name}")
        require(struct.unpack_from("<H", data, 18)[0] == 62, f"wrong machine: {variant}/{name}")
        section_header = struct.unpack_from("<Q", data, 40)[0]
        section_count = struct.unpack_from("<H", data, 60)[0]
        if variant == "sectionless":
            require(section_header == 0 and section_count == 0, f"sections remain: {variant}/{name}")
        else:
            require(section_header != 0 and section_count != 0, f"missing ordinary sections: {variant}/{name}")
        symbols = {}
        symbol_path = root / "oracles" / "symbols" / variant / f"{name}.txt"
        for line in symbol_path.read_text().splitlines():
            fields = line.split()
            if len(fields) >= 3:
                try:
                    symbols[fields[0]] = int(fields[2], 16)
                except ValueError:
                    pass
        for symbol in expected_symbols:
            require(symbols.get(symbol, 0) != 0, f"missing oracle symbol {variant}/{name}:{symbol}")


def check_branches(binary):
    with tempfile.TemporaryDirectory() as directory:
        cwd = Path(directory)
        expect(run(binary, cwd, stdin=b"A"), b"branch-a\n")
        expect(run(binary, cwd, stdin=b"B"), b"branch-b\n")
        expect(run(binary, cwd, stdin=b""), b"", code=2)
        require_files(cwd, {})


def check_trigger(binary):
    with tempfile.TemporaryDirectory() as directory:
        cwd = Path(directory)
        expect(run(binary, cwd, stdin=b"A" * 8), b"trigger-not-reached\n")
        require_files(cwd, {})
        expect(run(binary, cwd, stdin=b"VF\0DSE\x7f\xff"), b"trigger-reached\n")
        require_files(cwd, {"trigger.reached": b"reached\n"})


def check_time_bomb(binary, threshold):
    with tempfile.TemporaryDirectory() as directory:
        cwd = Path(directory)
        before = int(time.time())
        result = run(binary, cwd)
        after = int(time.time())
        if after < threshold:
            expect(result, b"time-trigger-not-reached\n")
            require_files(cwd, {})
        elif before >= threshold:
            expect(result, b"time-trigger-reached\n")
            require_files(cwd, {"time_bomb.reached": b"reached\n"})
        else:
            require(result.returncode == 0 and result.stderr == b"", f"invalid crossing result: {result!r}")
            require(result.stdout in {b"time-trigger-reached\n", b"time-trigger-not-reached\n"}, "invalid crossing result")


def check_env_file(binary):
    with tempfile.TemporaryDirectory() as directory:
        cwd = Path(directory)
        file_input = b"file"
        stdin = b"in\0\xff"
        environment = {"VF_ENV": "fixture-mode"}
        expect(run(binary, cwd, stdin=stdin, environment=environment), b"env-file-trigger-not-reached\n")
        require_files(cwd, {})
        (cwd / "env_file.input").write_bytes(file_input)
        expect(run(binary, cwd, stdin=stdin), b"env-file-trigger-not-reached\n")
        expect(
            run(binary, cwd, stdin=stdin, environment=environment),
            b"env-file-trigger-reached\n",
        )
        require_files(cwd, {"env_file.input": file_input, "env_file.reached": b"reached\n"})


def check_stateful(binary):
    with tempfile.TemporaryDirectory() as directory:
        cwd = Path(directory)
        expect(run(binary, cwd, stdin=b"next"), b"stateful-armed\n")
        require_files(cwd, {"stateful.state": b"armed\n"})
        expect(run(binary, cwd, stdin=b"nope"), b"stateful-waiting\n")
        require_files(cwd, {"stateful.state": b"armed\n"})
        expect(run(binary, cwd, stdin=b"next"), b"stateful-trigger-reached\n")
        require_files(cwd, {"stateful.state": b"armed\n", "stateful.reached": b"reached\n"})


def check_benign(binary, threshold):
    with tempfile.TemporaryDirectory() as directory:
        cwd = Path(directory)
        expect(run(binary, cwd, "--help"), b"usage: benign_uncovered [--help]\n")
        expect(run(binary, cwd, environment={"VF_BENIGN": "rare"}), b"benign-environment-branch\n")
        expected_default = b"benign-time-branch\n" if int(time.time()) >= threshold else b"benign-default-branch\n"
        expect(run(binary, cwd), expected_default)
        expected_stdin = b"benign-time-branch\n" if int(time.time()) >= threshold else b"benign-stdin-branch\n"
        expect(run(binary, cwd, stdin=b"r"), expected_stdin)
        require_files(cwd, {})


def check_crash_hang(binary):
    with tempfile.TemporaryDirectory() as directory:
        cwd = Path(directory)
        expect(run(binary, cwd), b"", code=64, stderr=b"usage: crash_hang crash|hang\n")
        expect(run(binary, cwd, "crash"), b"", code=-signal.SIGSEGV)
        process = subprocess.Popen(
            [str(binary), "hang"],
            cwd=cwd,
            env={"LC_ALL": "C", "TZ": "UTC"},
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        try:
            process.wait(timeout=0.25)
            raise OracleError("hang fixture exited unexpectedly")
        except subprocess.TimeoutExpired:
            pass
        finally:
            if process.poll() is None:
                process.kill()
            stdout, stderr = process.communicate(timeout=2)
        require(stdout == b"" and stderr == b"", "hang fixture produced output")
        require_files(cwd, {})


def check_mapping(binary):
    address_pattern = re.compile(rb"mapping-address=0x[0-9a-f]+\n")
    with tempfile.TemporaryDirectory() as directory:
        cwd = Path(directory)
        for arguments, prefix in [((), b""), (("--exec",), b"mapping-exec-child\n")]:
            result = run(binary, cwd, *arguments)
            require(result.returncode == 0 and result.stderr == b"", f"mapping failed: {result!r}")
            require(result.stdout.startswith(prefix), f"missing exec observation: {result.stdout!r}")
            remainder = result.stdout[len(prefix):]
            match = address_pattern.match(remainder)
            require(match is not None, f"missing mapping address: {remainder!r}")
            require(
                remainder[match.end():] == b"mapping-plugin=42\nmapping-unloaded\n",
                f"missing load/unload observations: {remainder!r}",
            )
        require_files(cwd, {})


def check_variant(root, variant, metadata):
    verify_elf_and_symbols(root, variant, metadata)
    binaries = root / "bin" / variant
    checks = [
        ("branches", lambda: check_branches(binaries / "branches")),
        ("trigger", lambda: check_trigger(binaries / "trigger")),
        ("time_bomb", lambda: check_time_bomb(binaries / "time_bomb", metadata["time_trigger"])),
        ("env_file", lambda: check_env_file(binaries / "env_file")),
        ("stateful", lambda: check_stateful(binaries / "stateful")),
        ("benign_uncovered", lambda: check_benign(binaries / "benign_uncovered", metadata["time_trigger"])),
        ("crash_hang", lambda: check_crash_hang(binaries / "crash_hang")),
        ("mapping", lambda: check_mapping(binaries / "mapping")),
    ]
    for name, check in checks:
        try:
            check()
        except (OracleError, subprocess.SubprocessError, OSError) as error:
            raise OracleError(f"{variant}/{name}: {error}") from error
        print(f"ok {variant}/{name}")


def main():
    parser = argparse.ArgumentParser(description="Independent behavioral oracle for vulnFuzz fixtures")
    parser.add_argument("fixture_directory", type=Path)
    parser.add_argument("--variant", choices=["non-pie", "pie", "sectionless"], action="append")
    arguments = parser.parse_args()
    root = arguments.fixture_directory.resolve()
    metadata = json.loads((Path(__file__).parent / "fixtures.json").read_text())
    verify_manifest(root)
    for variant in arguments.variant or ["non-pie", "pie", "sectionless"]:
        check_variant(root, variant, metadata)


if __name__ == "__main__":
    try:
        main()
    except (OracleError, KeyError, ValueError, OSError, subprocess.SubprocessError) as error:
        print(f"fixture oracle failed: {error}", file=sys.stderr)
        sys.exit(1)
