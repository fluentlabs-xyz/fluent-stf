#!/usr/bin/env python3
"""Fresh-process native and SP1 samples of the exact same fixture input bytes."""
import argparse
import hashlib
import json
import os
import pathlib
import platform
import statistics
import subprocess
import time

ROOT = pathlib.Path(__file__).resolve().parents[2]
FIXTURES = ROOT / "fixtures/stf"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cases", nargs="+", default=sorted(p.name for p in FIXTURES.iterdir() if (p / "input.bin").exists()))
    parser.add_argument("--samples", type=int, default=3)
    parser.add_argument("--threads", type=int, default=8)
    parser.add_argument("--execute-only", action="store_true", help="SP1 execution only; no proof is claimed")
    parser.add_argument("--native-only", action="store_true")
    parser.add_argument("--elf", type=pathlib.Path, default=ROOT / "artifacts/stf-bench/stf.elf")
    parser.add_argument("--output", type=pathlib.Path, required=True)
    args = parser.parse_args()
    if args.samples < 1 or args.threads < 1:
        parser.error("samples and threads must be positive")
    for case in args.cases:
        if case not in {p.name for p in FIXTURES.iterdir() if (p / "input.bin").exists()}:
            parser.error("unknown fixture: " + case)
    args.output = args.output.resolve()
    args.output.mkdir(parents=True, exist_ok=False)
    env = dict(os.environ, RAYON_NUM_THREADS=str(args.threads), TOKIO_WORKER_THREADS=str(args.threads))
    # Bound simultaneous SP1 jobs as well as each job's Rayon pool. These settings are recorded.
    env.update(SP1_WORKER_NUM_CORE_WORKERS="1", SP1_WORKER_NUM_RECURSION_PROVER_WORKERS="1",
               SP1_WORKER_NUM_RECURSION_EXECUTOR_WORKERS="1", SP1_WORKER_NUM_SPLICING_WORKERS="1")
    rows = []

    def run(case, sample, backend, mode=None, proof=None):
        name = f"{case}-{sample}-{backend}" + (f"-{mode}" if mode else "")
        output = args.output / (name + ".json")
        cmd = [str(ROOT / "target/release" / ("stf-native-bench" if backend == "native" else "stf-sp1-bench")),
               "--fixture", case, "--output", str(output)]
        if backend == "sp1":
            cmd += ["--elf", str(args.elf.resolve()), "--mode", mode]
        if proof:
            cmd += ["--proof", str(proof)]
        start = time.monotonic()
        with (args.output / (name + ".log")).open("w") as log:
            subprocess.run(cmd, cwd=ROOT, env=env, stdout=log, stderr=subprocess.STDOUT, check=True)
        row = json.loads(output.read_text())
        expected = json.loads((FIXTURES / case / "expected.json").read_text())
        assert row["input_sha256"] == expected["input_sha256"]
        assert row["expected_output_matches"] is True
        row.update(sample=sample, process_wall_ms=(time.monotonic()-start)*1000)
        rows.append(row)
        print(name, "passed", flush=True)
        return row

    for case in args.cases:
        for sample in range(args.samples):
            native = run(case, sample, "native")
            if args.native_only:
                continue
            execute = run(case, sample, "sp1", "execute")
            assert native["public_values"] == execute["public_values"]
            if not args.execute_only:
                proof = args.output / f"{case}-{sample}.proof"
                prove = run(case, sample, "sp1", "prove", proof)
                verify = run(case, sample, "sp1", "verify", proof)
                assert prove["proof_generated"] and prove["proof_verified"] and verify["proof_verified"]
                assert native["public_values"] == prove["public_values"] == verify["public_values"]

    summary = []
    for case in args.cases:
        item = {"fixture": case}
        for backend, mode, field in [("native", None, "execution_ms"), ("sp1-cpu", "execute", "execution_ms"),
                                     ("sp1-cpu", "prove", "proving_ms"), ("sp1-cpu", "verify", "verification_ms")]:
            samples = [r[field] for r in rows if r["fixture"] == case and r["backend"] == backend and r.get("mode") == mode]
            if samples:
                item[f"{backend}-{mode or 'run'}-{field}-median"] = statistics.median(samples)
        summary.append(item)
    cpu_model = platform.processor()
    if platform.system() == "Darwin":
        cpu_model = subprocess.check_output(["/usr/sbin/sysctl", "-n", "machdep.cpu.brand_string"], text=True).strip()
    artifact = {"scope": "core-stf", "platform": platform.platform(), "cpu": cpu_model,
                "logical_cpus": os.cpu_count(), "git_dirty": bool(subprocess.check_output(["git", "status", "--porcelain"], cwd=ROOT, text=True).strip()), "git_revision": subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip(),
                "host_lock_sha256": hashlib.sha256((ROOT / "Cargo.lock").read_bytes()).hexdigest(),
                "guest_lock_sha256": hashlib.sha256((ROOT / "benchmarks/stf/sp1/Cargo.lock").read_bytes()).hexdigest(),
                "threads": args.threads, "worker_environment": {k: v for k, v in env.items() if k.startswith("SP1_WORKER_") or k in ("RAYON_NUM_THREADS", "TOKIO_WORKER_THREADS")},
                "samples": args.samples, "summary": summary, "rows": rows}
    (args.output / "summary.json").write_text(json.dumps(artifact, indent=2)+"\n")
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
