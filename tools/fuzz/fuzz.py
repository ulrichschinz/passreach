#!/usr/bin/env python3
# SPDX-FileCopyrightText: PassReach contributors
# SPDX-License-Identifier: MPL-2.0
"""Builds and runs the fuzz targets of every crate (SEC-01, ADR 0760).

  fuzz.py run --seconds N [--jobs J] [--only CRATE[/TARGET]] [--skip CRATE]
              [--report FILE]
  fuzz.py known               every committed reproducer of an open bug still fails
  fuzz.py minimise [--only CRATE[/TARGET]]
                              shrink what the runs found into the committed corpus
  fuzz.py unpack CRATE/TARGET DIR
  fuzz.py pack CRATE/TARGET DIR
                              the committed corpus as files, and back
  fuzz.py cat CRATE/TARGET    its inputs and the seeds from the spec vectors on
                              stdout, each after its length (4 bytes)
  fuzz.py plants --seconds N [--only PLANT]
                              every planted bug (plants.toml) is found
  fuzz.py check               the table names every target, the lockfiles only vetted packages

`run` fails when a target does not build, crashes, leaks, runs into a limit,
does not execute anything or leaves an input behind. PR_FUZZ_NIGHTLY names
the dated nightly (the justfile sets it). Everything a run writes is below
target/fuzz/<crate>/<target>/: corpus/, artifacts/ and log. The committed
corpus (crates/<crate>/fuzz/corpus/<target>.tar.xz) is only read; `minimise`
rewrites it, except for the inputs named keep-*.
"""

import argparse
import base64
import concurrent.futures
import contextlib
import datetime
import io
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import tomllib

ROOT = pathlib.Path(__file__).resolve().parents[2]
OUT = ROOT / "target" / "fuzz"
BUILD = OUT / "build"
# One input may take this long, a process may use this much memory.
LIMITS = ["-timeout=30", "-rss_limit_mb=2048"]


def die(message):
    sys.exit(f"fuzz: FAIL: {message}")


def table():
    """The target table, checked against the fuzz crates on disk."""
    with open(ROOT / "tools/fuzz/targets.toml", "rb") as f:
        crates = tomllib.load(f)
    on_disk = {p.parent.parent.name for p in ROOT.glob("crates/*/fuzz/Cargo.toml")}
    if on_disk != set(crates):
        die(f"targets.toml and crates/*/fuzz differ: {sorted(on_disk ^ set(crates))}")
    for crate, entry in crates.items():
        with open(fuzz_dir(crate) / "Cargo.toml", "rb") as f:
            bins = tomllib.load(f)["bin"]
        found = {b["name"] for b in bins if b["path"].startswith("fuzz_targets/")}
        if found != set(entry["targets"]):
            die(f"targets.toml and the binaries of {crate} differ: "
                f"{sorted(found ^ set(entry['targets']))}")
    return crates


def locked(path):
    """The third-party packages of a lockfile, with their checksums."""
    with open(path, "rb") as f:
        return {(p["name"], p["version"], p.get("checksum"))
                for p in tomllib.load(f)["package"] if "source" in p}


def check(_args):
    """The table, and that the fuzz workspaces bring in nothing unvetted.

    `just vet` covers three lockfiles; the other fuzz workspaces may only
    lock what is in one of them (ADR 0760).
    """
    crates = table()
    vetted = locked(ROOT / "Cargo.lock").union(
        *(locked(fuzz_dir(c) / "Cargo.lock") for c in ("pr-crypto", "pr-format")))
    for crate in crates:
        more = sorted(p[:2] for p in locked(fuzz_dir(crate) / "Cargo.lock") - vetted)
        if more:
            die(f"crates/{crate}/fuzz/Cargo.lock has packages no vetted lockfile has: {more}")
    read_plants(crates)
    print(f"fuzz: {sum(len(e['targets']) for e in crates.values())} targets in "
          f"{len(crates)} crates, no unvetted package.")


def fuzz_dir(crate):
    return ROOT / "crates" / crate / "fuzz"


def archive(crate, target):
    """The committed corpus of a target: one archive, not hundreds of files."""
    return fuzz_dir(crate) / "corpus" / f"{target}.tar.xz"


def read_corpus(crate, target):
    """The committed inputs of a target by name; none if it has no corpus."""
    path = archive(crate, target)
    if not path.exists():
        return {}
    with tarfile.open(path, "r:xz") as tar:
        return {m.name: tar.extractfile(m).read() for m in tar if m.isfile()}


def write_corpus(crate, target, inputs):
    """Packs inputs; the same inputs always give the same archive."""
    path = archive(crate, target)
    path.parent.mkdir(parents=True, exist_ok=True)
    with tarfile.open(path, "w:xz", format=tarfile.USTAR_FORMAT, preset=9) as tar:
        for name, data in sorted(inputs.items()):
            member = tarfile.TarInfo(name)
            member.size = len(data)
            tar.addfile(member, io.BytesIO(data))
    print(f"fuzz: {crate}/{target}: {len(inputs)} inputs, "
          f"{sum(map(len, inputs.values()))} bytes, packed {path.stat().st_size}")


def unpack_into(crate, target, directory):
    """Writes the committed inputs as files into an emptied directory."""
    shutil.rmtree(directory, ignore_errors=True)
    directory.mkdir(parents=True)
    for name, data in read_corpus(crate, target).items():
        if "/" in name or name.startswith("."):
            die(f"{archive(crate, target)}: bad name {name!r}")
        (directory / name).write_bytes(data)
    return directory


def read_files(directory):
    return {f.name: f.read_bytes() for f in directory.iterdir()}


def one_target(name):
    return select(table(), [name], [])[0]


def unpack(args):
    if args.dir.exists() and any(args.dir.iterdir()):
        die(f"{args.dir} is not empty")
    unpack_into(*one_target(args.target), args.dir)


def pack(args):
    write_corpus(*one_target(args.target), read_files(args.dir))


def format_seeds(crate, target):
    """The spec vectors a run of a pr-format target starts from as well."""
    with tempfile.TemporaryDirectory(prefix="pr-fuzz-") as tmp:
        subprocess.run([sys.executable, "-I", fuzz_dir(crate) / "make-seeds.py", tmp],
                       check=True, stdout=subprocess.DEVNULL)
        seeds = pathlib.Path(tmp) / target
        return read_files(seeds) if seeds.is_dir() else {}


def cat(args):
    crate, target = one_target(args.target)
    inputs = read_corpus(crate, target)
    if table()[crate].get("prepare") == "format-seeds":
        inputs |= format_seeds(crate, target)
    for _, data in sorted(inputs.items()):
        sys.stdout.buffer.write(len(data).to_bytes(4, "big") + data)


def select(crates, only, skip):
    """(crate, target) pairs of --only (all if empty) without --skip."""
    pairs = [(c, t) for c, e in sorted(crates.items()) for t in sorted(e["targets"])]
    names = {c for c, _ in pairs} | {f"{c}/{t}" for c, t in pairs}
    for name in only + skip:
        if name not in names:
            die(f"no such crate or target: {name}")

    def hit(pair, names):
        return pair[0] in names or "/".join(pair) in names

    chosen = [p for p in pairs if (not only or hit(p, only)) and not hit(p, skip)]
    return chosen or die("nothing to run")


def nightly():
    return os.environ.get("PR_FUZZ_NIGHTLY") or die("set PR_FUZZ_NIGHTLY to the dated nightly")


def cargo(*args, env=None):
    done = subprocess.run(["cargo", f"+{nightly()}", *map(str, args)], cwd=ROOT, env=env)
    if done.returncode != 0:
        die(f"cargo {' '.join(map(str, args))} failed")


def binary(crate, target):
    return OUT / crate / "bin" / target


def build(crate, targets):
    """Builds a crate's targets into the shared build directory.

    Targets of different crates have the same names, so each binary is copied
    to its own place before the next crate is built.
    """
    manifest = fuzz_dir(crate) / "Cargo.toml"
    # cargo-fuzz has no --locked: check first that the lockfile is current.
    done = subprocess.run(
        ["cargo", f"+{nightly()}", "metadata", "--locked", "--format-version", "1",
         "--manifest-path", manifest], cwd=ROOT, stdout=subprocess.DEVNULL)
    if done.returncode != 0:
        die(f"{manifest.relative_to(ROOT).with_suffix('.lock')} is not current")
    # A prebuilt cargo-fuzz (CI) is a musl binary and would build for musl,
    # which has no address sanitizer: name the toolchain's own host.
    version = subprocess.run(["rustc", f"+{nightly()}", "-vV"], text=True,
                             capture_output=True, check=True).stdout
    host = re.search(r"^host: (.*)$", version, re.M).group(1)
    # SQLite with -O3 and the address sanitizer takes GCC many minutes.
    cargo("fuzz", "build", "--fuzz-dir", fuzz_dir(crate), "-O", "-a",
          "--target", host, "--target-dir", BUILD, env={**os.environ, "CFLAGS": "-O1"})
    for t in targets:
        binary(crate, t).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(BUILD / host / "release" / t, binary(crate, t))


def prepare(crate, how):
    """Writes the generated seeds of a crate; returns extra environment."""
    seeds = OUT / crate / "seeds"
    shutil.rmtree(seeds, ignore_errors=True)
    seeds.mkdir(parents=True)
    env = {}
    if how is None:
        return env
    if how == "format-seeds":
        subprocess.run([sys.executable, "-I", fuzz_dir(crate) / "make-seeds.py", seeds],
                       cwd=fuzz_dir(crate), check=True, stdout=subprocess.DEVNULL)
        return env
    chain = OUT / crate / "chain.bin"
    if how == "vault-seeds" and chain.exists():
        # Keep the chain of an earlier run: the corpus was built against it.
        env["PR_VAULT_FUZZ_CHAIN"] = str(chain)
    cargo("run", "--locked", "--release", "--target-dir", BUILD, "--manifest-path",
          fuzz_dir(crate) / "Cargo.toml", "--bin", "seeds", "--", seeds,
          env={**os.environ, **env})
    if how == "vault-seeds" and not chain.exists():
        shutil.copy2(seeds / "chain.bin", chain)
        env["PR_VAULT_FUZZ_CHAIN"] = str(chain)
    return env


def environment(extra):
    # As cargo-fuzz sets it for its own runs.
    # Short allocation stacks: the address sanitizer keeps every different one
    # for ever, and long runs of recursive parsers met the memory limit that way.
    return {**os.environ, "ASAN_OPTIONS": "detect_odr_violation=0:malloc_context_size=2", **extra}


@contextlib.contextmanager
def scratch_env(env):
    """The environment with a private TMPDIR, in memory where there is any."""
    shm = "/dev/shm" if os.path.isdir("/dev/shm") else None
    with tempfile.TemporaryDirectory(prefix="pr-fuzz-", dir=shm) as tmp:
        yield {**env, "TMPDIR": tmp}


def annotate(name, problem, log, artifacts):
    """A finding as GitHub annotations: they are readable without the job log."""
    def error(text):
        text = text.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")
        print(f"::error title=fuzz {name}::{text}", flush=True)

    lines = [x for x in log.splitlines() if not re.match(r"#\d+\s", x)]
    error(problem + "\n" + "\n".join(lines[-40:])[-3000:])
    for path in sorted(artifacts.iterdir())[:2]:
        data = path.read_bytes()
        text = base64.b64encode(data).decode() if len(data) <= 2500 else "too long for here"
        error(f"{path.name}, {len(data)} bytes, base64: {text}")


def run_one(crate, target, entry, seconds, env):
    """Runs one target; returns its report row and problem (None if clean)."""
    out = OUT / crate / target
    corpus, artifacts, log = out / "corpus", out / "artifacts", out / "log"
    if artifacts.exists() and any(artifacts.iterdir()):
        # Findings of an earlier run stay, but do not count again.
        stamp = datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
        artifacts.rename(out / f"artifacts-before-{stamp}")
    corpus.mkdir(parents=True, exist_ok=True)
    artifacts.mkdir(exist_ok=True)
    committed = unpack_into(crate, target, out / "committed")
    seeds = OUT / crate / "seeds" / target
    dirs = [corpus, committed] + ([seeds] if seeds.is_dir() else [])
    with open(log, "wb") as f, scratch_env(env) as env:
        code = subprocess.run(
            [binary(crate, target), f"-artifact_prefix={artifacts}/", *LIMITS,
             f"-max_total_time={seconds}", f"-max_len={entry['targets'][target]}",
             "-print_final_stats=1", *entry.get("flags", []), *dirs],
            cwd=ROOT, env=env, stdout=f, stderr=subprocess.STDOUT).returncode
    text = log.read_text(errors="replace")
    left = len(list(artifacts.iterdir()))

    def last(pattern):
        found = re.findall(pattern, text, re.M)
        return found[-1] if found else "?"

    runs = last(r"^Done (\d+) runs")
    problem = None
    if code != 0:
        problem = f"exit {code}: {last(r'(?:panicked at|ERROR: ).*')}"
    elif runs in ("?", "0"):
        problem = "executed nothing"
    elif left:
        problem = f"left {left} input(s) in artifacts/"
    row = (f"{crate}/{target}", last(r"^stat::number_of_executed_units: *(\d+)"),
           last(r"^stat::average_exec_per_sec: *(\d+)"), last(r"^#\d+.* cov: (\d+)"),
           last(r"^#\d+.* ft: (\d+)"), last(r"^#\d+.* corp: (\S+)"),
           last(r"^stat::peak_rss_mb: *(\d+)"), str(code), str(left))
    print(f"fuzz: {crate}/{target}: {problem or f'{runs} runs, clean'}", flush=True)
    if problem and os.environ.get("GITHUB_ACTIONS"):
        annotate(f"{crate}/{target}", problem, text, artifacts)
    return row, problem


def report(path, rows, seconds, jobs, started):
    def git(*args):
        return subprocess.run(["git", *args], cwd=ROOT, text=True,
                              capture_output=True).stdout.strip()

    dirty = " with local changes" if git("status", "--porcelain", "-uno") else ""
    lines = [
        f"## {started:%Y-%m-%d}: {len(rows)} targets, {seconds} s each",
        "",
        f"Commit `{git('rev-parse', '--short=8', 'HEAD')}`{dirty}, `{nightly()}`, {jobs} at a time, "
        f"{started:%H:%MZ} to {datetime.datetime.now(datetime.timezone.utc):%H:%MZ}.",
        "",
        "| Target | Executions | exec/s | cov | ft | Corpus | Peak RSS MB | Exit | Findings |",
        "|---|---:|---:|---:|---:|---|---:|---:|---:|",
        *("| " + " | ".join(r) + " |" for r in rows),
    ]
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join(lines) + "\n")


def run(args):
    crates = table()
    pairs = select(crates, args.only, args.skip)
    jobs = args.jobs or os.cpu_count() or 1
    started = datetime.datetime.now(datetime.timezone.utc)
    envs = {}
    for crate in dict.fromkeys(c for c, _ in pairs):
        print(f"fuzz: building {crate}", flush=True)
        build(crate, [t for c, t in pairs if c == crate])
        envs[crate] = environment(prepare(crate, crates[crate].get("prepare")))
    print(f"fuzz: {len(pairs)} targets, {args.seconds} s each, {jobs} at a time", flush=True)
    with concurrent.futures.ThreadPoolExecutor(jobs) as pool:
        results = list(pool.map(
            lambda p: run_one(*p, crates[p[0]], args.seconds, envs[p[0]]), pairs))
    report(args.report, [r for r, _ in results], args.seconds, jobs, started)
    print(f"fuzz: report in {args.report}")
    failed = [f"{r[0]} ({p})" for r, p in results if p]
    if failed:
        die(f"{len(failed)} of {len(pairs)} targets, see target/fuzz/<crate>/<target>/: "
            + "; ".join(failed))
    print(f"fuzz: all {len(pairs)} targets ran {args.seconds} s without a finding.")


def known(_args):
    """Reproducers in crates/*/fuzz/known/<target>/<bug> must still fail."""
    crates = table()
    cases = sorted(ROOT.glob("crates/*/fuzz/known/*/*"))
    gone = []
    scratch = OUT / "known"
    scratch.mkdir(parents=True, exist_ok=True)
    for crate in dict.fromkeys(p.parts[-5] for p in cases):
        mine = [p for p in cases if p.parts[-5] == crate]
        build(crate, {p.parts[-2] for p in mine})
        base = environment(prepare(crate, crates[crate].get("prepare")))
        for p in mine:
            command = [binary(crate, p.parts[-2]), f"-artifact_prefix={scratch}/", p]
            quiet = {"cwd": ROOT, "stdout": subprocess.DEVNULL, "stderr": subprocess.DEVNULL}
            with scratch_env(base) as env:
                strict = subprocess.run(command, env={**env, "PR_FUZZ_STRICT": "1"}, **quiet)
                lenient = subprocess.run(command, env=env, **quiet)
            name = p.relative_to(ROOT)
            if lenient.returncode != 0:
                gone.append(f"{name}: fails although the bug is listed as known")
            elif strict.returncode == 0:
                gone.append(f"{name}: no longer fails; remove it and its known(..) exemption")
            else:
                print(f"fuzz: still open: {name}")
    if gone:
        die("; ".join(gone))


def read_plants(crates):
    """The planted bugs, checked against the code they change."""
    with open(ROOT / "tools/fuzz/plants.toml", "rb") as f:
        plants = tomllib.load(f)
    for name, plant in plants.items():
        crate, _, target = plant["target"].partition("/")
        if target not in crates.get(crate, {"targets": ()})["targets"]:
            die(f"plants.toml: {name}: no such target: {plant['target']}")
        found = (ROOT / plant["file"]).read_text().count(plant["old"])
        if found != 1:
            die(f"plants.toml: {name}: `old` occurs {found} times in {plant['file']}")
    return plants


def plants(args):
    """Every planted bug must be found; the work tree is never changed."""
    chosen = read_plants(table())
    for name in args.only:
        if name not in chosen:
            die(f"no such plant: {name}")
    copy = OUT / "plants"
    tree = copy / "tree"
    shutil.rmtree(tree, ignore_errors=True)
    listed = subprocess.run(["git", "ls-files", "-z"], cwd=ROOT, check=True,
                            capture_output=True).stdout
    for name in filter(None, listed.decode().split("\0")):
        if (ROOT / name).is_file():
            (tree / name).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(ROOT / name, tree / name)
    # Third-party crates are built once, for the copy and the work tree.
    BUILD.mkdir(parents=True, exist_ok=True)
    (tree / "target" / "fuzz").mkdir(parents=True)
    (tree / "target" / "fuzz" / "build").symlink_to(BUILD)
    missed = []
    for name, plant in chosen.items():
        if args.only and name not in args.only:
            continue
        file = tree / plant["file"]
        honest = file.read_text()
        out = tree / "target" / "fuzz" / plant["target"]
        shutil.rmtree(out, ignore_errors=True)
        file.write_text(honest.replace(plant["old"], plant["new"]))
        log = copy / f"{name}.log"
        try:
            with open(log, "wb") as f:
                subprocess.run([sys.executable, "-I", tree / "tools/fuzz/fuzz.py", "run", "--only",
                                plant["target"], "--seconds", str(args.seconds)],
                               cwd=tree, stdout=f, stderr=subprocess.STDOUT)
        finally:
            file.write_text(honest)
        if not (out / "log").exists():
            die(f"{name}: does not build, see {log.relative_to(ROOT)}")
        text = (out / "log").read_text(errors="replace")
        # A finding is a failed oracle, not a timeout or a memory limit.
        why = re.search(r"panicked at .*\n(.*)", text)
        if why:
            print(f"fuzz: {name}: found: {why.group(1)[:200]}", flush=True)
        else:
            print(f"fuzz: {name}: NOT FOUND by {plant['target']}", flush=True)
            missed.append(name)
    if missed:
        die(f"planted bugs nobody noticed: {', '.join(missed)}")


def minimise(args):
    crates = table()
    for crate, target in select(crates, args.only, args.skip):
        work = OUT / crate / target / "corpus"
        if not binary(crate, target).exists() or not work.is_dir():
            die(f"{crate}/{target}: run it first")
        committed = unpack_into(crate, target, OUT / crate / target / "committed")
        fresh = OUT / crate / target / "minimised"
        shutil.rmtree(fresh, ignore_errors=True)
        fresh.mkdir()
        # The smallest set found that covers the same edges.
        with scratch_env(environment({})) as env:
            done = subprocess.run(
                [binary(crate, target), "-set_cover_merge=1", *LIMITS,
                 f"-max_len={args.max_len}", fresh, committed, work],
                cwd=ROOT, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        if done.returncode != 0:
            die(f"{crate}/{target}: the merge failed")
        inputs = read_files(fresh)
        if crates[crate].get("prepare") == "format-seeds":
            # Every run gets the spec vectors anyway (`prepare`).
            known_already = set(format_seeds(crate, target).values())
            inputs = {n: d for n, d in inputs.items() if d not in known_already}
        kept = {n: d for n, d in read_files(committed).items() if n.startswith("keep-")}
        write_corpus(crate, target, inputs | kept)


def main():
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(required=True)
    p = commands.add_parser("run")
    p.add_argument("--seconds", type=int, required=True)
    p.add_argument("--jobs", type=int, default=0, help="targets at a time (0: one per core)")
    p.add_argument("--report", type=pathlib.Path, default=OUT / "report.md")
    p.set_defaults(call=run)
    m = commands.add_parser("minimise")
    m.add_argument("--max-len", type=int, default=2048, help="largest input to keep")
    m.set_defaults(call=minimise)
    for c in (p, m):
        c.add_argument("--only", action="append", default=[], metavar="CRATE[/TARGET]")
        c.add_argument("--skip", action="append", default=[], metavar="CRATE[/TARGET]")
    w = commands.add_parser("plants")
    w.add_argument("--seconds", type=int, default=120)
    w.add_argument("--only", action="append", default=[], metavar="PLANT")
    w.set_defaults(call=plants)
    for name, call in (("unpack", unpack), ("pack", pack), ("cat", cat)):
        c = commands.add_parser(name)
        c.add_argument("target", metavar="CRATE/TARGET")
        if name != "cat":
            c.add_argument("dir", type=pathlib.Path)
        c.set_defaults(call=call)
    commands.add_parser("known").set_defaults(call=known)
    commands.add_parser("check").set_defaults(call=check)
    args = parser.parse_args()
    args.call(args)


if __name__ == "__main__":
    main()
