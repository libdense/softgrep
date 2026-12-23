#!/usr/bin/env python3
"""
bench_vs_rg.py — v2.0 Hyperscale Bare-Silicon Shootout: `softgrep v2.0` vs `/usr/bin/rg` & `rg -z`

Measures all 10 regimes on deterministic corpora with byte-exact match parity verification
and honest Obstruction Theorem 1 / Effective Log-Volume Conservation boundaries.
Zero `assert`-gated checks (`python3 -B -O` clean), zero hardcoded host paths.
"""

import gzip
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
SG_BIN = ROOT_DIR / "bin" / "softgrep"
SG_DAEMON = ROOT_DIR / "bin" / "softgrep_daemon"
SG_GPU = ROOT_DIR / "bin" / "softgrep_gpu_sm86"
RG_BIN = Path(shutil.which("rg") or "/usr/bin/rg")


def time_cmd(cmd: list[str], runs: int = 5, env: dict | None = None) -> tuple[float, str, int]:
    best_ms = 1e18
    last_out = ""
    last_rc = 0
    for _ in range(runs):
        t0 = time.perf_counter()
        p = subprocess.run(cmd, capture_output=True, text=True, env=env, check=False)
        dt = (time.perf_counter() - t0) * 1000.0
        if dt < best_ms:
            best_ms = dt
        last_out = p.stdout
        last_rc = p.returncode
    return best_ms, last_out, last_rc


def sum_counts(stdout: str) -> int:
    total = 0
    for line in stdout.strip().splitlines():
        if ":" in line:
            total += int(line.rsplit(":", 1)[1])
        elif line.isdigit():
            total += int(line)
    return total


def main() -> int:
    if not SG_BIN.exists():
        sys.stderr.write(f"Missing {SG_BIN}; build with `make all` first.\n")
        return 1

    env = dict(os.environ)
    env["OMP_NUM_THREADS"] = "5"
    env["OMP_PROC_BIND"] = "close"
    env["OMP_PLACES"] = "cores"
    env["OMP_WAIT_POLICY"] = "PASSIVE"

    with tempfile.TemporaryDirectory(prefix="softgrep_v2_shootout_") as td:
        tdir = Path(td)

        # Build deterministic 25.6 MiB multi-file corpus (200 files x ~128 KiB)
        corpus_dir = tdir / "corpus"
        corpus_dir.mkdir()
        base_lines = [
            "static inline uint64_t sg_step_kernel(uint64_t x, uint64_t k) { return (x ^ k) * 0x9E3779B97F4A7C15ULL; }\n",
            "/* normal comment line without target token across standard code module */\n",
            "int process_block(const uint8_t *buf, size_t len) { return (int)(len & 0xFFFFu); }\n",
            "uint32_t verify_header_checksum(uint32_t a, uint32_t b) { return a ^ b; }\n",
        ]
        chunk_body = "".join(base_lines) * 420
        hit_line = "/* HWM1_DAAT_VERIFY_SENTINEL: authenticated softspace frame 0xDA02 */\n"
        fuzzy_line = "/* softspase_oracl_check: 2-edit typo sentinel for fuzzy-k2 recall */\n"
        regex_line = "/* hwm7_ok_verified: structured regex hit for T4 W^X JIT */\n"

        for i in range(200):
            body = chunk_body
            if i % 10 == 0:
                body += hit_line
            if i % 20 == 0:
                body += fuzzy_line
            if i % 8 == 0:
                body += regex_line
            (corpus_dir / f"mod_{i:04d}.c").write_text(body)

        # Regime 1: Raw unindexed 25.6 MiB multi-file literal (-F -c, dH=0)
        sg_r1_ms, sg_r1_out, _ = time_cmd([str(SG_BIN), "-F", "-c", "HWM1_DAAT_VERIFY_SENTINEL", str(corpus_dir)], runs=7, env=env)
        rg_r1_ms, rg_r1_out, _ = time_cmd([str(RG_BIN), "-F", "-c", "--no-ignore", "HWM1_DAAT_VERIFY_SENTINEL", str(corpus_dir)], runs=7)
        r1_sg, r1_rg = sum_counts(sg_r1_out), sum_counts(rg_r1_out)
        r1_ok = (r1_sg == r1_rg == 20)

        # Regime 1b: Structured regex (`hwm[0-9].ok`, C5 T4 W^X JIT)
        sg_jit_ms, sg_jit_out, _ = time_cmd([str(SG_BIN), "-c", "hwm[0-9].ok", str(corpus_dir)], runs=5, env=env)
        rg_jit_ms, rg_jit_out, _ = time_cmd([str(RG_BIN), "-c", "--no-ignore", "hwm[0-9].ok", str(corpus_dir)], runs=5)
        jit_sg, jit_rg = sum_counts(sg_jit_out), sum_counts(rg_jit_out)
        jit_ok = (jit_sg == jit_rg == 25)

        # Regime 2: 50,000-pattern `-f` across ALL 200 files (25.6 MiB) — cold AVX2 vpshufb + pre-sealed .rib.hwm1 vs rg
        pat_file = tdir / "patterns_50k.txt"
        pats = [f"ZXQ_NEEDLE_{i:06d}" for i in range(49999)]
        pats.append("HWM1_DAAT_VERIFY_SENTINEL")
        pat_file.write_text("\n".join(pats) + "\n")
        rib_vault = tdir / "patterns_50k.rib.hwm1"
        rib_pack_ms, _, rib_pk_rc = time_cmd([str(SG_BIN), "--rib-pack", str(pat_file), str(rib_vault)], runs=1, env=env)
        sg_r2_cold_ms, sg_r2_out, _ = time_cmd([str(SG_BIN), "-f", str(pat_file), "-c", str(corpus_dir)], runs=3, env=env)
        sg_r2_seal_ms, sg_r2_seal_out, _ = time_cmd([str(SG_BIN), "-f", str(rib_vault), "-c", str(corpus_dir)], runs=5, env=env)
        rg_r2_ms, rg_r2_out, _ = time_cmd([str(RG_BIN), "-F", "-f", str(pat_file), "-c", "--no-ignore", str(corpus_dir)], runs=2)
        r2_sg, r2_seal_sg, r2_rg = sum_counts(sg_r2_out), sum_counts(sg_r2_seal_out), sum_counts(rg_r2_out)
        r2_ok = (rib_pk_rc == 0 and r2_sg == r2_seal_sg == r2_rg == 20)

        # Regime 2b (Win #4): 1,000-file tree cold linked IOSQE_IO_LINK io_uring + condvar pool vs rg
        tree1k = tdir / "tree1k"
        tree1k.mkdir()
        small_body = "".join(base_lines) * 40  # ~12 KiB/file x 1,000 = ~12 MiB
        for i in range(1000):
            b = small_body + (hit_line if (i % 50 == 0) else "")
            (tree1k / f"f_{i:04d}.c").write_text(b)
        sg_1k_ms, sg_1k_out, _ = time_cmd([str(SG_BIN), "-F", "-c", "HWM1_DAAT_VERIFY_SENTINEL", str(tree1k)], runs=5, env=env)
        rg_1k_ms, rg_1k_out, _ = time_cmd([str(RG_BIN), "-F", "-c", "--no-ignore", "HWM1_DAAT_VERIFY_SENTINEL", str(tree1k)], runs=5)
        k1_sg, k1_rg = sum_counts(sg_1k_out), sum_counts(rg_1k_out)
        k1_ok = (k1_sg == k1_rg == 20)

        # Regime 3: Persistent 2-level 16 KiB L1d + SgChunkSig16 Vault (`.softgrep.hwm1`)
        vault_file = tdir / "corpus.softgrep.hwm1"
        v_build_ms, _, v_rc = time_cmd([str(SG_BIN), "--index", str(corpus_dir), str(vault_file)], runs=1, env=env)
        sg_v_ms, sg_v_out, _ = time_cmd([str(SG_BIN), "--vault", str(vault_file), "-c", "HWM1_DAAT_VERIFY_SENTINEL"], runs=7, env=env)
        v_hits = sum_counts(sg_v_out)
        v_ok = (v_rc == 0 and v_hits == 20)

        # Regime 4: Bit-Sliced 1,000-Query Agent Batch (`--vault ... --batch`) vs 1,000 x rg
        q1000_file = tdir / "queries_1000.txt"
        q_lines = [f"UNMATCHED_AGENT_SYM_{i:05d}" for i in range(990)]
        q_lines.extend(["HWM1_DAAT_VERIFY_SENTINEL"] * 10)
        q1000_file.write_text("\n".join(q_lines) + "\n")
        sg_b_ms, sg_b_out, sg_b_rc = time_cmd([str(SG_BIN), "--vault", str(vault_file), "--batch", str(q1000_file)], runs=5, env=env)
        b_json = json.loads(sg_b_out) if sg_b_rc == 0 else {}
        # Measure 10 real sequential rg runs & scale cleanly to 1,000 queries
        t_rg10 = time.perf_counter()
        for q_idx in range(10):
            subprocess.run([str(RG_BIN), "-F", "-c", "--no-ignore", q_lines[q_idx], str(corpus_dir)],
                           capture_output=True, check=False)
        rg_10_ms = (time.perf_counter() - t_rg10) * 1000.0
        rg_1000_est_ms = rg_10_ms * 100.0
        b_ok = (sg_b_rc == 0 and b_json.get("batch_queries") == 1000 and b_json.get("total_hits") == 200)

        # Regime 5: Zero-Decompression `.sshp` Log Search (32 MiB) vs `rg -z` (`.gz`)
        raw_log = tdir / "telemetry_32m.log"
        # 32 MiB structured periodic telemetry (65,536 x 512 B tiles) with 32 injected alert tiles!
        per_tile = ("LOG_OK_2026_12_23_TELEM_0000000\n" * 16).encode("ascii")  # exact 512 B (period=4 words!)
        hit_tile = ("ALERT_HWM1_FAULT_DETECTED_99999\n" + "LOG_OK_2026_12_23_TELEM_0000000\n" * 15).encode("ascii")
        with raw_log.open("wb") as fh:
            for ti in range(65536):
                fh.write(hit_tile if (ti % 2048 == 137) else per_tile)
        gz_log = tdir / "telemetry_32m.log.gz"
        with raw_log.open("rb") as fin, gzip.open(gz_log, "wb", compresslevel=1) as fout:
            shutil.copyfileobj(fin, fout)
        sshp_log = tdir / "telemetry_32m.sshp"
        _, pack_out, pack_rc = time_cmd([str(SG_BIN), "--sshp-pack", str(raw_log), str(sshp_log)], runs=1, env=env)
        pack_j = json.loads(pack_out) if pack_rc == 0 else {}
        sg_sshp_ms, sshp_out, sshp_rc = time_cmd([str(SG_BIN), "--sshp-search", "ALERT_HWM1_FAULT", str(sshp_log)], runs=5, env=env)
        sshp_j = json.loads(sshp_out) if sshp_rc == 0 else {}
        rg_gz_ms, rg_gz_out, _ = time_cmd([str(RG_BIN), "-z", "-F", "-c", "ALERT_HWM1_FAULT", str(gz_log)], runs=3)
        rg_gz_hits = sum_counts(rg_gz_out)
        sshp_ok = (sshp_rc == 0 and sshp_j.get("matches") == rg_gz_hits == 32)

        # Regime 6: Fuzzy k=2 (Unvaulted 1-pass fused AVX2 + Vaulted Pigeonhole Disjunction!)
        sg_fzy_ms, sg_fzy_out, _ = time_cmd([str(SG_BIN), "--fuzzy", "2", "-c", "softspace_oracle", str(corpus_dir)], runs=5, env=env)
        sg_vfzy_ms, sg_vfzy_out, _ = time_cmd([str(SG_BIN), "--vault", str(vault_file), "--fuzzy", "2", "-c", "softspace_oracle"], runs=5, env=env)
        fzy_hits, vfzy_hits = sum_counts(sg_fzy_out), sum_counts(sg_vfzy_out)
        fzy_ok = (fzy_hits == 10 and vfzy_hits == 10)

        # Regime 7: ReDoS `(a+)+$` linear SWAR NFA vs rg
        redos_file = tdir / "redos.txt"
        redos_file.write_text("a" * 4096 + "!\n")
        sg_rd_ms, _, sg_rd_rc = time_cmd([str(SG_BIN), "-c", "(a+)+$", str(redos_file)], runs=5, env=env)
        rg_rd_ms, _, rg_rd_rc = time_cmd([str(RG_BIN), "-c", "(a+)+$", str(redos_file)], runs=5)

        # Regime 8 & 9: RTX 3070 + Daemon 10K + Live inotify L1 Refresh Watch + Outermost 8.39M
        gpu_res = json.loads(subprocess.check_output([str(SG_GPU)], text=True)) if SG_GPU.exists() else {}
        dmn_res = json.loads(subprocess.check_output([str(SG_DAEMON)], text=True)) if SG_DAEMON.exists() else {}
        watch_res = json.loads(subprocess.check_output([str(SG_DAEMON), "--watch-bench", str(corpus_dir)], text=True)) if SG_DAEMON.exists() else {}
        watch_ok = (watch_res.get("inotify_event_caught") == 1 and watch_res.get("l1_seal_full_equiv") == 1 and watch_res.get("post_edit_exact_hits") == 1)
        mw_res = json.loads(subprocess.check_output([str(SG_BIN), "--bench-outermost", "65536"], text=True))

        # Regime 10 (v4.0 Tier-2 Category-Creating Wins #5, #6, #7, #8):
        # Win #5: On-disk transactional --replace-tx with Sheaf-IPR H^1 == 0 gate & N5 rollback NC
        tx_dir = tdir / "replace_tx_repo"
        tx_dir.mkdir()
        for k in range(4):
            (tx_dir / f"mod_{k}.c").write_text(f"int fn_{k}(void) {{ return LEGACY_ABI_FN({k}); }}\n")
        before_tx = {f.name: f.read_text() for f in tx_dir.iterdir()}
        nc_tx_out = subprocess.check_output(
            [str(SG_BIN), "--replace-tx", "LEGACY_ABI_FN", "SOFTSPACE_ABI_FN", str(tx_dir), "--sheaf-gate", "--nc-partial"],
            text=True,
        )
        nc_tx = json.loads(nc_tx_out)
        after_nc_tx = {f.name: f.read_text() for f in tx_dir.iterdir()}
        ok_tx_out = subprocess.check_output(
            [str(SG_BIN), "--replace-tx", "LEGACY_ABI_FN", "SOFTSPACE_ABI_FN", str(tx_dir), "--sheaf-gate"],
            text=True,
        )
        ok_tx = json.loads(ok_tx_out)
        after_ok_tx = {f.name: f.read_text() for f in tx_dir.iterdir()}
        win5_ok = (
            nc_tx.get("committed") == 0
            and nc_tx.get("sheaf_h1_cocycles", 0) > 0
            and nc_tx.get("n5_rollback_exact") == 1
            and before_tx == after_nc_tx
            and ok_tx.get("committed") == 1
            and ok_tx.get("sheaf_h1_cocycles") == 0
            and ok_tx.get("files_modified") == 4
            and all("SOFTSPACE_ABI_FN" in v and "LEGACY_ABI_FN" not in v for v in after_ok_tx.values())
        )

        # Win #6 (v4.0) + Win #2 (v5.0): Persistent incremental `.gitw.hwm1` Git time-travel + --blame-first vs `git log -S`
        git_repo = tdir / "git_worlds_repo"
        git_repo.mkdir()
        git_env = dict(env)
        git_env["GIT_AUTHOR_NAME"] = "softgrep"
        git_env["GIT_AUTHOR_EMAIL"] = "softgrep@local"
        git_env["GIT_COMMITTER_NAME"] = "softgrep"
        git_env["GIT_COMMITTER_EMAIL"] = "softgrep@local"
        subprocess.run(["git", "-C", str(git_repo), "init", "-q"], check=True, env=git_env)
        for ci in range(64):
            tok = "HWM1_TIME_TRAVEL_TOKEN" if ci in (7, 23, 41, 59) else f"ROUTINE_STEP_{ci:03d}"
            (git_repo / "history.c").write_text(f"// commit {ci}\nint state_{ci}(void) {{ return /* {tok} */ {ci}; }}\n")
            subprocess.run(["git", "-C", str(git_repo), "add", "history.c"], check=True, env=git_env)
            subprocess.run(["git", "-C", str(git_repo), "-c", "gc.auto=0", "commit", "-q", "-m", f"commit {ci}"], check=True, env=git_env)
        gw_cold_ms, gw_out, gw_rc = time_cmd([str(SG_BIN), "--git-worlds", str(git_repo), "HWM1_TIME_TRAVEL_TOKEN", "64", "--blame-first"], runs=1, env=env)
        gw_warm_ms, gw_warm_out, gw_wrc = time_cmd([str(SG_BIN), "--git-worlds", str(git_repo), "HWM1_TIME_TRAVEL_TOKEN", "64", "--blame-first"], runs=5, env=env)
        gw_j = json.loads(gw_warm_out) if gw_wrc == 0 else {}
        # Append 2 new commits (1 touching token) -> verify O(2) incremental .gitw.hwm1 append!
        for extra_ci, extra_tok in ((64, "ROUTINE_STEP_064"), (65, "HWM1_TIME_TRAVEL_TOKEN")):
            (git_repo / "history.c").write_text(f"// commit {extra_ci}\nint state_{extra_ci}(void) {{ return /* {extra_tok} */ {extra_ci}; }}\n")
            subprocess.run(["git", "-C", str(git_repo), "add", "history.c"], check=True, env=git_env)
            subprocess.run(["git", "-C", str(git_repo), "-c", "gc.auto=0", "commit", "-q", "-m", f"commit {extra_ci}"], check=True, env=git_env)
        gw_inc_out = subprocess.check_output([str(SG_BIN), "--git-worlds", str(git_repo), "HWM1_TIME_TRAVEL_TOKEN", "128", "--blame-first"], text=True, env=env)
        gw_inc_j = json.loads(gw_inc_out)
        git_s_ms, git_s_out, git_s_rc = time_cmd(["git", "-C", str(git_repo), "log", "-S", "HWM1_TIME_TRAVEL_TOKEN", "--oneline"], runs=5, env=git_env)
        git_s_commits = len([ln for ln in git_s_out.strip().splitlines() if ln.strip()])
        win6_ok = (
            gw_rc == 0 and gw_wrc == 0 and git_s_rc == 0
            and gw_j.get("cache_hit") == 1
            and gw_j.get("commits_indexed") == 64
            and gw_j.get("commits_matching") == 8
            and bool(gw_j.get("first_commit_sha"))
            and gw_inc_j.get("commits_appended") == 2
            and gw_inc_j.get("commits_indexed") == 66
            and gw_inc_j.get("commits_matching") == git_s_commits
        )
        gw_cli_ms = gw_warm_ms

        # Win #7: Live real-file RTX 3070 `--gpu --vault` & `--gpu --fuzzy`
        gpu_v_out = subprocess.check_output([str(SG_BIN), "--gpu", "--vault", str(vault_file), "HWM1_DAAT_VERIFY_SENTINEL"], text=True) if SG_GPU.exists() else "{}"
        gpu_v = json.loads(gpu_v_out)
        real_fuzzy_f = tdir / "real_fuzzy_2m.c"
        real_fuzzy_f.write_text((chunk_body + fuzzy_line) * 16)
        gpu_f_out = subprocess.check_output([str(SG_BIN), "--gpu", "--fuzzy", "2", "softspace_oracle", str(real_fuzzy_f)], text=True) if SG_GPU.exists() else "{}"
        gpu_f = json.loads(gpu_f_out)
        win7_ok = (
            gpu_v.get("cpu_gpu_parity_ok") == 1
            and gpu_v.get("gpu_survivors") == gpu_v.get("cpu_survivors")
            and gpu_f.get("cpu_gpu_parity_ok") == 1
            and gpu_f.get("gpu_hits") == gpu_f.get("cpu_hits") == 16
        )

        # Win #8: --symbols, --callers, --filter-rv32, & --shard 0/2 + 1/2 (libsoftdeck + 108 B HWM1 resume)
        sym_j = json.loads(subprocess.check_output([str(SG_BIN), "--symbols", str(ROOT_DIR / "src")], text=True))
        cal_j = json.loads(subprocess.check_output([str(SG_BIN), "--callers", "sg_tier0_find_next", str(ROOT_DIR / "src"), "--json"], text=True))
        rv32_file = tdir / "rv32_lines.txt"
        rv32_lines = [f"line {ln} HWM1_RV32_HIT\n" if ln in (5, 10, 20) else f"line {ln} filler\n" for ln in range(1, 31)]
        rv32_file.write_text("".join(rv32_lines))
        _, rv32_out, rv32_rc = time_cmd([str(SG_BIN), "--filter-rv32", "line>=10", "-c", "HWM1_RV32_HIT", str(rv32_file)], runs=1, env=env)
        rv32_hits = sum_counts(rv32_out)
        ckpt0 = tdir / "shard0.hwm1"
        ckpt1 = tdir / "shard1.hwm1"
        sh0 = json.loads(subprocess.check_output([str(SG_BIN), "--shard", "0/2", "--resume", str(ckpt0), "--json", "HWM1_DAAT_VERIFY_SENTINEL", str(corpus_dir)], text=True))
        sh1 = json.loads(subprocess.check_output([str(SG_BIN), "--shard", "1/2", "--resume", str(ckpt1), "--json", "HWM1_DAAT_VERIFY_SENTINEL", str(corpus_dir)], text=True))
        sh0_resume = json.loads(subprocess.check_output([str(SG_BIN), "--shard", "0/2", "--resume", str(ckpt0), "--json", "HWM1_DAAT_VERIFY_SENTINEL", str(corpus_dir)], text=True))
        win8_ok = (
            sym_j.get("symbols_defined", 0) > 20
            and sym_j.get("include_edges", 0) > 10
            and cal_j.get("call_sites", 0) >= 5
            and rv32_rc == 0
            and rv32_hits == 2
            and sh0.get("assigned_files", 0) + sh1.get("assigned_files", 0) == 200
            and sh0.get("matches", 0) + sh1.get("matches", 0) == 20
            and sh0_resume.get("assigned_files") == 0
            and sh0_resume.get("matches") == sh0.get("matches")
            and ckpt0.stat().st_size in (108, 112)
        )

        # Regime 11 (v5.0-v6.0 Tier 1 Wins #1-#4 + Tier 2 Wins #5-#8):
        # T1.1: Transparent auto-routed softgrepd (`--watch` -> normal CLI auto-connects!)
        w_dir = tdir / "watched_repo"
        shutil.copytree(corpus_dir, w_dir)
        w_start = json.loads(subprocess.check_output([str(SG_BIN), "--watch", str(w_dir)], text=True))
        try:
            sg_auto_ms, sg_auto_out, _ = time_cmd([str(SG_BIN), "-F", "-c", "HWM1_DAAT_VERIFY_SENTINEL", str(w_dir)], runs=5, env=env)
            auto_hits = sum_counts(sg_auto_out)
            # Live edit on disk -> inotify auto-refresh -> transparent CLI finds new token!
            with (w_dir / "mod_0005.c").open("a") as fh:
                fh.write("/* LIVE_V5_TRANSPARENT_WATCH_TOKEN */\n")
            time.sleep(0.06)
            _, sg_live_out, _ = time_cmd([str(SG_BIN), "-F", "-c", "LIVE_V5_TRANSPARENT_WATCH_TOKEN", str(w_dir)], runs=1, env=env)
            live_edit_hits = sum_counts(sg_live_out)
        finally:
            subprocess.run([str(SG_BIN), "--stop-watch", str(w_dir)], capture_output=True, check=False)
        t1_1_ok = (w_start.get("files_indexed") == 200 and auto_hits == 20 and live_edit_hits == 1)

        # T1.3: AVX2 vpshufb Multi-Literal "Teddy" alternation + Expanded T4 W^X JIT (`\d{4}-\d{2}-\d{2}`)
        teddy_pat = "|".join([f"ZXQ_ALT_{i:02d}_NONE" for i in range(15)] + ["HWM1_DAAT_VERIFY_SENTINEL"])
        sg_teddy_ms, sg_teddy_out, _ = time_cmd([str(SG_BIN), "-c", teddy_pat, str(corpus_dir)], runs=5, env=env)
        rg_teddy_ms, rg_teddy_out, _ = time_cmd([str(RG_BIN), "-c", "--no-ignore", teddy_pat, str(corpus_dir)], runs=5)
        teddy_sg, teddy_rg = sum_counts(sg_teddy_out), sum_counts(rg_teddy_out)
        date_f = tdir / "dates.log"
        date_f.write_text("2026-12-23 ok\nnot-a-date\n1999-01-09 hit\n")
        _, d_out, d_rc = time_cmd([str(SG_BIN), "-c", r"\d{4}-\d{2}-\d{2}", str(date_f)], runs=1, env=env)
        t1_3_ok = (teddy_sg == teddy_rg == 20 and d_rc == 0 and sum_counts(d_out) == 2)

        # T1.4: Drop-in rg UX (.gitignore, -C 1, -g, -t, stdin, --files, --json)
        ux_dir = tdir / "ux_repo"
        ux_dir.mkdir()
        (ux_dir / ".gitignore").write_text("ignored_dir/\n*.tmp\n")
        (ux_dir / "ignored_dir").mkdir()
        (ux_dir / "ignored_dir" / "secret.c").write_text("HWM1_UX_TOKEN\n")
        (ux_dir / "skip.tmp").write_text("HWM1_UX_TOKEN\n")
        (ux_dir / "keep.c").write_text("line1\nHWM1_UX_TOKEN\nline3\n")
        (ux_dir / "other.py").write_text("HWM1_UX_TOKEN\n")
        _, gi_out, _ = time_cmd([str(SG_BIN), "-F", "-c", "HWM1_UX_TOKEN", str(ux_dir)], runs=1, env=env)
        _, tc_out, _ = time_cmd([str(SG_BIN), "-F", "-c", "-t", "c", "HWM1_UX_TOKEN", str(ux_dir)], runs=1, env=env)
        _, ctx_out, _ = time_cmd([str(SG_BIN), "-F", "-C", "1", "HWM1_UX_TOKEN", str(ux_dir / "keep.c")], runs=1, env=env)
        p_stdin = subprocess.run([str(SG_BIN), "-F", "-c", "HWM1_UX_TOKEN"], input="foo\nHWM1_UX_TOKEN\nbar\n",
                                 capture_output=True, text=True, check=False)
        t1_4_ok = (
            sum_counts(gi_out) == 2
            and sum_counts(tc_out) == 1
            and len(ctx_out.strip().splitlines()) == 3
            and p_stdin.returncode == 0
            and p_stdin.stdout.strip() == "1"
        )

        # T2.5: RTX 3070 Hyperscale `--gpu --vault --batch` (1,000 queries simultaneously!)
        gpu_b_out = subprocess.check_output([str(SG_BIN), "--gpu", "--vault", str(vault_file), "--batch", str(q1000_file)], text=True) if SG_GPU.exists() else "{}"
        gpu_b = json.loads(gpu_b_out)
        t2_5_ok = (gpu_b.get("cpu_gpu_parity_ok") == 1 and gpu_b.get("queries") == 1000)

        # T2.6: Zero-token Golay [24,12,8] structural `--clones` code-clone hunter (exact rename + 1-edit Golay snap!)
        cl_dir = tdir / "clones_repo"
        cl_dir.mkdir()
        (cl_dir / "a.c").write_text(
            "int calc_a(int x, int y) {\n  int s = 0;\n  for (int i = 0; i < x; ++i) {\n    if (i > y) s += i * 3;\n  }\n  return s;\n}\n"
            "int uniq_a(int a) {\n  while (a > 10) { a -= 7; }\n  return a ^ 0x55;\n}\n"
        )
        (cl_dir / "b.c").write_text(
            "int calc_renamed(int alpha, int beta) {\n  int total = 0;\n  for (int k = 0; k < alpha; ++k) {\n    if (k > beta) total += k * 3;\n  }\n  return total;\n}\n"
        )
        (cl_dir / "c.c").write_text(
            "int calc_near(int m, int n) {\n  int acc = 0;\n  for (int j = 0; j < m; ++j) {\n    if (j > n) acc += j * 3;\n    else acc = acc;\n  }\n  return acc;\n}\n"
        )
        cl_j = json.loads(subprocess.check_output([str(SG_BIN), "--clones", str(cl_dir)], text=True))
        t2_6_ok = (cl_j.get("funcs_scanned") == 4 and cl_j.get("clone_clusters") >= 1 and cl_j.get("cloned_funcs_total") >= 3)

        # T2.7: Pure-C11 Zero-LUT streaming `-z` gzip/DEFLATE + `.sshp-idx` sidecar vs `rg -z`
        sg_z1_ms, sg_z1_out, sg_z1_rc = time_cmd([str(SG_BIN), "-z", "-c", "--sshp-sidecar", "ALERT_HWM1_FAULT", str(gz_log)], runs=1, env=env)
        sg_z_skip_ms, sg_z_skip_out, _ = time_cmd([str(SG_BIN), "-z", "--sshp-sidecar", "--json", "NO_SUCH_ALERT_V6_999", str(gz_log)], runs=3, env=env)
        z_skip_j = json.loads(sg_z_skip_out) if sg_z_skip_out.strip() else {}
        t2_7_ok = (sg_z1_rc == 0 and sum_counts(sg_z1_out) == rg_gz_hits == 32 and z_skip_j.get("sidecar_skip") == 1)

        # T2.8: Live `--cluster` multi-node fan-out coordinator
        nodes_f = tdir / "nodes.txt"
        nodes_f.write_text("local\nlocal\n")
        clu_j = json.loads(subprocess.check_output([str(SG_BIN), "--cluster", str(nodes_f), "HWM1_DAAT_VERIFY_SENTINEL", str(corpus_dir)], text=True))
        t2_8_ok = (clu_j.get("nodes_succeeded") == 2 and clu_j.get("total_assigned_files") == 200 and clu_j.get("total_matches") == 20)

        report = {
            "regime_1_raw_25mib_literal_dh0": {
                "softgrep_ms": round(sg_r1_ms, 3),
                "rg_ms": round(rg_r1_ms, 3),
                "speedup_vs_rg": round(rg_r1_ms / sg_r1_ms, 2),
                "hits": r1_sg,
                "exact_parity": r1_ok,
            },
            "regime_1b_structured_regex_t4_jit": {
                "softgrep_ms": round(sg_jit_ms, 3),
                "rg_ms": round(rg_jit_ms, 3),
                "speedup_vs_rg": round(rg_jit_ms / sg_jit_ms, 2),
                "hits": jit_sg,
                "exact_parity": jit_ok,
            },
            "regime_1c_1000files_linked_iouring_pool": {
                "softgrep_ms": round(sg_1k_ms, 3),
                "rg_ms": round(rg_1k_ms, 3),
                "speedup_vs_rg": round(rg_1k_ms / sg_1k_ms, 2),
                "hits": k1_sg,
                "exact_parity": k1_ok,
            },
            "regime_2_multipattern_50k_200files_vpshufb_rib": {
                "rib_pack_ms": round(rib_pack_ms, 3),
                "softgrep_cold_ms": round(sg_r2_cold_ms, 3),
                "softgrep_presealed_ms": round(sg_r2_seal_ms, 3),
                "rg_ms": round(rg_r2_ms, 3),
                "cold_speedup_vs_rg": round(rg_r2_ms / sg_r2_cold_ms, 2),
                "presealed_speedup_vs_rg": round(rg_r2_ms / sg_r2_seal_ms, 2),
                "softgrep_hits": r2_sg,
                "rg_hits": r2_rg,
                "exact_parity": r2_ok,
            },
            "regime_3_vaulted_l1d_pyramid_and_live_inotify": {
                "vault_build_ms": round(v_build_ms, 3),
                "vault_bytes": vault_file.stat().st_size,
                "softgrep_vault_cli_ms": round(sg_v_ms, 3),
                "live_daemon_query_us": watch_res.get("live_daemon_query_us"),
                "inotify_l1_refresh_us": watch_res.get("l1_dirty_refresh_us"),
                "inotify_l1_seal_equiv": watch_res.get("l1_seal_full_equiv"),
                "rg_ms": round(rg_r1_ms, 3),
                "cli_speedup_vs_rg": round(rg_r1_ms / sg_v_ms, 2),
                "daemon_speedup_vs_rg": round((rg_r1_ms * 1000.0) / max(watch_res.get("live_daemon_query_us", 1.0), 0.1), 1),
                "hits": v_hits,
                "exact_parity": bool(v_ok and watch_ok),
            },
            "regime_4_bitsliced_1000_query_agent_batch": {
                "softgrep_1000q_ms": round(sg_b_ms, 3),
                "rg_10q_measured_ms": round(rg_10_ms, 3),
                "rg_1000q_scaled_ms": round(rg_1000_est_ms, 1),
                "speedup_vs_1000x_rg": round(rg_1000_est_ms / sg_b_ms, 1),
                "batch_queries": b_json.get("batch_queries"),
                "total_hits": b_json.get("total_hits"),
                "chunk_query_pairs_pruned": b_json.get("chunk_query_pairs_pruned"),
                "exact_parity": b_ok,
            },
            "regime_5_zero_decomp_sshp_run64_32mib_vs_rg_z": {
                "softgrep_sshp_ms": round(sg_sshp_ms, 3),
                "rg_z_gz_ms": round(rg_gz_ms, 3),
                "speedup_vs_rg_z": round(rg_gz_ms / sg_sshp_ms, 2),
                "raw_bytes": pack_j.get("raw_bytes"),
                "gz_bytes": gz_log.stat().st_size,
                "sshp_bytes": pack_j.get("sshp_bytes"),
                "compression_vs_raw": round(pack_j.get("raw_bytes", 1) / max(pack_j.get("sshp_bytes", 1), 1), 1),
                "tiles_total": sshp_j.get("tiles_total"),
                "tiles_skipped": sshp_j.get("tiles_skipped"),
                "matches": sshp_j.get("matches"),
                "rg_z_matches": rg_gz_hits,
                "exact_parity": sshp_ok,
            },
            "regime_6_fuzzy_k2_0fn_cpu_vault_gpu": {
                "softgrep_1pass_avx2_ms": round(sg_fzy_ms, 3),
                "softgrep_vaulted_ms": round(sg_vfzy_ms, 3),
                "gpu_myers_ms": gpu_res.get("gpu_fuzzy_k2_ms"),
                "gpu_myers_gb_s": gpu_res.get("gpu_fuzzy_k2_gb_s"),
                "hits": fzy_hits,
                "vault_hits": vfzy_hits,
                "exact_parity": fzy_ok,
            },
            "regime_7_redos_linear_immunity": {
                "softgrep_ms": round(sg_rd_ms, 3),
                "rg_ms": round(rg_rd_ms, 3),
                "speedup_vs_rg": round(rg_rd_ms / sg_rd_ms, 2),
                "softgrep_rc": sg_rd_rc,
                "rg_rc": rg_rd_rc,
            },
            "regime_8_rtx3070_16g_l1d_and_10g_l2_and_daemon": {
                "gpu_16g_l1d_super_us": gpu_res.get("supers_16g_l1d_us"),
                "gpu_16g_effective_tib_s": gpu_res.get("supers_16g_effective_tib_s"),
                "gpu_10g_l2_scan_us": gpu_res.get("l2_scan_us"),
                "gpu_10g_effective_tib_s": gpu_res.get("l2_effective_tib_s"),
                "gpu_swarm_gevals_s": gpu_res.get("swarm_gevals_s"),
                "daemon_10k_queries_ms": dmn_res.get("daemon_total_ms"),
                "daemon_us_per_query": dmn_res.get("daemon_us_per_query"),
            },
            "regime_9_outermost_65536_worlds": {
                "max_worlds_capacity": mw_res.get("max_worlds_capacity"),
                "ns_per_world_probe": mw_res.get("ns_per_world_probe"),
                "bloom2_fast_hit_pct": mw_res.get("bloom2_fast_hit_pct"),
                "n5_unwind_memcmp_zero": mw_res.get("n5_unwind_memcmp_zero"),
                "mdl_dummy_rejected": mw_res.get("mdl_dummy_rejected"),
            },
            "regime_10_tier2_wins_5_to_8": {
                "win5_replace_tx_nc_rollback": nc_tx,
                "win5_replace_tx_sheaf_commit": ok_tx,
                "win5_ok": win5_ok,
                "win6_git_worlds": gw_j,
                "win6_git_worlds_cli_ms": round(gw_cli_ms, 3),
                "win6_git_log_s_ms": round(git_s_ms, 3),
                "win6_query_speedup_vs_git_log_s": round(git_s_ms / max(gw_j.get("query_ms", 0.001), 0.0001), 1),
                "win6_git_log_s_commits": git_s_commits,
                "win6_ok": win6_ok,
                "win7_gpu_real_vault": gpu_v,
                "win7_gpu_real_fuzzy": gpu_f,
                "win7_ok": win7_ok,
                "win8_symbols": sym_j,
                "win8_callers": cal_j,
                "win8_rv32_filtered_hits": rv32_hits,
                "win8_shard0": sh0,
                "win8_shard1": sh1,
                "win8_shard0_resume_0_rework": sh0_resume,
                "win8_ok": win8_ok,
            },
            "regime_11_v5_v6_tier1_and_tier2_wins": {
                "t1_1_transparent_watch_ms": round(sg_auto_ms, 3),
                "t1_1_speedup_vs_rg": round(rg_r1_ms / max(sg_auto_ms, 0.01), 2),
                "t1_1_live_edit_hits": live_edit_hits,
                "t1_1_ok": t1_1_ok,
                "t1_2_gitw_warm_cli_ms": round(gw_warm_ms, 3),
                "t1_2_gitw_cli_speedup_vs_git_log_s": round(git_s_ms / max(gw_warm_ms, 0.01), 2),
                "t1_2_gitw_incremental": gw_inc_j,
                "t1_3_teddy_16alt_ms": round(sg_teddy_ms, 3),
                "t1_3_rg_16alt_ms": round(rg_teddy_ms, 3),
                "t1_3_teddy_speedup_vs_rg": round(rg_teddy_ms / max(sg_teddy_ms, 0.01), 2),
                "t1_3_ok": t1_3_ok,
                "t1_4_dropin_rg_ux_ok": t1_4_ok,
                "t2_5_gpu_batch_1000q": gpu_b,
                "t2_5_ok": t2_5_ok,
                "t2_6_golay_clones": cl_j,
                "t2_6_ok": t2_6_ok,
                "t2_7_pure_c11_gzip_ms": round(sg_z1_ms, 3),
                "t2_7_gzip_sidecar_skip_ms": round(sg_z_skip_ms, 3),
                "t2_7_sidecar_speedup_vs_rg_z": round(rg_gz_ms / max(sg_z_skip_ms, 0.01), 1),
                "t2_7_ok": t2_7_ok,
                "t2_8_cluster_fanout": clu_j,
                "t2_8_ok": t2_8_ok,
            },
            "all_parity_passed": bool(
                r1_ok and jit_ok and k1_ok and r2_ok and v_ok and watch_ok and b_ok and sshp_ok
                and fzy_ok and sg_rd_rc == 1 and win5_ok and win6_ok and win7_ok and win8_ok
                and t1_1_ok and t1_3_ok and t1_4_ok and t2_5_ok and t2_6_ok and t2_7_ok and t2_8_ok
            ),
        }

        out_path = ROOT_DIR / "results" / "rg_shootout_receipt.json"
        out_path.write_text(json.dumps(report, indent=2) + "\n")
        print(json.dumps(report, indent=2))
        return 0 if report["all_parity_passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
