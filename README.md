# VULSCAN-X

**LLM-assisted vulnerability discovery scaffold — a stage-1 bug-surfacing pipeline**

VULSCAN-X drives a small, locally-hosted language model over a codebase to
**surface candidate security findings**, then — where a sandbox toolchain is
available — attempts to validate them with PoCs, sanitizers and fuzzing. It is
designed to run as the **first stage of a pipeline**: a cheap, local model does a
broad first pass, and larger models (or humans) pick up the candidate findings it
produces and work them into confirmed bugs.

> ⚠️ **For authorized security research only.** Only run this against code you own
> or are explicitly permitted to test (e.g. a bug-bounty program whose scope you
> are inside). You are responsible for complying with all applicable laws and
> program rules.

---

## What it actually is

- **Model:** a small local model served over an **OpenAI-compatible HTTP API** —
  this repo ships a pointer to `models/smollm2-q4km.gguf` (**SmolLM2-1.7B**,
  Q4_K_M) served by **llama.cpp** or **Ollama**. Any OpenAI-compatible endpoint
  works; swap the model in `config.yaml`.
- **What it does well:** fast, broad, cheap *candidate* generation across a lot of
  files, with live progress. It is a triage/first-pass tool.
- **What it does not do:** a 1.7B quantized model will **not** autonomously find
  and weaponize zero-days in hardened production code. Treat its output as leads to
  be verified, not confirmed vulnerabilities. Validation/primitive/chain stages
  only produce results when a build + sandbox toolchain is present and a PoC
  actually reproduces.

---

## Pipeline stages

```
 Rank ──► Analyze ──► (Attempt ─► Fail ─► Learn ─► Retry) ──► Triage ──► Report
  │          │              │                                     │
 scope-    LLM static    PoC + sandbox (optional)            candidates +
 aware     analysis      validation, fuzzing                 validated bugs
```

1. **Codebase mapping** — optional sanitizer build; graph-based file ranking
   (call graph, data flow, trust boundaries, memory-op density), biased toward the
   configured `scope_paths` / `high_value_files`.
2. **Exploration** — per-file LLM analysis: a classical vuln finder plus (in
   `zero-day` mode) an assumption/invariant breaker.
3. **Learning loop** — beam search over PoC strategies; failures feed a
   success/failure pattern index that steers later attempts.
4. **Primitive extraction** — validated bugs are classified into exploit
   primitives (OOB read/write, UAF, type confusion, …).
5. **Chain construction** — primitives are combined into candidate exploit chains.
6. **Fuzzing feedback** — LLM-seeded AFL++/libFuzzer run when a harness exists.
7. **Triage & report** — CVSS severity, NVD dedup, false-positive filtering,
   novelty scoring, SHA-3 discovery commitment; JSON report + summary.

Stages 1, 3–6 degrade gracefully: if the build, Docker, or fuzzer aren't
available, those steps are skipped and findings are still reported as
**unvalidated candidates** (`triage.include_unvalidated: true`).

---

## Requirements

- **Python 3.9+** (`pip install -r requirements.txt`)
- A **local model server** exposing an OpenAI-compatible API (llama.cpp or Ollama)
- **Optional (for validation/fuzzing, Linux):** Docker, Clang/LLVM, AFL++.
  Without them the pipeline still runs and reports candidates.

Runs on **Linux and Windows**. The core analysis pass is pure Python + HTTP. The
build/validate/fuzz stages are Linux-oriented; on Windows (or when the tools are
absent) they are skipped automatically.

---

## Install

```bash
git clone https://github.com/hamzazakakhan/lucaraz.git
cd lucaraz
pip install -r requirements.txt
```

### Serve the model

**Option A — Ollama** (Linux/Windows/macOS):

```bash
# import the bundled gguf once, then serve (Ollama listens on :11434)
printf 'FROM ./models/smollm2-q4km.gguf\n' > Modelfile
ollama create smollm2-q4km -f Modelfile
ollama run smollm2-q4km   # or just `ollama serve`
# set in config: api_base http://localhost:11434/v1 , model_name smollm2-q4km
```

**Option B — llama.cpp** (Linux/Windows):

```bash
# build llama.cpp, then:
llama-server -m models/smollm2-q4km.gguf -c 4096 --port 8080
# set in config: api_base http://localhost:8080/v1 , model_name smollm2-q4km.gguf
```

> The `.gguf` is tracked via Git LFS. Run `git lfs install && git lfs pull` to
> fetch the actual weights (the working copy is a ~130-byte pointer otherwise).

---

## Usage

```bash
# Run the Coinbase cb-mpc profile (point source_dir at a local clone first)
python scaffold.py --config config_cbmpc.yaml

# Analyze an arbitrary local/remote target
python scaffold.py --target https://github.com/org/repo --name repo --language cpp

# Useful flags
python scaffold.py --config config_cbmpc.yaml --files-per-run 15   # cap files
python scaffold.py --config config_cbmpc.yaml --no-progress        # plain logs (CI)
```

Point the scanner at a **local checkout** via `source_dir` in the target config
(recommended — no cloning needed):

```yaml
targets:
  - name: "cb-mpc"
    source_dir: "/path/to/your/clone/of/cb-mpc"
    language: "cpp"
    build_system: "cmake"
    scope_paths: ["src/cbmpc/crypto/", "src/cbmpc/protocol/"]
    high_value_files: ["src/cbmpc/crypto/base_ecc.cpp"]
```

### Live progress

While running you get a live display (via `rich`) with per-phase status, a
**coverage bar, percentage, running findings count, elapsed time and ETA**. When
`rich` is absent or output is redirected (e.g. CI), it falls back to periodic
plain-text lines that still include percentage and ETA.

---

## Sandbox / PoC execution

PoC execution mode is set under `sandbox` in the config:

| `execution` | Behavior |
|-------------|----------|
| `auto` (default) | Use Docker if available **and** the runner image exists; else local only if `allow_local_exec: true`; else **skip** |
| `docker` | Require Docker + runner image, else skip |
| `local`  | Run PoCs directly on the host (requires `allow_local_exec: true`) — **not isolated** |
| `skip`   | Never execute; every finding stays an unvalidated candidate |

Model-generated PoCs are untrusted code. By default VULSCAN-X will **skip**
execution rather than run them on your host. To enable Docker-isolated validation:

```yaml
sandbox:
  execution: "auto"
  auto_build_image: true    # builds the `vulnscan-runner` image on first run
```

(Building the image needs network + a few minutes the first time.)

---

## Output

Each target writes to `output/<name>/`:

- `report_<timestamp>.json` — the findings (the pipeline hand-off)
- `summary.json` — counts by severity, validated vs. candidate, primitives, chains
- `exploit_context.json` — accumulated exploit state

Each finding looks like:

```json
{
  "bug_type": "heap-buffer-overflow",
  "location": "src/cbmpc/crypto/base_ecc.cpp:120:ecc_decode",
  "description": "...",
  "trigger": "...",
  "impact": "heap buffer overflow, potential RCE",
  "confidence": 4,
  "severity": "high",
  "cvss": 7.5,
  "validated": false,
  "candidate": true,
  "discovery_method": "classical",
  "novelty_score": 0.4,
  "commitment": { "algorithm": "SHA3-256", "hash": "…", "timestamp": "…" }
}
```

`validated: true` means a PoC reproduced in the sandbox; `candidate: true` means
it still needs downstream validation — the intended input to pipeline stage 2.

---

## Configuration reference (key fields)

```yaml
model:   { api_base, model_name, max_tokens, temperature, timeout }
agent:   { parallel_agents, files_per_run, context_window, beam_width, beam_depth }
sandbox: { execution, image, auto_build_image, allow_local_exec, sanitizers, timeout }
triage:  { min_severity, dedup_check, novelty_detection, include_unvalidated }
targets: [ { name, source_dir|url, language, build_system, scope_paths, high_value_files } ]
output:  { dir }
```

---

## Components

| Area | Files |
|------|-------|
| Orchestrator | `scaffold.py` |
| Ranking | `ranker.py` (scope-aware graph ranking) |
| Agents | `agents/vuln_finder.py`, `agents/invariant_breaker.py`, `agents/poc_writer.py`, `agents/validator.py`, `agents/primitive_extractor.py`, `agents/chain_builder.py` |
| Exploration | `exploration/beam_search.py`, `exploration/strategy_manager.py` |
| Learning | `learning/pattern_index.py` |
| Fuzzing | `fuzzing/feedback_loop.py`, `fuzzing/llm_seed_generator.py` |
| Exploit | `exploit/primitive_db.py`, `exploit/constraint_solver.py` |
| Sandbox | `sandbox/container.py`, `sandbox/builder.py`, `sandbox/state_tracker.py` |
| Triage | `triage/severity.py`, `triage/dedup.py`, `triage/filter.py` |
| Disclosure | `disclosure/commit.py` |
| Utilities | `utils/llm.py` (tolerant JSON), `utils/progress.py` (progress + ETA) |

---

## Limitations

- Output quality is bounded by the model. SmolLM2-1.7B produces noisy leads;
  expect false positives and treat findings as candidates.
- Fuzzing needs an existing/compilable harness; library targets without one skip
  the fuzzing stage.
- Coverage-guided targeted seed generation is a stub (`_find_uncovered`).
- NVD dedup requires network (and ideally an API key in `triage.nvd_api_key`).

---

## License

For research and educational purposes. Use responsibly and lawfully.
