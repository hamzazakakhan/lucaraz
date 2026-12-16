#!/usr/bin/env python3
"""VULSCAN-X — LLM-assisted vulnerability discovery scaffold

Stage-1 bug-surfacing pipeline driven by a local, OpenAI-compatible model
endpoint (e.g. SmolLM2 served by llama.cpp or Ollama). It surfaces candidate
findings for downstream models/humans to validate, and — where a sandbox
toolchain is available — attempts PoC validation, primitive extraction and
exploit-chain construction.

  Rank → Analyze → (Attempt → Fail → Learn → Retry) → Triage → Report

Usage:
    python scaffold.py --config config_cbmpc.yaml
    python scaffold.py --target <repo_url> --name foo --language cpp
"""

import argparse
import json
import os
import sys
import yaml
from datetime import datetime
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor, as_completed

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from utils.progress import ProgressReporter
from agents.vuln_finder import VulnerabilityFinder
from agents.invariant_breaker import InvariantBreaker
from agents.poc_writer import PoCWriter
from agents.validator import PoCValidator
from agents.primitive_extractor import PrimitiveExtractor
from agents.chain_builder import ChainBuilder
from exploration.beam_search import BeamSearch
from exploration.strategy_manager import StrategyManager
from learning.pattern_index import PatternIndex
from fuzzing.feedback_loop import FuzzingFeedbackLoop
from fuzzing.llm_seed_generator import LLMSeedGenerator
from exploit.primitive_db import PrimitiveDB
from exploit.constraint_solver import ConstraintSolver
from sandbox.container import ContainerManager
from sandbox.builder import TargetBuilder
from sandbox.state_tracker import StateTracker
from triage.severity import SeverityClassifier
from triage.dedup import DedupChecker
from triage.filter import FalsePositiveFilter
from disclosure.commit import SHA3Committer
from ranker import GraphRanker


class VulscanX:
    """Main orchestrator — closed-loop zero-day discovery system."""

    def __init__(self, config_path: str = "config.yaml"):
        with open(config_path) as f:
            self.config = yaml.safe_load(f)

        self.model_cfg = self.config["model"]
        self.agent_cfg = self.config["agent"]
        self.mode = self.config.get("mode", "standard")
        self.output_dir = Path(self.config["output"]["dir"])
        self.output_dir.mkdir(parents=True, exist_ok=True)

        # Core agents
        self.finder = VulnerabilityFinder(self.model_cfg, self.agent_cfg)
        self.invariant_breaker = InvariantBreaker(self.model_cfg, self.agent_cfg)
        self.poc_writer = PoCWriter(self.model_cfg, self.agent_cfg)
        self.validator = PoCValidator(self.config["sandbox"])
        self.primitive_extractor = PrimitiveExtractor(self.model_cfg)
        self.chain_builder = ChainBuilder(self.model_cfg)

        # Learning system
        self.pattern_index = PatternIndex(
            self.config["learning"]["failure_db"],
            self.config["learning"]["success_db"],
        )

        # Exploration
        self.beam = BeamSearch(
            width=self.agent_cfg["beam_width"],
            depth=self.agent_cfg["beam_depth"],
        )
        self.strategy_mgr = StrategyManager(self.model_cfg, self.pattern_index)

        # Fuzzing
        self.fuzz_loop = FuzzingFeedbackLoop(self.config["fuzzing"])
        self.seed_gen = LLMSeedGenerator(self.model_cfg)

        # Exploit construction
        self.primitive_db = PrimitiveDB()
        self.constraint_solver = ConstraintSolver(self.model_cfg)

        # Infrastructure
        self.container_mgr = ContainerManager(self.config["sandbox"])
        self.builder = TargetBuilder(self.config["sandbox"])
        self.state_tracker = StateTracker()

        # Triage
        self.classifier = SeverityClassifier()
        self.dedup = DedupChecker(self.config["triage"].get("nvd_api_key", ""))
        self.fp_filter = FalsePositiveFilter(
            self.model_cfg,
            include_unvalidated=self.config["triage"].get("include_unvalidated", True),
        )
        self.committer = SHA3Committer()

        # Graph-based ranking
        self.ranker = GraphRanker(self.model_cfg)

        # Runtime options (overridable from main()).
        self.show_progress = True

        print(f"  VULSCAN-X initialized | Mode: {self.mode} | Model: {self.model_cfg.get('model_name')}")

    def check_endpoint(self) -> bool:
        """Preflight: confirm the model endpoint answers. Non-fatal but visible."""
        try:
            self.finder.client.chat.completions.create(
                model=self.model_cfg["model_name"],
                messages=[{"role": "user", "content": "ping"}],
                max_tokens=1,
                timeout=min(self.model_cfg.get("timeout", 120), 30),
            )
            return True
        except Exception as e:
            print(f"  WARNING: model endpoint {self.model_cfg.get('api_base')} not reachable: "
                  f"{str(e)[:160]}")
            print("  The pipeline will run but every LLM call will fail "
                  "(expect an empty report). Start your model server first.")
            return False

    def run_target(self, target_cfg: dict):
        """Full pipeline against a single target, with live progress + ETA."""
        name = target_cfg["name"]
        url = target_cfg.get("url", "")
        language = target_cfg["language"]

        print(f"\n{'='*70}")
        print(f"  VULSCAN-X | Target: {name} ({language}) | Mode: {self.mode}")
        print(f"{'='*70}")

        self.check_endpoint()

        workspace = self.output_dir / name
        workspace.mkdir(parents=True, exist_ok=True)

        if target_cfg.get("source_dir"):
            source_dir = Path(target_cfg["source_dir"])
        else:
            source_dir = workspace / "source"

        with ProgressReporter(enabled=self.show_progress) as progress:
            # Phase 1: Codebase Mapping -------------------------------------
            progress.phase(1, "Intelligent Codebase Mapping")
            if not source_dir.exists():
                progress.note(f"Cloning {url} ...")
                self._clone_repo(url, source_dir)

            self._maybe_build_runner_image(progress)

            build_dir = workspace / "build"
            progress.note("Building target with sanitizers (optional) ...")
            build_result = self.builder.build(
                source_dir, build_dir, language, target_cfg.get("build_system", "make"))
            if not build_result.get("success", False):
                progress.note(f"Build skipped/failed ({build_result.get('error', 'unknown')[:80]}) "
                              "— continuing with source-only analysis")

            code_map = self.ranker.build_code_map(source_dir, language)
            ranked_files = self.ranker.rank_files(
                code_map, language, name,
                scope_paths=target_cfg.get("scope_paths"),
                high_value_files=target_cfg.get("high_value_files"),
            )
            top_files = ranked_files[:self.agent_cfg["files_per_run"]]
            progress.note(f"Code map: {code_map['stats']} | {len(top_files)} files selected for analysis")

            if not top_files:
                progress.note("No source files found to analyze — check source_dir/language.")

            # Phase 2: Parallel Vulnerability Exploration -------------------
            progress.phase(2, "Vulnerability Exploration (coverage + ETA)")
            raw_findings = []
            max_workers = max(1, int(self.agent_cfg.get("parallel_agents", 1)))

            with ThreadPoolExecutor(max_workers=max_workers) as executor:
                futures = {executor.submit(self._explore_file, f, name, language, source_dir): f
                           for f in top_files}
                for future in progress.advance_mapped(
                        as_completed(futures), total=len(futures),
                        description="Analyzing files"):
                    try:
                        results = future.result()
                        raw_findings.extend(results)
                        progress.set_findings(len(raw_findings))
                    except Exception as e:
                        progress.note(f"Agent error: {str(e)[:120]}")
            progress.note(f"Raw findings: {len(raw_findings)}")

            # Phase 3: Failure-Driven Learning Loop -------------------------
            progress.phase(3, "Failure-Driven Learning Loop (PoC attempts)")
            validated = self._learning_loop(raw_findings, language, source_dir, progress)
            validated_ids = {id(v) for v in validated}
            for f in raw_findings:
                f["validated"] = id(f) in validated_ids
                f["candidate"] = not f["validated"]
            progress.note(f"Validated: {len(validated)} | Candidates: "
                          f"{len(raw_findings) - len(validated)}")

            # Phase 4: Primitive Extraction ---------------------------------
            progress.phase(4, "Primitive Extraction")
            primitives = []
            for finding in progress.track(validated, "Extracting primitives", total=len(validated)):
                prim = self.primitive_extractor.extract(finding, language)
                if prim:
                    self.primitive_db.add(prim)
                    primitives.append(prim)
                    finding["primitive"] = prim
                    self.state_tracker.add_primitive(prim)
            progress.note(f"Extracted {len(primitives)} exploit primitives")

            # Phase 5: Exploit Chain Construction ---------------------------
            progress.phase(5, "Exploit Chain Construction")
            chains = self.chain_builder.build_chains(
                primitives, self.primitive_db, self.state_tracker)
            for chain in chains:
                progress.note(f"Chain: {' -> '.join(chain.get('steps', []))}")
            if not chains:
                progress.note("No exploit chains constructed")

            # Phase 6: Fuzzing Feedback Loop --------------------------------
            progress.phase(6, "Fuzzing Feedback Loop")
            try:
                fuzz_results = self.fuzz_loop.run(
                    source_dir, build_dir, language, self.seed_gen, self.pattern_index)
            except Exception as e:
                progress.note(f"Fuzzing skipped: {str(e)[:120]}")
                fuzz_results = []
            progress.note(f"Fuzzing findings: {len(fuzz_results)}")

            # Phase 7: Triage & Report --------------------------------------
            progress.phase(7, "Triage & Report")
            candidates = raw_findings + fuzz_results
            triaged = self._triage_findings(candidates, name, progress)

        # Persist state + learning DBs
        self.state_tracker.save(workspace / "exploit_context.json")
        self.pattern_index.save()

        # SHA-3 commitments (added before writing so they appear in the report)
        for finding in triaged:
            finding["commitment"] = self.committer.commit(finding)

        report_path = workspace / f"report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
        with open(report_path, "w") as f:
            json.dump(triaged, f, indent=2, default=str)

        summary = self._summarize(triaged, primitives, chains, name, report_path)
        with open(workspace / "summary.json", "w") as f:
            json.dump(summary, f, indent=2, default=str)

        self._print_summary(summary)
        return triaged

    def _maybe_build_runner_image(self, progress):
        """Build the sandbox runner image on request (sandbox.auto_build_image)."""
        if not self.config["sandbox"].get("auto_build_image"):
            return
        if not self.container_mgr.docker_available():
            progress.note("auto_build_image set but Docker not found — skipping image build")
            return
        if self.container_mgr.image_exists():
            return
        progress.note(f"Building sandbox image '{self.container_mgr.image}' (first run, may take minutes) ...")
        result = self.container_mgr.build_runner_image()
        if result.get("success"):
            progress.note(f"Sandbox image ready: {result['image']}")
        else:
            progress.note(f"Image build failed ({result.get('error', '')[:80]}) — "
                          "validation will be skipped")

    def _summarize(self, triaged: list, primitives: list, chains: list,
                   project: str, report_path: Path) -> dict:
        by_sev = {}
        validated = sum(1 for t in triaged if t.get("validated"))
        for t in triaged:
            by_sev[t.get("severity", "unknown")] = by_sev.get(t.get("severity", "unknown"), 0) + 1
        return {
            "project": project,
            "generated": datetime.now().isoformat(),
            "total_findings": len(triaged),
            "validated": validated,
            "candidates": len(triaged) - validated,
            "by_severity": by_sev,
            "primitives": len(primitives),
            "chains": len(chains),
            "report": str(report_path),
        }

    def _print_summary(self, summary: dict):
        print(f"\n{'='*70}")
        print(f"  RESULTS for {summary['project']}")
        print(f"    Findings: {summary['total_findings']} "
              f"(validated={summary['validated']}, candidates={summary['candidates']})")
        print(f"    By severity: {summary['by_severity']}")
        print(f"    Primitives: {summary['primitives']} | Chains: {summary['chains']}")
        print(f"    Report: {summary['report']}")
        print(f"{'='*70}")

    def _explore_file(self, file_info: dict, project: str, language: str, source_dir: Path) -> list:
        """Run multiple agents on a single file for diverse findings."""
        findings = []
        file_path = file_info["path"]

        # Agent 1: Classical vulnerability finder
        vulns = self.finder.analyze_file(file_path, language, project, source_dir)
        findings.extend(vulns)

        # Agent 2: Invariant breaker (zero-day mode emphasis)
        if self.mode == "zero-day":
            inv_violations = self.invariant_breaker.break_invariants(file_path, language, project, source_dir)
            findings.extend(inv_violations)

        return findings

    def _learning_loop(self, findings: list, language: str, source_dir: Path,
                       progress=None) -> list:
        """Closed-loop: attempt -> fail -> learn -> retry with beam search."""
        validated = []

        iterator = findings
        if progress is not None:
            iterator = progress.track(findings, "PoC attempts", total=len(findings))

        for finding in iterator:
            # Beam search over PoC strategies
            beam_results = self.beam.search(
                initial_state=finding,
                expand_fn=lambda state, depth, _lang=language, _sd=source_dir: self._expand_poc(state, _lang, _sd, depth),
                score_fn=self._score_attempt,
            )

            for result in beam_results:
                if result["score"] > 0.5:
                    validated.append(result["finding"])
                    self.pattern_index.record_success({
                        "bug_type": finding.get("bug_type"),
                        "strategy": result.get("strategy"),
                        "iterations": result.get("iterations", 0),
                        "primitive": result.get("primitive"),
                    })
                else:
                    self.pattern_index.record_failure({
                        "bug_type": finding.get("bug_type"),
                        "failure_reason": result.get("failure_reason", "unknown"),
                        "attempted_strategy": result.get("strategy"),
                        "lesson": result.get("lesson", ""),
                    })

        return validated

    def _expand_poc(self, state: dict, language: str, source_dir: Path, depth: int) -> list:
        """Expand a PoC attempt into variants (beam search children)."""
        variants = []
        strategies = self.strategy_mgr.get_strategies(state.get("bug_type", "unknown"))

        for strategy in strategies:
            poc = self.poc_writer.write_poc(state, language, depth, strategy=strategy)
            validation = self.validator.validate(poc, state, source_dir, language)

            variant = {
                "finding": state,
                "poc": poc,
                "validation": validation,
                "strategy": strategy,
                "iterations": depth + 1,
                "score": self._score_attempt(validation),
            }

            if not validation.get("success"):
                lesson = self.strategy_mgr.analyze_failure(state, poc, validation)
                variant["failure_reason"] = lesson.get("reason", "unknown")
                variant["lesson"] = lesson.get("lesson", "")
                state["last_failure"] = validation
                state["last_lesson"] = lesson

            variants.append(variant)

        return variants

    def _score_attempt(self, result: dict) -> float:
        """Score a PoC attempt for beam search ranking."""
        if isinstance(result, dict) and "validation" in result:
            validation = result["validation"]
        elif isinstance(result, dict):
            validation = result
        else:
            return 0.0

        score = 0.0
        if validation.get("success"):
            score += 1.0
        if validation.get("sanitizer"):
            score += 0.5
        if validation.get("crashed"):
            score += 0.3
        if validation.get("expected_match"):
            score += 0.2
        if validation.get("partial_corruption"):
            score += 0.4
        if validation.get("new_coverage"):
            score += 0.3

        iterations = result.get("iterations", 1) if isinstance(result, dict) else 1
        score -= 0.05 * iterations
        return max(0.0, score)

    def _triage_findings(self, findings: list, project: str, progress=None) -> list:
        """Filter, classify, score, and novelty-detect findings."""
        validated = []
        iterator = findings
        if progress is not None:
            iterator = progress.track(findings, "Triaging findings", total=len(findings))
        for finding in iterator:
            severity = self.classifier.classify(finding)
            finding["severity"] = severity["level"]
            finding["cvss"] = severity["cvss"]

            min_sev = self.config["triage"].get("min_severity", "low")
            sev_order = ["low", "medium", "high", "critical"]
            if sev_order.index(finding["severity"]) < sev_order.index(min_sev):
                continue

            if self.config["triage"].get("dedup_check"):
                if self.dedup.check(finding, project):
                    continue

            if self.fp_filter.is_fp(finding):
                continue

            if self.config["triage"].get("novelty_detection"):
                novelty = self.pattern_index.check_novelty(finding)
                finding["novelty_score"] = novelty["score"]
                finding["novelty_reason"] = novelty.get("reason", "")

            # Drop internal beam-search scratch so the report stays a clean
            # handoff to downstream models/humans.
            finding.pop("last_failure", None)
            finding.pop("last_lesson", None)

            validated.append(finding)

        return validated

    def _clone_repo(self, url: str, dest: Path):
        import subprocess
        result = subprocess.run(
            ["git", "clone", "--depth", "1", url, str(dest)],
            capture_output=True, text=True, timeout=600,
        )
        if result.returncode != 0:
            raise RuntimeError(f"git clone failed for {url}: {result.stderr.strip()}")


def main():
    parser = argparse.ArgumentParser(description="VULSCAN-X: LLM-assisted vulnerability discovery")
    parser.add_argument("--target", help="Target repository URL")
    parser.add_argument("--config", default="config.yaml")
    parser.add_argument("--name", help="Target name")
    parser.add_argument("--language", default="c")
    parser.add_argument("--mode", choices=["standard", "zero-day"], default=None)
    parser.add_argument("--files-per-run", type=int, default=None,
                        help="Override number of top-ranked files to analyze")
    parser.add_argument("--no-progress", action="store_true",
                        help="Disable the live progress display (plain logs only)")
    args = parser.parse_args()

    scaffold = VulscanX(args.config)
    if args.mode:
        scaffold.mode = args.mode
    if args.files_per_run is not None:
        scaffold.agent_cfg["files_per_run"] = args.files_per_run
    scaffold.show_progress = not args.no_progress

    if args.target:
        target = {
            "name": args.name or args.target.split("/")[-1].replace(".git", ""),
            "url": args.target, "language": args.language,
            "build_system": "make", "priority": 1,
        }
        scaffold.run_target(target)
    else:
        for target in scaffold.config["targets"]:
            scaffold.run_target(target)


if __name__ == "__main__":
    main()
