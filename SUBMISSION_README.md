# FinSec-Bench fellowship submission packet — corrected release

## Submit these documents together

1. `FinSec-Bench_Research_Proposal_Original.pdf` — original four-page proposal.
2. `FinSec-Bench_Research_Proposal_Technical_Addendum.pdf` — mandatory correction/scope clarification. It supersedes conflicting model-list and implementation claims in the original proposal.
3. `FinSec-Bench_Technical_Portfolio_Proof_of_Concept_Brief_Revised.pdf` — revised one-page technical brief; use this instead of the older supplementary brief.
4. `finsec_poc_verifier.py`, `test_finsec_poc_verifier.py`, `poc_execution_traces.json`, `schemas/poc_execution_trace.schema.json`, and `README.md` — canonical PoC implementation and evidence.

## Important actions still requiring the applicant

- Update the live GitHub profile and portfolio website to use `rimla-portfolio.vercel.app` consistently. This packet cannot change external accounts or push commits.
- Verify the NeuroNexus 96-test figure against actual test output and correct the portfolio site if it attributes the same figure to EduChain.
- Before any model experiment, create a dated model manifest with exact available model IDs, versions/snapshots, providers, and inference settings. The former unverified model list is explicitly withdrawn by the addendum.
- Add a separate BizFinBench bibliography entry if that comparison is restored. The corrected documents avoid presenting it as supported by reference [1].

## Verification performed

The PoC test suite contains seven passing tests. The canonical JSON trace parses and validates against the included JSON Schema. The tests are regression checks for this small PoC only; they are not evidence of 200-task or four-domain benchmark coverage.
