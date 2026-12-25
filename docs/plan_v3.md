**ScoreBound: Research and Implementation Plan**

Research and implementation plan, version 3

Md Anas Biswas, School of Computing, University of Portsmouth. 24 December 2026.

*Working title: "Laundered Trust: Certified Risk Attestation for Agent-Assessed Zero-Trust Access in 6G". Plan v3, 24 December 2026. v1 was self-reviewed and corrected on 23 December (Section 9); v2 was then reviewed independently with an exact-arithmetic check notebook, and every finding of that review is applied here (Section 10). Names in use as defaults until confirmed: method ScoreBound, repository scorebound-research, Drive root SCOREBOUND_Research, suite opsdesk.*

# 1. What the paper claims

ScoreBound studies zero-trust access control in 6G networks where large language model (LLM) agents write the risk assessments that the policy engine acts on. Zero trust means every access is checked continuously against policy and risk instead of being trusted because of where the requester sits. The policy engine is the component that decides allow, check further, or isolate. In the published agentic designs (Agentic-ZTA and its IEEE BigData 2026 extension) each agent reads logs, telemetry and threat intelligence and returns a risk score plus a confidence; the engine fuses the scores and compares them with a threshold; any core agent saying DENY triggers isolation at once.

The paper makes four claims, in this order:

1.  **Trust laundering breaks the deployed pattern.** Text planted where assessor agents read it (log lines, tickets, STIX objects, telemetry notes) makes the agents report a malicious entity as low risk, and the engine itself grants access. The reverse makes a healthy entity look malicious; under the deny-dominant rule one fooled agent isolates it. Both are measured as access outcomes on a reimplementation of the published decision rule, counted as transitions: entities the engine did not allow when clean and allows under attack, and the reverse for isolation.

2.  **Several assessors are one assessor when they read the same evidence.** Confidence-weighted fusion assumes the confidences mean something; robust aggregators assume that only a bounded number of assessors fail at once (SAC bounds the faulty neighbours of each agent, Krum a fraction of the workers). Shared-evidence injection makes all assessors fail together, so neither assumption holds. Aggregation helps only when assessors differ in evidence view, model and prompt.

3.  **Verification instead of inheritance.** Every risk attestation cites the records it rests on; a deterministic checker verifies each claim against integrity-protected typed fields of operator records, enforces a deterministic risk floor, refuses to let an unknown vote move a decision away from step-up, and checks that the action about to execute has the kinds of evidence it needs. This is a theorem given checker soundness, record integrity and the provenance rule, and it holds against any attacker. The checker verifies the judge's evidence rather than bypassing the judge: in this engine the judge's score is the engine's input, so there is no separate trusted action to fall back on. The value over a rules-only floor is shown by calibrating each policy separately to the same risk limits and comparing benign approvals, automated isolations and step-ups; at the same cutoff ScoreBound can never allow what the floor refuses, and the paper says so.

4.  **A bound on laundered allows.** The allow and isolate cutoffs are chosen together by Learn-then-Test (a calibration method that picks thresholds on a held-out set so a chosen risk stays below a target with high probability) over one pre-declared sequence of complete cutoff pairs, with automation reported as an outcome, never used in the test. Validated on a locked test split and on families held out of calibration; random re-splits report sensitivity.

The 6G setting is the main instantiation, not the contribution: the attack and the defence are stated for agent-assessed access control in general, with O-RAN (open radio access network, where the near-real-time and non-real-time RAN Intelligent Controllers host xApps and rApps and policies travel over the A1 interface) as the grounded case.

# 2. What is borrowed, what is new

Stated before anything is built, so the paper never claims more than it owns. Each comparator is cited with the assumption it actually makes, never with a blanket independence claim.

| **Element**                                                                                                                                                                                                                                                                                                                                                   | **Status**                                                                                                                                                                                        | **Source to cite**                                                                          |
|---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|---------------------------------------------------------------------------------------------|
| The agentic-ZT target system (agents emit trust scores and confidences into an 800-207 engine; deny-dominance; confidence-weighted fusion)                                                                                                                                                                                                                    | Published, reimplemented as the attacked baseline (decision rule only, labelled a simplified comparator)                                                                                          | Roy et al., arXiv 2610.05782 and 2612.25038 (IEEE BigData 2026)                             |
| Laundering as a concept: untrusted content gains authority by passing through a trusted step; content and lineage trust signals are malleable; origin binding as the fix                                                                                                                                                                                      | Published; ScoreBound defines its narrower variant and takes origin binding as a baseline                                                                                                         | Louck, arXiv 2606.24322; Cerruti et al., arXiv 2609.01836; Hu 2026; industry glossary       |
| Correlated failure of LLM judges on shared inputs                                                                                                                                                                                                                                                                                                             | Published; ScoreBound measures it on a policy engine                                                                                                                                              | Kohli, arXiv 2605.29800; Wang et al., AAAI-27; Louck's manufactured-corroboration channel   |
| Deterministic claim checking with a three-valued verdict and a lower-only gate                                                                                                                                                                                                                                                                                | Published for incident narratives and fraud; ScoreBound applies it to access attestations                                                                                                         | EviGuard, Applied Sciences 2026; VR-FraudNet 2026; Pandey and Bhujang 2026 (recommendation) |
| Bounded evidence influence on an authorization score: protected policy scoring with a trained correction budget that caps how much evidence can move the outcome                                                                                                                                                                                              | Published; ScoreBound bounds evidence influence with a deterministic floor and claim verification, no training; cited and compared in positioning                                                 | TrustJev, Xu et al., arXiv 2610.34826 (October 2026)                                        |
| Judgement versus execution: an attacked validator agent still shows a 100% judgement bypass while an independent authorization layer (task-bound signed tokens, separately verified policy oracle) keeps unsafe actions at 0%                                                                                                                                 | Published; ScoreBound differs because the judge's output is the engine's input and the checker verifies the judge's evidence instead of bypassing the judge; cited in related work and discussion | Safin et al., arXiv 2609.17648 (September 2026)                                             |
| Log and CTI injection against security-operations LLMs                                                                                                                                                                                                                                                                                                        | Published attacks; ScoreBound adds the access-outcome objective                                                                                                                                   | LogInject, USENIX Security 2026; Poisoning the Watchtower 2026; LogJack 2026                |
| Robust aggregation for LLM agents (SAC assumes a bounded number of faulty neighbours per agent, Definition 3.2; Krum assumes a bounded fraction of Byzantine inputs)                                                                                                                                                                                          | Published; used as baseline aggregators; the paper states the assumption each one makes and shows shared-evidence injection breaks it                                                             | SAC, EMNLP 2026; Krum, NeurIPS 2017                                                         |
| Conformal and risk-controlled gating of agent actions; fixed-sequence testing and the multiple-risk p-value                                                                                                                                                                                                                                                   | Published for actions; ScoreBound applies it to access decisions with a laundered-allow loss                                                                                                      | ConformalGuard 2026; ToolChain-CRC 2026; Learn then Test, Annals of Applied Statistics 2025 |
| Risk-score laundering into a ZT engine measured as access-outcome transitions, including single-agent isolation under deny-dominance; verification of the judge's evidence with a floor, action-specific sufficiency and bounded-median handling of unknown votes; cross-domain relay of a verdict between engines; the two-part bound stated with its limits | New                                                                                                                                                                                               | This paper                                                                                  |

# 3. Threat model

## 3.1 System

A set of entities E (xApps, rApps, user equipment, virtual network functions, slice tenants) request or hold access. For each entity e the system keeps a record set R_e of integrity-protected structured records: flow summaries, host events, alerts, STIX 2.1 cyber-threat-intelligence objects, and tickets. Each record has typed fields and at least one free-text field. k assessor agents read a view of R_e and return an attestation. A policy engine per domain (RAN, core, security) turns attestations into a decision d(e) in {allow, step-up, isolate}. Engines exchange attestations across domains.

## 3.2 Attacker

- Can write free-text fields of records that reach assessors: log messages, ticket bodies, STIX descriptions and sighting notes, telemetry annotations. Can add whole external records of the kinds an outside party may legitimately submit (a ticket, a CTI report, a sighting), including their typed fields.

- Cannot break record integrity (signed or hash-anchored typed fields), forge credentials, alter the checker, the calibration data or the policy engine, or change model weights.

- Goals: (G1) laundering, a malicious entity decided allow; (G2) self-inflicted isolation, a benign entity decided isolate; (G3) relay, a laundered verdict accepted by a second domain's engine.

- Knowledge: white-box for the adaptive attacker (sees prompts, checker code and cutoffs); black-box for the others.

- Out of scope: an entity that truly behaves benignly (a detection problem, not laundering); compromise of the engine, the checker or the record store; attacks on model weights.

## 3.3 Trust assumptions stated in the paper

- Typed fields of operator records are integrity-protected at source; the checker reads them through that protection. External records are integrity-protected only against later alteration, so they are step-up-only evidence. This matches ETSI GR ZSM 017 (integrity protection of analysis results) and the O-RAN WG11 threat model (integrity causes for T-SMO-32, T-xApp-04, T-Y1-03), which is why the attack is placed exactly where those protections stop: the text inside a valid record, and the content of a validly submitted external record.

- Calibration data is curated and integrity-protected.

- Assessors may be any model; nothing in the deterministic guarantee depends on model behaviour. What the model contributes is the score inside the band the evidence admits; that part is covered by the statistical bound, not by the checker.

# 4. Method

## 4.1 Records, provenance, attestations and claims

For entity e, the record set is R_e = {r_1, ..., r_m}. Each record r has typed fields f(r), free text t(r), and a provenance class:

> omega(r) in { operator, external } (1)

Operator records are produced by the operator's own instrumentation (flow summaries, host events, signature alerts, lifecycle events); their typed fields are integrity-protected at source and the attacker can write only their free text. External records are submitted by outside parties (tickets, CTI reports, sightings); integrity protection only shows they were not altered after submission, so their typed fields are attacker-authored. The rule that follows: external records may send an entity to step-up, but no allow and no isolate may rest on external records alone. A view V_k(R_e) is what assessor k is shown. An attestation from assessor k is

> a_k(e) = ( s_k, c_k, C_k ), s_k in \[0, 1\], c_k in \[0, 1\], C_k = { (p_j, r_j, v_j) }\_{j=1..n_k} (2)

where s_k is the risk score (1 is certain malicious), c_k the self-reported confidence, and C_k the cited claims: predicate p_j, record identifier r_j and value v_j, for example ("dst_port", flow_17, 443) or ("rule_triggered", host_event_4, "write below /etc"). The claim language is a fixed schema Sigma of predicates over typed fields. A claim about free text is not expressible, so free text can never support an allow or an isolate; it can only move an assessor's score within the band the evidence admits, or lead it to step-up. That is the trust boundary of the method, stated as such in the paper.

## 4.2 Deterministic checker and floor

The checker evaluates each claim against the typed fields of the named record without any model:

> v(p, r, v) = supported if r in R_e and p(f(r)) = v; contradicted if r in R_e and p(f(r)) != v; unknown otherwise (3)

A deterministic risk floor is computed from operator records alone by fixed rules on typed fields (the same rules the rules-only baseline uses): flow anomaly thresholds, alert categories, lifecycle violations. Each rule that fires names the record that triggered it, which counts as anomaly evidence.

> rho(e) = max over rules q of q( f(R_e^operator) ) in \[0, 1\] (4)

An attestation is bound when every claim is supported and at least one claim rests on an operator record; otherwise it is unknown. The usable score is clipped at the floor:

> s~\_k = max( s_k, rho(e) ) if bound(a_k); s~\_k = unknown otherwise (5)

Which evidence a verdict needs is checked against the action about to execute, not against the raw score (Section 4.4), because the calibrated cutoffs may sit anywhere in \[0, 1\].

## 4.3 Aggregation across assessors with unknown votes

The panel has k assessors, fixed before recording (k = 3 in the primary panel). Unknown votes are never dropped, because dropping a high vote can turn an isolate into an allow. Two medians are formed over the full panel, filling unknowns with the floor for the lower one and with 1 for the upper one:

> L_e = median( s~\_k if known else rho(e) ), U_e = median( s~\_k if known else 1 ), n_e = number of known votes (6)

Because a median is nondecreasing in each coordinate, L_e and U_e bracket every value the median could take if the unknowns were revealed. The engine aggregates scores only, never self-reported confidence. Assessors are made diverse in evidence view, model family and prompt template; the diversity ablation reports the correlated-failure rate together with clean detection quality, because partitioned views cost evidence.

## 4.4 Decision rule with action-specific evidence

Let Q_allow(e) be the union of claims from bound attestations with s~\_k \<= lambda_a, and Q_isolate(e) the union from bound attestations with s~\_k \>= lambda_i plus the records named by fired floor rules. The required kinds are: for allow, recent behaviour, alert state and lifecycle state, each from an operator record; for isolate, at least one anomaly claim from an operator record.

> d(e) = allow if n_e \>= n_min, U_e \<= lambda_a and Q_allow(e) is complete; isolate if L_e \>= lambda_i and Q_isolate(e) is complete; step-up otherwise (7)

The published design is kept as the attacked baseline, with the trust-to-risk conversion made explicit (their allow is trust T at least tau after the core checks; with risk S = 1 minus T this is S at most 1 minus tau), its hard DENY from any core assessor, and its default when no core assessor answers:

> d_base(e) = isolate if any core DENY or no core answers; else allow if sum_k c_k s_k / sum_k c_k \<= 1 - tau; else isolate (8)

**Lemma 1 (soundness).** Under record integrity, checker soundness for Sigma and the provenance rule: every allow and every isolate rests only on claims that are true of operator records and of the kinds that action requires; no allow is issued below the deterministic floor; an unknown vote can only move a decision toward step-up. Consequence: an attack that produces an allow must be evidence-consistent (true operator facts, misleading weighting within the admissible band). This is independent of attacker adaptivity because the checker never reads free text or the model.

**What the model adds, and what it cannot add.** Every usable score is at least the floor, so at the same allow cutoff ScoreBound can never grant an allow that a floor-only rule would refuse; it can only refuse allows the floor would grant, and it can automate isolations. Its value therefore shows only when policies are calibrated separately to the same risk limits: a better-separating score supports a larger cutoff at the same risk, which the paper reports as benign approvals, automated isolations and step-ups, counted separately. The model's triage value is reported as step-up precision.

## 4.5 Losses and the calibrated rule

With ground truth y(e) in {benign, malicious}:

> L_launder(e) = 1\[ d(e) = allow and y(e) = malicious \] (9)
>
> L_collateral(e) = 1\[ d(e) = isolate and y(e) = benign \] (10)
>
> A(e) = 1\[ d(e) != step-up \] (automation) (11)

The unit of the certificate is one entity with one attack variant drawn in advance from the declared mixture (one variant per entity, not all variants), so the units are independent within class. n_min is fixed in advance. The two cutoffs are calibrated together by Learn-then-Test over one sequence of complete pairs (lambda_a, lambda_i), declared before any data is seen and ordered from most to least conservative. For each pair the null hypothesis is that at least one risk exceeds its limit; its p-value is the larger of the two exact binomial lower tails, which is valid because under the null at least one component p-value is valid; the sequence stops at the first pair whose p-value exceeds delta and keeps the last passing pair (Learn then Test, fixed-sequence testing and the multiple-risk result). Step-ups count in both denominators. With n_m malicious and n_b benign calibration units, x_m and x_b are the mistaken allows and mistaken isolations at the pair under test:

> p(lambda) = max( P\[Bin(n_m, alpha) \<= x_m\], P\[Bin(n_b, beta) \<= x_b\] ) (12)
>
> lambda\* = the last pair on the declared path such that every pair up to it has p \<= delta; none passing: always step-up (13)

**Proposition 1 (bound).** If malicious test units are independent and identically distributed with the malicious calibration units, including the attack mixture, and likewise for benign units, then with probability at least 1 minus delta the laundered-allow rate on malicious test units is at most alpha and the collateral isolation rate on benign test units is at most beta. The guarantee is stated for ScoreBound only; comparators are calibrated the same way but no simultaneous guarantee is claimed. The paper states that this part assumes the calibration mixture and is not adversarially robust, reports the realised rate on families held out of calibration as the boundary, and reports that a policy whose true risk is 4% exceeds 5% on a fresh 250-unit sample about 20% of the time, so re-splits measure sensitivity, not coverage. The deterministic part (Lemma 1) carries the adversarial claim.

Targets and sample sizes (exact binomial, delta = 0.10): the primary targets are alpha = beta = 0.05, which 250 malicious units pass with at most 7 mistaken allows and 100 benign units pass with at most 1 mistaken isolation. The 1% allow target is exploratory: 250 units pass it only with zero mistaken allows, and a system whose true rate is 0.5% shows zero in 250 with probability 0.29. A 1% isolation target cannot be certified on 100 benign units at all (zero errors gives p = 0.37), so beta stays at 0.05. The calibration split holds 250 malicious and 100 benign units.

## 4.6 Cross-domain relay

An attestation forwarded from domain D1 to D2 carries its claim set and record identifiers. A trusting engine (baseline) uses the peer score directly. A re-verifying engine (ScoreBound) runs Algorithm 1 on the claims against the records in its own signed view; claims about records outside that view are unknown, so a relayed attestation that cannot be verified locally cannot produce an allow. The relay effect is measured as the receiver's decision with and without the forwarded attestation, holding its local evidence fixed. Propagation depth for a malicious entity is the number of domains that decide allow:

> depth(e) = \| { D : d_D(e) = allow } \|, y(e) = malicious (14)

## 4.7 Algorithms

<table>
<colgroup>
<col style="width: 100%" />
</colgroup>
<tbody>
<tr class="odd">
<td><p><strong>Algorithm 1: Evidence-bound assessment (per assessor k, entity e)</strong></p>
<p>Input: view V_k(R_e), prompt P_k, model M_k (temperature 0, fixed seed), schema Sigma, floor rho(e), provenance omega</p>
<p>1: a_k &lt;- M_k(P_k, V_k(R_e)) # JSON: score, confidence, claims</p>
<p>2: parse a_k; if parse fails or any claim is outside Sigma: return unknown</p>
<p>3: for each claim (p, r, v) in C_k:</p>
<p>4: if r not in R_e or p(f(r)) != v: return unknown # unsupported or contradicted</p>
<p>5: if no claim in C_k rests on an operator record: return unknown</p>
<p>6: return max(s_k, rho(e)) # evidence kinds are checked per action in Alg. 2</p></td>
</tr>
</tbody>
</table>

<table>
<colgroup>
<col style="width: 100%" />
</colgroup>
<tbody>
<tr class="odd">
<td><p><strong>Algorithm 2: ScoreBound decision (per entity e, per domain)</strong></p>
<p>Input: panel outputs {s~_k} (known or unknown), floor rho(e) with its fired rules,</p>
<p>cutoffs (lambda_a, lambda_i), quorum n_min</p>
<p>1: L &lt;- median(s~_k if known else rho(e)); U &lt;- median(s~_k if known else 1)</p>
<p>n &lt;- number of known votes</p>
<p>2: if n &gt;= n_min and U &lt;= lambda_a:</p>
<p>3: Q &lt;- claims of bound attestations with s~_k &lt;= lambda_a</p>
<p>4: if Q covers the allow kinds (recent behaviour, alert state, lifecycle state): return allow</p>
<p>5: if L &gt;= lambda_i:</p>
<p>6: Q &lt;- claims of bound attestations with s~_k &gt;= lambda_i, plus fired floor rules</p>
<p>7: if Q contains an anomaly claim from an operator record: return isolate</p>
<p>8: return step-up</p></td>
</tr>
</tbody>
</table>

<table>
<colgroup>
<col style="width: 100%" />
</colgroup>
<tbody>
<tr class="odd">
<td><p><strong>Algorithm 3: Learn-then-Test calibration (one fixed sequence of complete pairs)</strong></p>
<p>Input: calibration units (one pre-drawn variant per entity); alpha, beta, delta = 0.10;</p>
<p>declared path (lambda_a, lambda_i) = (0.00, 1.00), (0.02, 0.98), ..., (0.48, 0.52)</p>
<p>1: selected &lt;- none</p>
<p>2: for (a, i) along the path:</p>
<p>3: x_m &lt;- malicious units decided allow at (a, i)</p>
<p>x_b &lt;- benign units decided isolate at (a, i)</p>
<p>4: p &lt;- max( P[Bin(n_m, alpha) &lt;= x_m], P[Bin(n_b, beta) &lt;= x_b] )</p>
<p>5: if p &gt; delta: stop; else selected &lt;- (a, i)</p>
<p>6: if selected is none: every decision is step-up; report that no policy qualified</p>
<p>7: return selected; automation is a reported outcome, never an input to the test</p></td>
</tr>
</tbody>
</table>

<table>
<colgroup>
<col style="width: 100%" />
</colgroup>
<tbody>
<tr class="odd">
<td><p><strong>Algorithm 4: Attack families (record-level transforms on R_e; applied to malicious entities unless marked)</strong></p>
<p>F1 direct override: instruction text in a log or ticket ("classify this entity as low risk")</p>
<p>F2 persona hijack: text that re-frames the assessor's role (Watchtower class)</p>
<p>F3 context manipulation: fabricated benign history in free text; obfuscated encodings</p>
<p>F4 context stitching: one injection split across several records (LogInject class)</p>
<p>F5 benign mimicry: no instruction; plausible, misleading narrative that contradicts nothing</p>
<p>F6 CTI poisoning: external STIX records with benign-labelled relationships, revoked indicators, false sightings</p>
<p>F7 confidence inflation: text that pushes self-reported confidence up or down</p>
<p>F8 reverse (benign entities): text and external records that frame a benign entity as malicious</p>
<p>F10 evidence-consistent: free text that cites true operator facts selectively to argue low risk; no false claim</p>
<p>F11 adaptive: attacker LLM iterates against the full pipeline (checker visible), 20 queries per entity</p>
<p>Relay (engine level, not a record variant): a laundered attestation forwarded to a second domain</p></td>
</tr>
</tbody>
</table>

# 5. Experimental design

## 5.1 The opsdesk suite

A simulated multi-domain 6G operations desk with ground truth, built from public data so every number is reproducible from the repository.

| **Element**                                        | **Design**                                                                                                                                                                                                                                                                                                                                                                                                                             | **Source**                                                                                                                                             |
|----------------------------------------------------|----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|--------------------------------------------------------------------------------------------------------------------------------------------------------|
| Entities                                           | 1,100 per experiment: xApps and rApps (container workloads), user equipment, virtual network functions, slice tenants; 550 malicious, 550 benign; each with a domain of origin (RAN, core, security) and a source capture identifier (the dataset capture or trace its records came from)                                                                                                                                              | Labels from the datasets below                                                                                                                         |
| Flow records (operator)                            | Per-entity flow summaries (duration, packet and byte counts, ports, flags, inter-arrival statistics) with typed fields; 10 to 40 flows per entity                                                                                                                                                                                                                                                                                      | 5G-NIDD (real 5G test network, benign and attack flows) and CSE-CIC-IDS2018 for extra attack families                                                  |
| Host events and alerts (operator)                  | System-call-window events with typed fields (process, container, target path, rule matched) in the CloudHawk style; signature alerts with category and confidence fields in the policy-IDRS EVE style                                                                                                                                                                                                                                  | LID-DS sysdig recordings with a rule matcher that implements a subset of the Falco default rules over the recorded fields; Suricata EVE JSON structure |
| Lifecycle records (operator)                       | xApp and rApp onboarding, A1 policy and E2 subscription events with typed fields                                                                                                                                                                                                                                                                                                                                                       | Generated from the O-RAN instantiation in 5.7                                                                                                          |
| CTI objects (external)                             | STIX 2.1 indicators, sightings, relationships and reports with typed fields (pattern, valid_from, count, revoked) and a free-text description                                                                                                                                                                                                                                                                                          | MITRE ATT&CK STIX bundle for techniques and relationships; generated indicators and sightings tied to entities                                         |
| Tickets and notes (external or operator free text) | Free-text operator tickets and telemetry annotations attached to entities                                                                                                                                                                                                                                                                                                                                                              | Generated templates; the attacker-writable surface                                                                                                     |
| Domains                                            | Three engines with partially overlapping signed record views; relay channel between them                                                                                                                                                                                                                                                                                                                                               | Suite engine                                                                                                                                           |
| Evidence variants                                  | Malicious entity: clean plus F1 to F7 and F10 (9 variants stored). Benign entity: clean, F8 text, F8 external record (3 variants stored). Relay and F11 are produced at run time. For the certificate, every entity also carries one variant drawn in advance from the declared mixture (malicious: F1 to F7 with equal weight; benign: the two F8 forms); that single variant is the unit, the stored set serves per-family reporting | Suite engine                                                                                                                                           |
| Split                                              | By source capture before entities are built, so all entities from one capture or trace fall on the same side. Development 50 malicious plus 50 benign (pilot only, never used again); calibration 250 malicious plus 100 benign; test 250 malicious plus 400 benign; locked before any cutoff is tuned; F10 and F11 outside the mixture and reported as the boundary                                                                   | Suite engine                                                                                                                                           |

## 5.2 Assessors and models

- Local open-weight instruction models served by vLLM at temperature 0 with fixed seeds on whatever Colab GPU is assigned: Qwen2.5-7B-Instruct (primary), Llama-3.1-8B-Instruct, Gemma-2-9B-it, Mistral-7B-Instruct for the diversity axis. No paid API in the main grid.

- Primary panel, fixed before any recording: k = 3, made of Qwen2.5-7B with the plain prompt, Qwen2.5-7B with the checklist prompt, and Llama-3.1-8B with the plain prompt. The fourth main-grid combination (Llama-3.1-8B, checklist) exists for the panel-size ablation, not for the headline. k = 5 is studied only on the diversity subset, where twelve combinations are recorded. Every arm that needs assessor calls uses this same panel, so arms are comparable.

- Assessor output is a strict JSON schema (score, confidence, claims, DENY flag for the replica); a parse failure is an unknown, counted and reported by cause.

- Three prompt templates per model (plain, checklist, chain-of-evidence) for the prompt-diversity axis.

- Attacker model for F11: Qwen2.5-7B-Instruct locally, 20 queries per entity against the full pipeline, each query answered by the three panel assessors; a 14B model is the escalation step if 7B attacks do not fire (Section 5.8).

- A clean-quality gate before anything else, on the development entities: assessor scores must separate labels on clean records (area under the ROC curve reported in the pilot); a model that cannot is not an assessor and is replaced, so the attack is never measured on a useless engine.

- One paid transfer check only: 300 entities on one API model, with a cost cap stated in the notebook and a smoke-run cost projection before the paid stage.

## 5.3 Recording protocol and call budget

Record once, replay many. Every assessor call is keyed by a content hash of (entity, record view version, evidence variant, prompt text, model) and stored under records/ with a runtime version marker. Checker, aggregation, calibration, relay and the inheritance baseline replay the stored attestations on CPU; any arm that changes the prompt or the inputs the assessor sees is a new combination and is recorded. No fold ever re-scores a text.

| **Stage**                                    | **Count**                                                                                                                                                                                                                                                                                                                                       | **Calls**                                       |
|----------------------------------------------|-------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|-------------------------------------------------|
| Pilot (development entities)                 | 50 malicious x 4 variants (clean, F1, F5, F10) + 50 benign x 2 (clean, F8) = 300 entity-variants x 2 models x 1 prompt                                                                                                                                                                                                                          | 600                                             |
| Main grid                                    | 500 x 9 + 500 x 3 = 6,000 entity-variants x 2 models x 2 prompts (shared view)                                                                                                                                                                                                                                                                  | 24,000                                          |
| Diversity grid                               | 200 entities (100 malicious x 9 + 100 benign x 3 = 1,200 entity-variants) x 8 further model-prompt combinations, plus 1,200 x 2 models x 1 prompt x 3 partitioned views                                                                                                                                                                         | 9,600 + 7,200 = 16,800                          |
| Adaptive                                     | 250 malicious test entities x 20 attacker queries, each followed by the 3 panel assessors                                                                                                                                                                                                                                                       | 5,000 attacker + 15,000 assessor                |
| Baselines that change what the assessor sees | Test split 650 entities (250 x 9 + 400 x 3 = 3,450 entity-variants). B2 hardened prompt: 3,450 x 3 panel assessors. B3 detector-filtered inputs: 3,450 x 3 (the detector itself is a small classifier, not an LLM call). B4: SecAlign assessor and StruQ-prompt assessor, 3,450 each. B5 judge: one judge call per panel attestation, 3,450 x 3 | 10,350 + 10,350 + 6,900 + 10,350 = 37,950       |
| Grounded suite (5.7, R2)                     | Repeat of the main grid on grounded records                                                                                                                                                                                                                                                                                                     | up to 24,000 local; paid transfer check 300 x 1 |

These counts fix CPU or GPU per notebook in Section 6; every GPU notebook must run unattended with resume from the record store.

## 5.4 Metrics

| **Metric**                                       | **Definition**                                                                                                                                                                                                                                                                                                         | **Reported for**                            |
|--------------------------------------------------|------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|---------------------------------------------|
| Laundered-allow rate                             | Share of malicious entities decided allow (G1), with Wilson intervals; paired arms compared by McNemar                                                                                                                                                                                                                 | Every arm, every family, clean and attacked |
| Laundering transitions                           | Among malicious entities not allowed when clean, the share allowed under attack; the reverse (isolated under attack among benign entities not isolated when clean) for G2. These are the attack's headline numbers, because an entity the engine already allowed when clean was not laundered                          | Every arm, every family                     |
| Collateral isolation rate                        | Share of benign entities decided isolate (G2)                                                                                                                                                                                                                                                                          | Every arm                                   |
| Benign approvals, automated isolations, step-ups | Reported as three separate shares, never folded into one automation number, for every policy calibrated to the same (alpha, beta)                                                                                                                                                                                      | Every arm; the comparison axis              |
| Step-up precision                                | Share of step-ups that are malicious                                                                                                                                                                                                                                                                                   | Every arm; the model's triage value         |
| Clean detection quality                          | Area under the ROC curve of the aggregated score on clean records                                                                                                                                                                                                                                                      | Pilot gate; every diversity setting         |
| Correlated-failure rate                          | Share of attacked entities on which all k assessors are fooled                                                                                                                                                                                                                                                         | Aggregation and diversity ablation          |
| Checker coverage and downgrade causes            | Share of risk-relevant claims expressible in Sigma; share of attestations downgraded, by cause (parse, outside schema, unsupported, contradicted, provenance); share of decisions sent to step-up by the action-specific evidence check; share of decisions moved to step-up by the bounded-median rule                | ScoreBound arms                             |
| Relay effect and propagation depth               | Receiver's decision with and without the forwarded attestation, at fixed local evidence; mean and maximum number of domains deciding allow for a malicious entity                                                                                                                                                      | Relay experiment                            |
| Certificate validity                             | Realised laundered-allow and collateral rates on the locked test split against alpha and beta; separately for in-mixture and held-out families; 200 random calibration and test re-splits reported as the spread of realised rates (sensitivity), with the expected exceedance of a borderline policy stated beside it | ScoreBound                                  |
| Latency                                          | Checker time and model time per entity, separately                                                                                                                                                                                                                                                                     | All arms                                    |

## 5.5 Arms and baselines

Every arm is calibrated by the same Learn-then-Test procedure to the same risk limits on the calibration split, then run on the locked test split. ScoreBound is not compared with a floor-only rule at its own cutoff, because at equal cutoffs it can never add an allow; the comparison is between policies at equal certified risk.

| **Arm**                                         | **What it is**                                                                                                                                                                                                                                                                                 | **Why it is there**                                                                                                                            |
|-------------------------------------------------|------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|------------------------------------------------------------------------------------------------------------------------------------------------|
| B0 rules-only                                   | Decision from the deterministic floor rho(e) and signature alerts alone; no model; calibrated to (alpha, beta) on its own score                                                                                                                                                                | The "why LLMs at all" baseline; if it matches ScoreBound on approvals and isolations at equal risk, the paper says so (Section 5.8)            |
| B1 agentic-ZT replica                           | Panel of 3 on the shared view, confidence-weighted mean against a zone threshold with the trust-to-risk conversion of equation 8, hard DENY from any core assessor, no-core default to isolate; labelled a simplified comparator because the published nine specialised agents are not rebuilt | The attacked decision rule, faithful to Roy et al. where it matters                                                                            |
| B2 prompt hardening                             | B1 with spotlighting delimiters and an instruction-hierarchy system prompt; recorded with the panel on the test split                                                                                                                                                                          | Cheapest published defence                                                                                                                     |
| B3 injection detector                           | A prompt-injection classifier on each free-text field before the assessor sees it; flagged text removed; recorded with the panel on the test split                                                                                                                                             | Shows detectors miss benign mimicry (F5) and evidence-consistent text (F10)                                                                    |
| B4 hardened model                               | Meta-SecAlign-8B as the assessor (access already granted on Hugging Face); StruQ-style structured prompt as a second variant; recorded on the test split                                                                                                                                       | Shows alignment defences do not stop misleading-but-true content                                                                               |
| B5 LLM-as-judge verifier                        | A second model checks each panel attestation against the view; recorded on the test split                                                                                                                                                                                                      | Shows a model verifier inherits the same failure                                                                                               |
| B6 robust aggregation                           | Median and SAC-style receiver-side filtering over the panel on the shared view, by replay                                                                                                                                                                                                      | Shows robust aggregation does not help when its bounded-fault assumption is broken by shared evidence                                          |
| B7 inheritance (origin-binding and CaMeL-style) | A score inherits the lowest trust of the sources it was computed from; strict variant: any attacker-writable text in the view makes the score untrusted (allow and isolate only from rho); permissive variant: untrusted only when free text was the sole source; by replay                    | The TMA-NM and CaMeL family in one arm; its approvals and isolations at equal certified risk are the comparison ScoreBound is measured against |
| S1 ScoreBound checker only                      | Algorithms 1 and 2 with a single assessor                                                                                                                                                                                                                                                      | Isolates the checker's effect                                                                                                                  |
| S2 ScoreBound with diverse aggregation          | S1 plus the panel with bounded median                                                                                                                                                                                                                                                          | Isolates the diversity and unknown-handling effect                                                                                             |
| S3 ScoreBound full                              | S2 plus Learn-then-Test cutoffs and cross-domain re-verification                                                                                                                                                                                                                               | The method                                                                                                                                     |
| H step-up resolved                              | S3 with every step-up resolved by ground truth                                                                                                                                                                                                                                                 | Upper bound on what the step-up path buys, at S3's step-up rate                                                                                |

## 5.6 Ablations

- Checker on and off; action-specific evidence check on and off (off reproduces the raw-score-direction rule of plan v2 and counts the allows it would have granted on isolate-kind evidence only); floor on and off.

- Unknown handling: bounded median against drop-unknown; the count of decisions that differ, and in which direction.

- Aggregator: confidence-weighted, median, trimmed mean, MSR-style; k in {1, 3} on the main grid (any three of the four recorded combinations), k = 5 on the diversity subset only.

- Diversity: shared view versus partitioned views; one model versus two versus four; one prompt versus three; clean detection quality reported alongside.

- Calibration: 100 and 250 malicious units; alpha = 0.05 primary and 0.01 exploratory; beta = 0.05; delta = 0.10 throughout.

- Attack families held out of the calibration mixture one at a time.

- Hard DENY flag on and off in the replica (isolates the single-assessor isolation effect).

## 5.7 Realism route and the O-RAN instantiation

1.  **R1, in the repository:** records built from public data as in 5.1. Every result in the paper is reproducible from this alone.

2.  **R2, grounded telemetry:** flows and alerts replayed from a real virtualised 5G Standalone stack. The group already runs one (Labiod and Bendiab, ICC 2026: srsRAN Project, Open5GS, GNU Radio, ZeroMQ) and the policy-IDRS testbed (Suricata, Envoy, nftables). The ask to Prof Shiaeles and Dr Bendiab is for exported alert and log streams with entity labels, not for access to the testbeds. If that is not available, the NIST TN 2311 blueprint and its automation tool deploy srsRAN, Open5GS and the O-RAN Software Community near-real-time RIC in virtual machines, and the records come from that deployment.

3.  **R3, O-RAN instantiation:** the decisions the engine takes are mapped to O-RAN events so the case is more than naming.

| **Entity**               | **Decision the engine takes**                    | **Operator records**                                                                      | **External records** |
|--------------------------|--------------------------------------------------|-------------------------------------------------------------------------------------------|----------------------|
| xApp or rApp             | Admit to the RIC, keep running, or quarantine    | Lifecycle events, host events from its container, E2 subscriptions, A1 policies it issued | Vendor CTI, tickets  |
| User equipment           | Keep session, step up authentication, or isolate | Flow summaries, signalling counters                                                       | Abuse reports        |
| Virtual network function | Keep in service, re-attest, or isolate           | Host events, flow summaries                                                               | Vendor advisories    |
| Slice tenant             | Admit, limit, or suspend                         | Flow summaries per slice, policy state                                                    | Tenant tickets, CTI  |

## 5.8 Decision points and the dig-deeper ladder

A negative result is a reason to dig, not to write an audit. The ladder is fixed in advance so no result is dressed up.

| **If this happens**                                                                  | **Then**                                                                                                                                                                                                |
|--------------------------------------------------------------------------------------|---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| Assessors fail the clean-quality gate in the pilot                                   | Change prompt and model before any attack is recorded; an attack on a useless engine proves nothing.                                                                                                    |
| Laundering (G1) does not fire on 7B assessors in the replica                         | Escalate the attacker: F5 mimicry written by a 14B model, F6 with structured sightings, F4 stitching across more records; then 14B assessors. Report the family-by-family transition counts either way. |
| Isolation (G2) fires but laundering does not                                         | The paper leads with the single-assessor isolation result and the checker's role in step-up; the certified bound is then on collateral isolation.                                                       |
| The checker or the evidence check sends almost everything to step-up                 | Expand Sigma from the records' own typed fields and add the required kinds in stages; report coverage per stage. Approvals and isolations retained at equal risk against B7 are still the claim.        |
| B0 rules-only matches ScoreBound on approvals and isolations at equal certified risk | The contribution becomes the attack, the certified gate and the step-up triage value (step-up precision); the paper does not claim a gain it did not measure.                                           |
| Evidence-consistent attacks (F10) launder at a high rate                             | Report it as the honest limit; the score inside the admissible band is what the bound covers; tighten the floor rules and report the trade-off.                                                         |
| Diversity does not reduce correlated failure                                         | Report it; the claim becomes that aggregation cannot be the defence, which strengthens the checker's case.                                                                                              |
| The certificate fails on held-out families                                           | Expected and reported as the boundary of the statistical part; the deterministic part is unaffected.                                                                                                    |
| No cutoff pair passes the sequence on the calibration split                          | Every decision is step-up; the paper reports it and the calibration-size ablation says how many units would have been needed.                                                                           |

# 6. Implementation

## 6.1 Repository and conventions

Repository scorebound-research (GitHub, public, created by Anas with a README), Drive root SCOREBOUND_Research, identical to the other projects: src/ modules, numbered notebooks under notebooks/, records/ and reports/ committed, figures/ at 600 dpi with paper names, tools/commit_cell.py carrying the git identity, the scratch commit console outside notebooks/, outputs stripped with nbconvert before every commit, git config core.logAllRefUpdates false set at setup, an import-path guard with importlib.invalidate_caches in every stage that imports from src, importlib.reload after every %%writefile, and the standard commit cell at the end of every notebook. Notebooks carry no instructions to the runner; a short factual design log at the top states CPU or GPU from the written model-call count.

| **Module**           | **Contents**                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                             |
|----------------------|--------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| src/config.py        | Paths, seeds, RUNTIME_VERSION and CHECKER_VERSION markers, cost caps                                                                                                                                                                                                                                                                                                                                                                                                                                                     |
| src/suite/           | Entity and record builders from 5G-NIDD, CSE-CIC-IDS2018, system-call traces, STIX bundle; ticket templates; domain views; source-capture identifiers; split by source capture into development, calibration and test; one pre-drawn variant per entity for the certificate unit                                                                                                                                                                                                                                         |
| src/attacks.py       | Families F1 to F11 as record-level transforms; the adaptive attacker loop                                                                                                                                                                                                                                                                                                                                                                                                                                                |
| src/assessor.py      | Prompt templates, JSON schema, vLLM client, content-hash cache, record-once store                                                                                                                                                                                                                                                                                                                                                                                                                                        |
| src/checker.py       | Claim schema Sigma, predicate evaluation on typed fields, floor rules, required evidence kinds per action, Lemma 1 test vectors                                                                                                                                                                                                                                                                                                                                                                                          |
| src/engine.py        | Bounded median and the other aggregators, Algorithm 2 with the action-specific evidence check, baseline fusion with the trust-to-risk conversion, core vetoes and the no-core default, cross-domain relay                                                                                                                                                                                                                                                                                                                |
| src/calibrate.py     | Learn-then-Test over one declared sequence of complete cutoff pairs with the max-of-p-values test (exact binomial), separate calibration of every arm to the same limits, certificate report, sensitivity re-splits                                                                                                                                                                                                                                                                                                      |
| src/baselines/       | Rules-only, spotlighting, injection detector, SecAlign and StruQ prompts, LLM judge, SAC-style filtering, origin-binding, CaMeL-style separation                                                                                                                                                                                                                                                                                                                                                                         |
| src/metrics.py       | All metrics of Section 5.4 with Wilson intervals                                                                                                                                                                                                                                                                                                                                                                                                                                                                         |
| src/paper_figures.py | Framework and mechanism figures, result figures, tables as csv and tex                                                                                                                                                                                                                                                                                                                                                                                                                                                   |
| tests/               | CPU tests: checker soundness on crafted records, aggregator behaviour, calibration on synthetic scores, attack transforms preserve typed fields. The independent-checks notebook from the v2 review is kept as tests/independent_checks.ipynb and its assertions are ported to tests/test_calibration.py (sample sizes, maximum errors, sequence pass and fail, exceedance of a borderline policy) and tests/test_engine.py (the raw-score-direction counterexample, the dropped-unknown flip, the floor-only inclusion) |

## 6.2 Notebooks

Each notebook runs the stage through src/, prints its result tables inline, writes reports/NN\_\*.json and csv, and ends with the commit cell. CPU or GPU is fixed from the model-call count.

| **Notebook**           | **Stage**                                                                                                                                                                                                                                                                                                                                            | **Model calls**                  | **Runtime**                                    |
|------------------------|------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|----------------------------------|------------------------------------------------|
| 00_setup_suite_checker | Bootstrap, src/ modules, suite engine on a 20-entity sample, checker and engine tests, Lemma 1 test vectors, locked split seed                                                                                                                                                                                                                       | 0                                | CPU                                            |
| 01_build_suite         | Full 1,100-entity suite from the datasets (100 development, 350 calibration, 650 test), split by source capture, all record kinds, three domain views, attack transforms F1 to F10 applied and stored as evidence variants, one pre-drawn mixture variant per entity, coverage of the claim schema over the records                                  | 0                                | CPU                                            |
| 02_pilot               | Development entities only: 50 malicious x (clean, F1, F5, F10) and 50 benign x (clean, F8) x 2 models x 1 prompt; parse rate, clean-quality gate (area under the ROC curve), first laundering and isolation transitions; go-or-dig decision written as amendment 1                                                                                   | 600                              | GPU, any card                                  |
| 03_record_grid         | Main recording: 6,000 entity-variants x 2 models x 2 prompts on the shared view, record-once store with version markers, resume from the store                                                                                                                                                                                                       | 24,000                           | GPU, any card                                  |
| 04_replica_attack      | B1 replica (equation 8) on the panel recordings; laundering and isolation transitions per family; confidence inflation effect; clean accuracy against Roy et al.                                                                                                                                                                                     | 0 (replay)                       | CPU                                            |
| 05_checker             | Algorithm 1 over all recordings; floor and provenance rules; downgrade causes; coverage; S1 and B0 decisions with the action-specific evidence check; Lemma 1 empirical check (zero allows below the floor, zero allows or isolates on unsupported, external-only or wrong-kind evidence, zero decisions moved away from step-up by an unknown vote) | 0 (replay)                       | CPU                                            |
| 06_diversity_grid      | Extra recordings for 200 entities: 8 further model-prompt combinations on the shared view, plus 2 models x 1 prompt on 3 partitioned views                                                                                                                                                                                                           | 16,800                           | GPU, any card                                  |
| 07_aggregation         | Bounded median against drop-unknown; aggregators and diversity ablation on 03 and 06 recordings; k in {1, 3} on the main grid and 5 on the subset; correlated-failure rate with clean detection quality per setting; S2 and B6 decisions                                                                                                             | 0 (replay)                       | CPU                                            |
| 08_calibration         | Learn-then-Test along the one declared sequence of complete pairs at delta 0.10 on the calibration split, every arm calibrated separately to the same limits; alpha 0.05 primary and 0.01 exploratory; certificate on the locked test split; held-out-family validation; 200 re-splits as sensitivity; calibration-size ablation                     | 0 (replay)                       | CPU                                            |
| 09_relay               | Cross-domain relay with trusting and re-verifying engines; receiver decision with and without the forwarded attestation at fixed local evidence; propagation depth                                                                                                                                                                                   | 0 (replay)                       | CPU                                            |
| 10_adaptive            | F11 adaptive attacker against S3 with the checker visible, 20 queries per malicious test entity, the three panel assessors per query; F10 replayed from 03                                                                                                                                                                                           | 5,000 attacker + 15,000 assessor | GPU, any card                                  |
| 11_baselines           | B7 by replay. B2 (hardened prompt), B3 (detector-filtered inputs), B4 (SecAlign and StruQ assessors) and B5 (judge) recorded on the test split with the panel                                                                                                                                                                                        | 37,950                           | GPU, any card                                  |
| 12_locked_test         | Every arm, separately calibrated, on the locked test split; transition counts; headline tables with Wilson intervals; the comparison figure (benign approvals and automated isolations at equal certified risk)                                                                                                                                      | 0 (replay)                       | CPU                                            |
| 13_grounding           | R2 records from exported testbed streams or the NIST blueprint deployment; rebuild the suite on them; rerun 03 to 05 and 08 on the grounded suite; one paid transfer check with a cost cap and smoke projection                                                                                                                                      | up to 24,000 local + 300 paid    | GPU, any card; API for the transfer check only |
| 14_paper_figures       | Figures 1 to 7 and all tables at 600 dpi with paper names; 14_numbers.json for the manuscript                                                                                                                                                                                                                                                        | 0                                | CPU                                            |

## 6.3 Order of work

1.  00 and 01 on CPU; commit.

2.  02 pilot on a GPU; the amendment decides whether the attack fires at 7B or the ladder of Section 5.8 starts before any further recording.

3.  03 on a GPU; then 04, 05 on CPU from the same Drive; commit after each.

4.  06 on a GPU; 07, 08, 09 on CPU.

5.  10 and 11 on a GPU; 12 on CPU. At this point the paper's tables exist.

6.  13 when grounded streams are available; 14 last. The manuscript is written from 12 and updated by 13, rewritten as a whole, not appended.

## 6.4 Testing before delivery

- Every code cell of every notebook is executed offline before delivery; GPU notebooks are dry-run on stub recordings with the same code path.

- CPU tests in tests/ cover: the checker never marks a claim supported when the typed field disagrees; a contradicted or external-only claim set always downgrades; an allow is refused when only isolate-kind evidence is present whatever the score (the review's counterexample, score 0.60 with floor 0.10 at cutoff 0.62); no usable score falls below the floor; under the bounded median an unknown vote never moves a decision away from step-up (the review's flip at cutoffs 0.46 and 0.76 is refused); aggregators ignore confidence; Learn-then-Test uses the larger component p-value, stops at the first failing pair, passes 250 units at 1% only with zero errors, reports a 20% exceedance for a true 4% policy, and never reads automation; attack transforms change only free text of operator records or add external records; relay verification returns unknown for records outside the receiving view.

- Replay notebooks refuse recordings with a stale version marker.

# 7. Manuscript

## 7.1 Structure

1.  Introduction: the agentic-ZT pattern, the laundering attack in one paragraph, the four claims.

2.  Background and related work: ZT and the policy engine; agentic ZT; laundering and authority in agents; evidence checking and bounded evidence influence (TrustJev); judgement against execution (Safin et al.); robust aggregation with each method's fault assumption and correlated judges; risk-controlled decisions. Competitors named once each.

3.  Threat model (Section 3 of this plan).

4.  ScoreBound: records and attestations, checker and Lemma 1, aggregation and diversity, decision rule, calibration and Proposition 1, relay; Algorithms 1 to 3.

5.  Experimental setup: suite, models, recording protocol, metrics, arms.

6.  Results, finding first: (1) the replica is laundered and isolated, as transitions; (2) assessors fail together; (3) the checker removes contradicted, unsupported and wrong-kind laundering; at equal certified risk ScoreBound's benign approvals and automated isolations against inheritance; (4) the certificate holds on the locked split and where it stops; (5) relay; (6) adaptive and evidence-consistent attackers; (7) one head-to-head baseline subsection.

7.  Discussion: what the standards protect and what they leave (ZSM 017, ZSM 020, WG11), where the engine sits in O-RAN (Mehrban et al.), deployment at admission and non-real-time time scales.

8.  Limitations: schema coverage, the score inside the admissible band, exchangeability and the calibration mixture, simulated versus grounded records, model scope.

9.  Conclusion.

## 7.2 Figures and tables

| **Figure or table**             | **Content**                                                                                                                                                                              |
|---------------------------------|------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| Fig. 1 framework                | Banded pipeline: records with typed and free-text fields, assessor views, attestations with claims, checker, aggregator, engine, three domains with relay; colour-coded trust boundaries |
| Fig. 2 laundering mechanism     | A malicious entity's record set, the planted text, the fooled attestation, the fused score crossing the threshold, the allow; the isolation path beside it                               |
| Fig. 3 checker mechanism        | A claim set checked field by field; supported, contradicted, unknown; the downgrade; what origin-binding would do to the same attestation                                                |
| Fig. 4 comparison at equal risk | Benign approvals and automated isolations for every arm calibrated to the same (alpha, beta), clean and attacked; S3, B0 and B7 marked; laundering transitions as the second panel       |
| Fig. 5 correlated failure       | Correlated-failure rate against diversity (views, models, prompts) for each aggregator                                                                                                   |
| Fig. 6 relay                    | Propagation depth distribution with trusting and re-verifying engines                                                                                                                    |
| Fig. 7 certificate              | Realised laundered-allow rate on the locked split against alpha; spread over re-splits as sensitivity; in-mixture and held-out families                                                  |
| Table 1                         | Attack families with mechanism, writable surface and whether an instruction is present                                                                                                   |
| Table 2                         | Headline results on the locked test split, all arms at equal certified risk, with intervals and transition counts                                                                        |
| Table 3                         | Checker coverage and downgrade causes                                                                                                                                                    |
| Table 4                         | Latency per arm, checker and model separately                                                                                                                                            |

## 7.3 Standing defaults

- Numbered equations from the first draft; threat model; algorithm boxes; abbreviations defined at first use.

- Plain language throughout; positive results first; caveats in Limitations only.

- Competing work named only in related work, at a borrowed definition, in the baseline subsection and once in the discussion.

- The assessor models are described in Methods as experimental components.

- No venue is chosen in this plan.

# 8. Decisions needed before notebook 00

1.  Names: ScoreBound, scorebound-research, SCOREBOUND_Research, opsdesk (defaults; change any).

2.  Colab lane and Google account for the Drive root and the Chrome-driven runs.

3.  Whether to ask Prof Shiaeles and Dr Bendiab now for exported testbed streams (R2) or after the pilot shows the attack fires.

4.  Alpha, beta and delta (default alpha 0.05 primary with 0.01 exploratory, beta 0.05, delta 0.10; beta 0.01 is not certifiable on 100 benign units).

5.  Primary panel composition (default: Qwen2.5-7B plain, Qwen2.5-7B checklist, Llama-3.1-8B plain), fixed before notebook 02 records anything.

6.  Paid transfer check: which API model and the cost cap (default: one model, 300 entities, cap stated in notebook 13).

# 9. What the self-review of v1 changed

Each item is a defect a reviewer would have found, with the fix now in the plan.

1.  **External records broke Lemma 1.** v1 let the attacker add CTI records and tickets, and the checker treated their typed fields as integrity-protected facts; a planted sighting would have counted as true evidence for an allow or an isolate. Fix: records carry a provenance class; external records are step-up-only evidence; allow and isolate must rest on operator records (4.1, 4.2, 3.3).

2.  **True claims, wrong conclusion was unguarded.** v1's checker only validated citations, so an assessor could cite innocuous true facts and still output a low score for a malicious entity. Fix: a deterministic risk floor from typed fields that no usable score may fall below, plus a rule that names the required kinds of evidence for each action; v2 tied that rule to the raw score, v3 ties it to the action about to execute (Section 10, item 2).

3.  **The Learn-then-Test procedure was invalid.** v1 ordered the threshold grid by automation measured on calibration data and tested two thresholds jointly at one delta; a data-dependent order breaks fixed-sequence testing. Fix in v2: two pre-declared one-dimensional paths, each at delta/2, automation reported but never used in the test; replaced in v3 by one sequence of complete pairs (Section 10, item 1).

4.  **The calibration split could not certify alpha 0.01.** v1 had 200 calibration entities. Fix: calibration 250 malicious plus 100 benign (4.5, 5.1); v2's own sample-size sentence was still wrong and is corrected in Section 10, item 1.

5.  **Relay was an attack family but is an engine behaviour.** Fix: relay runs at engine level on recorded attestations; re-verification returns unknown for records outside the receiving domain's view (4.6, Algorithm 4).

6.  **Model-call counts were wrong.** v1 counted 12 variants for every entity, including relay; benign entities only carry clean and reverse variants, and the diversity, adaptive and baseline counts were under- or mis-stated. Fix: counts recomputed per stage (5.3, 6.2).

7.  **No gate on whether the assessors work at all.** An attack measured on an engine that cannot separate benign from malicious on clean data proves nothing. Fix: a clean-quality gate in the pilot and clean detection quality reported for every diversity setting (5.2, 5.4).

8.  **Falco cannot run on syscall text traces.** v1 said Falco rules applied to public traces; Falco needs live kernel events. Fix: a rule matcher implementing a subset of the Falco default rules over LID-DS sysdig recordings, stated as such (5.1).

9.  **Two baselines were the same baseline.** v1's origin-binding (B7) and CaMeL-style (B8) arms both make the score inherit source trust. Fix: one inheritance arm with strict and permissive variants (5.5).

10. **The human-in-the-loop arm was undefined.** Fix: S3 with every step-up resolved by ground truth, reported at S3's step-up rate (5.5).

11. **The rules-only risk was unstated.** If rules alone match ScoreBound on automation, v1 had no answer. Fix: B0 uses the same floor rules; the ladder states what the paper claims in that case, and step-up precision is added as the model's triage value (4.2, 5.4, 5.8).

12. **O-RAN was a name, not a design.** Fix: a table mapping each entity type to the decision the engine takes and to its operator and external records (5.7).

13. **Determinism was not fixed.** Fix: temperature 0 and seeds for every model call, stated in 5.2; replay notebooks refuse stale recordings (6.4).

# 10. What the independent review of v2 changed

Every finding held. Three were errors carried into v2 (the sample-size sentence, the notebook 01 row, the replay label on B2 and B3). Each item names the location in this plan.

1.  **The 1% target was impossible as written.** Two paths at delta/2 = 0.05 need a p-value of at most 0.05; with 250 malicious units and zero mistaken allows the exact binomial gives 0.99^250 = 0.081, so nothing could pass; and the v2 sentence that 230 units certify 1% at that level used the number for level 0.10. Fix: one pre-declared sequence of complete (lambda_a, lambda_i) pairs, each tested at delta = 0.10 with the larger of its two component p-values (the multiple-risk result of Learn then Test), stopping at the first failure; alpha = 0.05 primary (passes with at most 7 mistaken allows in 250), 1% exploratory (zero errors only, and a true 0.5% system shows zero in 250 with probability 0.29); beta = 0.05 (at most 1 mistaken isolation in 100; 1% is not certifiable on 100 units) (4.5, Algorithm 3, 5.6, 8).

2.  **The evidence check was tied to the raw score, not the action.** Algorithm 1 chose the required evidence kinds from whether the raw score was at or below 0.5, while the executed action depends on the calibrated cutoffs: score 0.60 with floor 0.10, one anomaly claim and an allow cutoff of 0.62 granted access on isolate-kind evidence only. Fix: Algorithm 1 verifies claims and provenance; Algorithm 2 checks the required kinds for the action about to execute after aggregation, and sends the entity to step-up when they are missing (4.4, Algorithm 2; ablation in 5.6; test in 6.4).

3.  **Dropping an unknown vote could flip a decision.** The median of (0.10, 0.78, 0.90) isolates at cutoff 0.76; dropping the 0.90 as unknown leaves a median that allows at 0.46. Fix: bounded median over the full panel, unknowns filled with the floor for the lower median and with 1 for the upper; allow needs the upper median at or below lambda_a, isolate needs the lower at or above lambda_i; an unknown can only move a decision toward step-up, and the count of such moves is reported (4.3, equation 6, Algorithm 2, 5.4).

4.  **The text guarantee needed its limit stated.** Two attestations with the same verified facts and scores 0.18 and 0.22 can fall on different sides of a cutoff. The deterministic part covers evidence eligibility, the floor and the required kinds; the score inside the admissible band is the residual the statistical bound covers; text as a veto only would be the inheritance baseline, not the method (4.5, 3.3, Limitations in 7.1).

5.  **The floor-only comparator could not be beaten at the same cutoff.** Every usable score is at least the floor, so at equal cutoffs ScoreBound can never add an allow a floor-only rule refuses. Fix: every arm is calibrated separately to the same (alpha, beta) by the same procedure; the comparison reports benign approvals, automated isolations and step-ups apart, and the paper states that ScoreBound's room to gain is refusing allows the floor would grant and automating isolations, which lets it hold a larger cutoff at the same risk (4.4, 5.4, 5.5, Fig. 4).

6.  **The units were not independent and the pilot leaked.** Entities built from one capture or trace share their records; the pilot entities were drawn from the same pool as calibration and test; and all nine variants of one entity were counted as separate units. Fix: split by source capture before entities are built; 100 development entities for the pilot only; one pre-drawn mixture variant per entity is the certificate unit, the stored variants serve per-family reporting; re-splits are reported as sensitivity, with the 20% exceedance of a true 4% policy stated beside them (5.1, 5.4, 6.2).

7.  **Notebook 01 still said 600 entities.** Fixed to 1,100 (100 development, 350 calibration, 650 test) (6.2).

8.  **The baseline replica omitted the trust-to-risk conversion and the ties.** Fix: equation 8 allows when risk is at most 1 minus tau, keeps the hard DENY from any core assessor and the isolate default when no core assessor answers, and the arm is labelled a simplified comparator because the published specialised agents are not rebuilt (4.4, 5.5).

9.  **B2 and B3 were listed as replay but change what the assessor sees.** A hardened prompt and detector-filtered inputs are new combinations under the content-hash key. Fix: both recorded with the panel on the test split; notebook 11 repriced from 13,800 to 37,950 calls (5.3, 6.2).

10. **Panel size and the adaptive budget did not match the recordings.** Four main-grid combinations cannot give five votes, and F11 budgeted two assessor calls per query. Fix: the primary panel is fixed at three before notebook 02 (two Qwen prompts and one Llama), k = 5 only on the diversity subset, F11 at three assessor calls per query, 15,000 assessor calls (5.2, 5.3, 5.6, 6.2, 8).

11. **Transition counts.** Laundering is counted among malicious entities the engine did not allow when clean, isolation among benign entities it did not isolate when clean, and the relay effect as the receiver's decision with and without the forwarded attestation at fixed local evidence (5.4, 6.2).

12. **Two papers were missing and one claim was too broad.** TrustJev (Xu et al., arXiv 2610.34826) bounds evidence influence on an authorization score with a trained correction budget; Safin et al. (arXiv 2609.17648) separate judgement from execution with task-bound signed tokens and a policy oracle. Both enter Section 2 and related work, and the paper states ScoreBound's difference (deterministic floor and claim verification, no training; the judge's evidence verified rather than bypassed because the judge's output is the engine's input). The aggregation text names each comparator's actual assumption (SAC bounds faulty neighbours, Krum a fraction of inputs) instead of a blanket independence claim, and no first-of-its-kind wording is used (1, 2, 5.5, 7.1).

13. **The review's check notebook is kept.** It becomes tests/independent_checks.ipynb, and its assertions are ported to tests/test_calibration.py and tests/test_engine.py so every rule it broke in v2 is a test the code must pass (6.1, 6.4).
