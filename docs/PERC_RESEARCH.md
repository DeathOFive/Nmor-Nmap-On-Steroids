# PERC research prototype — Alpha 4

**Research question:** Can a network measurement tool make useful service claims with explicit evidence provenance, abstention and a finite-sample error bound, while a reference monitor bounds autonomous tool calls?

This is a testable hypothesis, not a claim of novelty, performance or security certification. The Rust scanner retains the Alpha 3 protocol observation engine. The Python 3 standard-library research companion operates exclusively on local files. It is not a live autonomous scanner, an MCP tool or a CVE feed client.

## Protocol and model

One observation unit is an independently sampled, independently labelled service instance. `unit_id` identifies that unit (one row per unit); it must not be a random ID assigned to repeated scans of the same instance. Split by machine/deployment or independent cluster; if clusters are dependent, the simple IID bound below is not valid. Ground truth must come from a controlled fixture or independently verified inventory. Use a JSON array of objects:

```json
[{"unit_id":"fixture-001","label":"http","port_hint":"http","observed_protocol":"http"}]
```

Use a fixed label vocabulary, including an explicit `other` class when appropriate. A missing observation is `null` or `unknown`. The model uses the joint feature X=(port_hint, observed_protocol), not independent likelihoods for correlated observations. Let n(x,y) be the training count, K the number of classes, and alpha > 0 a pre-specified smoothing constant. The categorical posterior predictive score under a symmetric Dirichlet prior is

    q(y|x) = (n(x,y)+alpha)/(sum_j n(x,j)+K alpha).

This is a model score, not automatically a calibrated probability. Entropy is H(q) = -sum_y q(y|x) log2 q(y|x). An unseen X, tied maximum, or maximum below threshold tau results in abstention. This prototype does not claim calibration of individual predictions. The threshold must be fixed before validation; training, calibration/validation, and test units must be disjoint. IDs alone cannot prove independence or absence of leakage. No distribution shift guarantee.

For fixed model/rule f, let A = 1 if f accepts and E = 1 if its accepted label is incorrect. Selective risk R = P(E=1 | A=1). Conditional on m > 0 accepted IID validation units, k accepted errors yield empirical risk k/m and Hoeffding upper bound U = min(1, k/m + sqrt(log(1/delta)/(2m))). At confidence 1-delta, R <= U under the assumptions. Certify only when U <= epsilon. If m=0 the bound is undefined and the rule is not certified. Repeated threshold selection on the same validation data invalidates this guarantee; use a fresh split or a valid simultaneous correction. The certificate is a conditional statement about a population, not a per-target guarantee. At zero errors, 95% confidence and epsilon=0.05 require at least 600 accepted independent units. The demo is not evidence that these assumptions hold for actual scan data.

## Reproduce the workflow

```sh
PYTHONPATH=research python3 -m unittest discover -s research/tests -v
python3 research/demo.py --output-dir demo-output
python3 research/perc.py train training.json -o model.json
python3 research/perc.py certify model.json validation.json -o certificate.json
python3 research/perc.py evaluate model.json certificate.json test.json -o results.json
python3 research/perc.py assess model.json scan.json -o assessment.json
```

`scan.json` is a completed Nmor schema 1.0 JSON file. Assessments are offline estimates, regardless of the certificate, since a deployment distribution check is not implemented. SHA-256 hashes link canonicalized source objects and model artifacts; they are not signatures, tamper-proof logs, or proof of measurement origin.

## Policy invariant

The experimental MCP service accepts literal loopback IPs only, rejects reverse DNS, and pre-reserves an upper bound c = n*p*(1+I_service) for a scan or c = n*p for discovery. Each call reserves at most 512 attempts, and a session starts with 2048 attempts. No refunds; requests are sequential; a call deadline is capped at 30 seconds and a session expires after 15 minutes. This is an application-layer bound, not an OS sandbox or byte-budget guarantee. CLI is outside the policy. A process restart creates a new session. It does not protect against hostile local services, IPC bypass, or agent access to other tools.

Induction: initially b=B>=0. Each accepted request must satisfy c<=b and assigns b'=b-c>=0. Therefore sum(c_i)=B-b<=B for all accepted prefixes. If execution performs at most c_i connection attempts and all attempts occur only via mediated MCP execution, actual attempts are bounded by B. Source inspection indicates the current scanner attempts one connection per selected port and at most one service probe per open port. The Rust tests and runtime checks must still verify the implementation; this is a conditional proof, not formal verification of all Rust code.

## Offline CVE candidates

Only explicitly operator-verified inventory, not HTTP/SSH banners, is accepted for exact matching against an operator-supplied local catalog. Inventory rows need vendor, product, version, source, evidence=`operator_verified_inventory`. Catalog rows need vendor, product, version, cve and source. Run `python3 research/perc.py correlate inventory.json catalog.json`. Matches are candidates for human review, not proof of vulnerability. No ranges, CPE mapping, patch/backport logic, live NVD or CVSS inference. The source declarations are not independently authenticated. Do not distribute fictional CVE examples as facts.

## Preregistered evaluation plan (not yet executed)

- Independent controlled fixtures, varied port conventions, misleading or absent banners, alternate service configurations and distinct network conditions. Record exact OS, CPU, memory, software version, timeouts and repeated-test grouping.
- Compare identical TCP-connect semantics and port sets; test discovery and service identification separately. Report timeout/retry policy, and no-response states; do not equate a 1-second timeout with Nmap filtering proof. Run baseline tools in randomized paired order on controlled fixtures.
- Primary endpoint: selective error with coverage; secondary: multiclass Brier score among scored instances (report coverage), service classification accuracy, latency, RSS, CPU, and state agreement. Use paired comparisons and cluster bootstrap confidence intervals at the independent unit level. Separate training/validation/test and publish anonymized fixture manifests, code and environment versions.
- Ablations: port hint alone, observation alone, joint feature; policy enabled/disabled in a local controlled test; report denied requests and budget invariants. Include malformed input tests, conflicting labels, and out-of-distribution services. Report failed or inconclusive results.
- Compare against Nmap's existing table-derived and actively probed service labels and research on statistical service identification. A systematic related-work review must establish a defensible research gap before submission.

## Manuscript outline

Introduction and threat model; related work; formal problem; evidence and governance architecture; selective inference and conditional proof; implementation; preregistered methodology; actual results and limitations; reproducibility statement. No measured journal claims or invented citations are included in this development snapshot.
