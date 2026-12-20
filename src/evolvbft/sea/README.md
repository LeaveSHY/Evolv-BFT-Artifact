# Self-Evolving Adaptation (SEA)

[↩ Prototype](../../../README.md#run-the-prototype) · [MPA](../consensus/mpa/) · [DMR](../consensus/dmr/)

SEA uses authenticated observations to generate interpretable proposals for runtime settings. The [Go node](../../cmd/evolvbft/sea_runtime.go#L188) applies batch limits, proposal intervals and timeouts, and submits requests to join or leave. MPA and DMR enforce the consensus and membership rules.

### 🧭 Adaptation path

1. The [node runtime](../../cmd/evolvbft/sea_runtime.go#L61) collects observations. [`Controller.Tick`](controller.go#L289) obtains a policy proposal and applies the configured limits.
2. For an additive policy, [`Explain`](additive_policy_v1.go#L82) returns the score and each feature's contribution.
3. The [safety filter](safety.go#L157) checks proposed evictions. When enabled, the [effects journal](effects_v1.go#L280) records the original and checked actions separately.

At adaptation interval $t$, the policy version $\nu_t$ determines how the controller maps the score $z_t$ after exploration to a raw proposal $u_t$. [`MapPositiveParameterV1`](additive_policy_v1.go#L188) shows the mapping for a positive parameter. During warmup, the controller proposes no change.

### 🧪 Checked behavior

The [replay test](additive_policy_v1_test.go#L19) recovers the score of 0.25 and the contribution of each feature. In the [committee size test](controller_test.go#L117), the controller raises a proposed size of 3 to the minimum of 4. The [node](../../cmd/evolvbft/sea_runtime.go#L200) keeps the full quorum for certification. [Trust estimates](safety_hardening_test.go#L9) cannot lower the certified fault bound.

Use the [node options](../bootstrap/config.go#L94) `-sea-enabled` to enable the controller and `-sea-policy` to select a policy.
