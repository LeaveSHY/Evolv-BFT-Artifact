# Self-Evolving Adaptation (SEA)

[↩ Prototype](../../../README.md#run-the-prototype) · [MPA](../consensus/mpa/) · [DMR](../consensus/dmr/)

SEA uses observations from the running node to propose changes to batch sizes, timeouts and membership. MPA and DMR enforce the consensus and membership rules.

### 🧭 Adaptation path

1. The [node runtime](../../cmd/evolvbft/sea_runtime.go#L61) collects observations. [`Controller.Tick`](controller.go#L289) obtains a policy proposal and applies the configured limits.
2. For an additive policy, [`Explain`](additive_policy_v1.go#L82) returns the score and each feature's contribution.
3. The [safety filter](safety.go#L157) checks proposed evictions. When enabled, the [effects journal](effects_v1.go#L280) records the original and checked actions separately.

### 🧪 Checked behavior

The [node options](../bootstrap/config.go#L94) enable the controller with `-sea-enabled` and select a policy with `-sea-policy`.

The tests check [score replay](additive_policy_v1_test.go#L19), [committee size limits](controller_test.go#L117) and [the certified fault bound](safety_hardening_test.go#L9).
