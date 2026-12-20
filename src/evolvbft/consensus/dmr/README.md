# Dynamic Membership Reconfiguration (DMR)

[↩ Prototype](../../../../README.md#run-the-prototype) · [MPA](../mpa/) · [SEA](../../sea/)

DMR embeds seamless handover into ongoing pipelines to sustain consensus without stalls during membership changes.

### 🧭 Transition path

1. [`AuthorizeAndInstall`](coordinator.go#L1052) validates the transition and installs the [successor configuration](activation.go#L469).
2. On restart, [`AuthorizeAndInstallForRecovery`](coordinator.go#L1059) installs the certified configuration while voting remains disabled.
3. [`Recover`](coordinator.go#L1877) reconciles the recorded transition before voting can resume.

### 🧪 Checked behavior

After a restart, [all pipelines must agree on the successor configuration](coordinator_test.go#L835). A validator that [replays an installation](coordinator_test.go#L795) must still wait for recovery to finish before it can vote.
