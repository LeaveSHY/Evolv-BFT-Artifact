# Dynamic Membership Reconfiguration (DMR)

DMR coordinates the handover from one validator set to the next across all MPA pipelines.

1. [`AuthorizeAndInstall`](coordinator.go#L1052) validates the transition and installs the [successor configuration](activation.go#L469).
2. On restart, [`AuthorizeAndInstallForRecovery`](coordinator.go#L1059) installs the certified configuration while voting remains disabled.
3. [`Recover`](coordinator.go#L1877) reconciles the recorded transition before voting can resume.

The recovery tests check that [each pipeline installs the same successor](coordinator_test.go#L835) and that [replaying an installation cannot release voting early](coordinator_test.go#L795).

[🚀 Run the prototype](../../../../README.md#run-the-prototype) · [MPA](../mpa/) · [SEA](../../sea/)
