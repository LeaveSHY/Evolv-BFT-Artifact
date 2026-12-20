# Multi-Pipeline Agreement (MPA)

[↩ Prototype](../../../../README.md#run-the-prototype) · [DMR](../dmr/) · [SEA](../../sea/)

Each pipeline commits blocks independently. The global orderer merges the committed blocks into a single sequence for execution.

### 🧭 Execution path

1. The pipeline engine checks [proposals](engine.go#L2130) and collects [votes](engine.go#L2422).
2. [`SubmitCommitted`](orderer.go#L560) checks each block's [global rank](../../types/rank_authority.go#L18). [`NextDelivery`](orderer.go#L639) waits for the next rank before delivering a block.
3. [`InspectOwnPrefix`](own_prefix.go#L45) checks execution and application receipts against the ordered blocks.

### 🧪 Checked behavior

The [ordering test](orderer_test.go#L10) submits ranks 3, 2, 4, 5 and expects 2, 3, 4, 5. The [delayed-block test](orderer_test.go#L170) checks that a late block keeps its place in the sequence.
