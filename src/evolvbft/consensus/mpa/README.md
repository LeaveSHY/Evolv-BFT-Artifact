# Multi-Pipeline Agreement (MPA)

[↩ Prototype](../../../../README.md#run-the-prototype) · [DMR](../dmr/) · [SEA](../../sea/)

MPA enables multiple primaries to commit blocks concurrently on separate pipelines under a global order, providing a high-performance foundation and a rich adaptation space for self-evolution.

### 🧭 Execution path

1. The pipeline engine checks [proposals](engine.go#L2130) and collects [votes](engine.go#L2422).
2. [`SubmitCommitted`](orderer.go#L560) checks each block's [global rank](../../types/rank_authority.go#L18). [`NextDelivery`](orderer.go#L639) waits for the next rank before delivering a block.
3. [`InspectOwnPrefix`](own_prefix.go#L45) checks execution and application receipts against the ordered blocks.

### 🧪 Checked behavior

With two pipelines, the [first data blocks](../../../../README.md#notation-and-code) have ranks 2 and 3. If rank 3 arrives first, the orderer waits for rank 2. The [ordering test](orderer_test.go#L10) submits ranks 3, 2, 4, 5 and expects 2, 3, 4, 5. The [delayed-block test](orderer_test.go#L170) checks that a late block keeps its place in the sequence.
