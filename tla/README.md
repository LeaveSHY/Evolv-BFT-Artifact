# Bounded model checking

[🚀 Run](#run-the-checks) · [🔍 Read results](#read-the-results) · [📊 State counts](#correspondence-with-the-supplementary-table) · [🧭 Scope](#model-scope) · [↩ Prototype](../README.md)

The eight TLA+ models isolate protocol rules and interfaces from the *Bounded Model Checking* table in the supplementary material. Each result applies to the listed configuration. The [Go tests](../README.md#build-and-test) exercise the implementation.

## Run the checks

Use Python 3.10+ and Java on your path. The reference run used Python 3.10, Java 22 and TLC 2.19. Download [tla2tools.jar from TLA+ Tools v1.7.4](https://github.com/tlaplus/tlaplus/releases/download/v1.7.4/tla2tools.jar). The runner checks the file's SHA-256 digest before starting Java.

Run these commands from the repository root. Replace the example path with the downloaded file. On Windows, use `python` in place of `python3`.

**🔎 Compare two configurations**

```sh
python3 tla/check.py --jar /path/to/tla2tools.jar --case control_positive --case control_omit_barrier
```

In the [control model](models/GeneratedControl.tla), once an honest validator [reports for a higher round](models/GeneratedControl.tla#L40), the [report barrier](models/GeneratedControl.tla#L14) prevents it from voting in earlier rounds.

- With the [barrier enabled](configs/control_positive.cfg), the model checker explores **26,170 distinct states** without an error.
- With the [barrier disabled](configs/control_omit_barrier.cfg), a higher-round prepared certificate can conflict with a value committed in a lower round. The checker reports a violation of [`PreparedCoverage`](models/GeneratedControl.tla#L66).

The runner expects both outcomes and prints `2/2 cases matched their expected outcomes.`

**📋 Run all cases**

```sh
python3 tla/check.py --jar /path/to/tla2tools.jar
```

The full run ends with `36/36 cases matched their expected outcomes.` Each case uses one worker, a 256 MiB Java heap limit and a 600-second timeout. Use `--timeout` to change the limit in seconds.

The runner prints the directory containing a full TLC log per case and a new `results.csv`. Use `--output PATH` to select a new directory. Each row identifies the inputs `models/<module>.tla` and `configs/<case>.cfg` by name and digest.

## Read the results

Start with the `matched` column in [results.csv](results.csv). A value of `True` means the observed outcome matched the expectation in [cases.csv](cases.csv). Some cases deliberately produce a counterexample.

| Case | Expected outcome | Example |
| --- | --- | --- |
| Positive (13) | Exploration completes with no error, an empty queue and the expected number of distinct states. | [Control protocol](configs/control_positive.cfg) explores 26,170 states. |
| Negative (19) | Changing a protocol rule leads to the specified invariant violation or temporal counterexample. | [Omitting the report barrier](configs/control_omit_barrier.cfg) violates `PreparedCoverage`. |
| Witness (4) | A counterexample to an unreachability assertion shows that the target state is reachable. | [Phase recovery](configs/phase_recovery_witness.cfg) reaches a decision despite a withheld result. |

The model checker exits with 0 on completion, 12 for the expected invariant violations and 13 for the two expected temporal violations. The Python runner returns a nonzero status for a mismatch or timeout. State counts can be blank when an invariant fails in the initial state.

## Correspondence with the supplementary table

The **States** column gives the largest number of distinct states explored by a positive check for each model.

| Check | Model | States | Positive | Negative | Witness |
| --- | --- | ---: | ---: | ---: | ---: |
| Report coverage | [SelectionSupport](models/SelectionSupport.tla) | 14,112 | 2 | 2 | 0 |
| Canonical core binding | [CoreBinding](models/CoreBinding.tla) | 64 | 1 | 7 | 1 |
| Late evidence and progress | [LateReceiver](models/LateReceiver.tla) | 68 | 2 | 1 | 1 |
| Intents and closed authority | [RecoveryIntents](models/RecoveryIntents.tla) | 76 | 1 | 2 | 1 |
| Entry and report fallback | [EntryRecovery](models/EntryRecovery.tla) | 200 | 2 | 1 | 0 |
| Two-phase share recovery | [PhaseRecovery](models/PhaseRecovery.tla) | 5,247 | 2 | 1 | 1 |
| Control certificate coverage | [GeneratedControl](models/GeneratedControl.tla) | 26,170 | 1 | 2 | 0 |
| Data selection and late shares | [DataSelection](models/DataSelection.tla) | 2,014,621 | 2 | 3 | 0 |
| **Total cases** | | | **13** | **19** | **4** |

## Model scope

The [notation guide](../README.md#notation-and-code) uses $q_e$ for the quorum in configuration $e$. Both models below use a quorum of three out of four voters.

| Model | Quorum in the model | Rounds or views |
| --- | --- | --- |
| [GeneratedControl](models/GeneratedControl.tla) | `Q = 3` of four members in [the control configuration](configs/control_positive.cfg) | Rounds 1–3 |
| [DataSelection](models/DataSelection.tla) | `Quorum(S)` requires two honest supporters because one Byzantine share is always available | Votes in views 0 and 1, selection into view 2 |

- **Quorums and binding.** Report coverage enumerates four validators with one fault and seven with two. Core binding treats hashes as injective and varies the seven fields of a signed message individually.
- **Progress and recovery.** The interface models use three responsive replicas for entry, late evidence and share recovery. They assume valid inputs where specified. `FairSpec` imposes weak fairness on the actions named in each model. `RecoveryIntents` follows one replica across closure, a crash, restart and retry.
- **Control.** A single action forms a prepared certificate for one of two values from a quorum. Commit shares are explicit. The two negative controls expose a conflicting higher-round prepared value after a commit.
- **Data.** The model checks parent coverage with delayed publication, aggregation and one crash. Full reports yield 499,127 distinct states and compact confirmations yield 2,014,621.

The runner or the case configuration disables deadlock checking for each model. Progress checks use the temporal properties in the corresponding configurations. The control and data models reduce the state space by permuting honest identities.
