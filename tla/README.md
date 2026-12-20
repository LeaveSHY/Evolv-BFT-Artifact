# Bounded model checking

These eight TLA+ models reproduce the *Bounded Model Checking* table in the supplementary material. Each model isolates a protocol rule or interface. The state counts apply to the listed bounds and do not establish correctness of the Go implementation or a proof for arbitrary system sizes.

## Run the checks

Use Python 3.10+ and Java on your path. The reference run used Python 3.10, Java 22 and TLC 2.19. Download [tla2tools.jar from TLA+ Tools v1.7.4](https://github.com/tlaplus/tlaplus/releases/download/v1.7.4/tla2tools.jar). The runner checks the file's SHA-256 digest before starting Java.

From the repository root, run a single case or the full suite. Replace the example path with the downloaded file. On Windows, use `python` in place of `python3`.

```sh
python3 tla/check.py --jar /path/to/tla2tools.jar --case control_positive
python3 tla/check.py --jar /path/to/tla2tools.jar
```

The first command explores **26,170** distinct states. The full run ends with `36/36 cases matched their expected outcomes.` Each case uses one worker, a 256 MiB Java heap limit and a 600-second timeout. Use `--timeout` to change the limit in seconds.

The runner prints the directory containing a full TLC log per case and a new `results.csv`. Use `--output PATH` to select a new directory. [cases.csv](cases.csv) lists the expectations. [results.csv](results.csv) records the reference run, including exit codes, state counts and hashes of the exact inputs. Each row maps to `models/<module>.tla` and `configs/<case>.cfg`.

## Read the results

- **Positive** runs keep the protocol rules. TLC must finish with no errors, an empty queue and the expected number of distinct states.
- **Negative** controls change one rule. The runner requires the specified invariant violation or temporal counterexample. For example, [disabling the report barrier](configs/control_omit_barrier.cfg) must violate `PreparedCoverage`.
- **Witness** cases ask TLC to falsify the assertion that a target state is unreachable. For example, [phase recovery](configs/phase_recovery_witness.cfg) reaches a decision while the collector withholds its result.

TLC exits with 0 on completion, 12 on the expected invariant violations and 13 on the two expected temporal violations. The runner returns a nonzero exit code on a mismatch or timeout. Initial-state violations can occur before TLC reports state counts, leaving those cells blank.

## Correspondence with the supplementary table

States is the largest distinct-state count among the positive runs for each row.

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

The [notation guide](../README.md#notation-and-code) uses $q_e$ for the quorum in configuration $e$. The two models below represent the same four-voter threshold in different ways.

| Model | Quorum in the model | Rounds or views |
| --- | --- | --- |
| [GeneratedControl](models/GeneratedControl.tla) | `Q = 3` of four members in [the control configuration](configs/control_positive.cfg) | Rounds 1–3 |
| [DataSelection](models/DataSelection.tla) | `Quorum(S)` requires two honest supporters because one Byzantine share is always available | Votes in views 0 and 1, selection into view 2 |

- **Quorums and binding.** Report coverage enumerates four validators with one fault and seven with two. Core binding treats hashes as injective and varies the seven fields of a signed message individually.
- **Progress and recovery.** The interface models use three responsive replicas for entry, late evidence and share recovery. They assume valid inputs where specified. `FairSpec` imposes weak fairness on the actions named in each model. `RecoveryIntents` follows one replica across closure, a crash, restart and retry.
- **Control.** A single action forms a prepared certificate for one of two values from a quorum. Commit shares are explicit. The two negative controls expose a conflicting higher-round prepared value after a commit.
- **Data.** The model checks parent coverage with delayed publication, aggregation and one crash. Full reports yield 499,127 distinct states and compact confirmations yield 2,014,621.

The configurations disable deadlock checking. Progress checks use the temporal properties in the corresponding configurations. The control and data models reduce the state space by permuting honest identities.
