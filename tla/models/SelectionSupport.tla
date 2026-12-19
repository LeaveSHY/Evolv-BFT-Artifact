----------------------- MODULE SelectionSupport -----------------------
EXTENDS Naturals, FiniteSets
CONSTANTS N, F, OmitCarry, OmitBarrier
Nodes == 1..N
Bad == 1..F
Good == Nodes \ Bad
Q == N-F
Quorums == {a \in SUBSET Nodes : Cardinality(a)=Q}
VARIABLES commits, reports, before
vars == <<commits, reports, before>>
Init == /\ commits \in Quorums
        /\ reports \in Quorums
        /\ before \in SUBSET Good
Next == UNCHANGED vars
Spec == Init /\ [][Next]_vars
Overlap == (commits \cap reports) \cap Good
\* 'before' records lower-round commit reservations made before the
\* same correct signer's report barrier. Other orders may complete an
\* old commit only in the deliberately broken barrier variant.
OldCommitPossible == OmitBarrier \/ (Overlap \subseteq before)
Carried == IF OmitCarry THEN {} ELSE Overlap \cap before
CanSelectDifferent == Carried = {}
TypeOK == /\ commits \in Quorums /\ reports \in Quorums
          /\ before \subseteq Good
UnexposedIntersection == Cardinality(Overlap) >= N-3*F
OldCommitProtected == ~(OldCommitPossible /\ CanSelectDifferent)
\* A one-step relational projection of reservation/report orders.
\* It is not an execution model generating competing prepared values.
=============================================================================
