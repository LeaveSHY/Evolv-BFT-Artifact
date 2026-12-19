-------------------------- MODULE LateReceiver --------------------------
EXTENDS Naturals, FiniteSets
CONSTANT OldLateVeto
Good == {1,2,3}
Values == {"x","y"}
VARIABLES late, prepares, pc, commits, decided
vars == <<late,prepares,pc,commits,decided>>
\* CONDITIONAL RECEIVER INTERFACE: a valid target-round selection for
\* x has already been supplied. y denotes a separately validated older
\* prepared witness; no claim that a two-value prefix is reachable.
Init == /\ late={} /\ prepares={} /\ pc=FALSE
        /\ commits={} /\ decided=FALSE
PrepareEnabled(u) ==
  u \notin prepares /\ (~OldLateVeto \/ late \subseteq {"x"})
Prepare(u) == /\ PrepareEnabled(u)
              /\ prepares'=prepares \cup {u}
              /\ UNCHANGED <<late,pc,commits,decided>>
ReceiveLate(v) == /\ v \notin late
                  /\ late'=late \cup {v}
                  /\ UNCHANGED <<prepares,pc,commits,decided>>
CombinePrepared == /\ prepares=Good /\ ~pc /\ pc'=TRUE
                   /\ UNCHANGED <<late,prepares,commits,decided>>
Commit(u) == /\ pc /\ u \in prepares /\ u \notin commits
             /\ commits'=commits \cup {u}
             /\ UNCHANGED <<late,prepares,pc,decided>>
Decide == /\ commits=Good /\ ~decided /\ decided'=TRUE
          /\ UNCHANGED <<late,prepares,pc,commits>>
Next == \/ \E u \in Good : Prepare(u) \/ Commit(u)
        \/ \E v \in Values : ReceiveLate(v)
        \/ CombinePrepared \/ Decide
Spec == Init /\ [][Next]_vars
FairSpec == Spec
            /\ (\A u \in Good : WF_vars(Prepare(u)) /\ WF_vars(Commit(u)))
            /\ WF_vars(CombinePrepared) /\ WF_vars(Decide)
TypeOK == /\ late \subseteq Values /\ prepares \subseteq Good
          /\ commits \subseteq Good /\ pc \in BOOLEAN /\ decided \in BOOLEAN
StableEligibility == \A u \in Good : u \in prepares \/ PrepareEnabled(u)
CommitNeedsPrepared == commits \subseteq prepares /\ (commits # {} => pc)
EventuallyDecided == <>decided
NoLateCompletionWitness == ~(late=Values /\ decided)
=============================================================================
