-------------------------- MODULE PhaseRecovery --------------------------
EXTENDS Naturals, FiniteSets
CONSTANT FaultyCollector, DisableVoteFallback
Good == {1,2,3}
VARIABLES got,prep,psent,pdue,prelay,heldPC,publicPC,
          commit,csent,cdue,crelay,heldCC,decided
vars == <<got,prep,psent,pdue,prelay,heldPC,publicPC,
          commit,csent,cdue,crelay,heldCC,decided>>
\* CONDITIONAL FIXED-ROUND INTERFACE: one valid canonical proposal and
\* own target entry are supplied. No adjacent/next entry is ever supplied.
NextEntry == FALSE
Init == /\ got={1} /\ prep={} /\ psent={} /\ pdue={} /\ prelay={}
        /\ heldPC=FALSE /\ publicPC=FALSE
        /\ commit={} /\ csent={} /\ cdue={} /\ crelay={}
        /\ heldCC=FALSE /\ decided=FALSE
RelayProposal(u) ==
  /\ u \notin got /\ got # {} /\ got'=got \cup {u}
  /\ UNCHANGED <<prep,psent,pdue,prelay,heldPC,publicPC,
                 commit,csent,cdue,crelay,heldCC,decided>>
Prepare(u) ==
  /\ u \in got /\ u \notin prep /\ prep'=prep \cup {u}
  /\ UNCHANGED <<got,psent,pdue,prelay,heldPC,publicPC,
                 commit,csent,cdue,crelay,heldCC,decided>>
SendPrepare(u) ==
  /\ u \in prep /\ u \notin psent /\ psent'=psent \cup {u}
  /\ UNCHANGED <<got,prep,pdue,prelay,heldPC,publicPC,
                 commit,csent,cdue,crelay,heldCC,decided>>
PrepareDue(u) ==
  /\ u \in psent /\ u \notin pdue /\ ~publicPC
  /\ pdue'=pdue \cup {u}
  /\ UNCHANGED <<got,prep,psent,prelay,heldPC,publicPC,
                 commit,csent,cdue,crelay,heldCC,decided>>
RelayPrepare(u) ==
  /\ ~DisableVoteFallback /\ u \in pdue /\ u \notin prelay
  /\ prelay'=prelay \cup {u}
  /\ UNCHANGED <<got,prep,psent,pdue,heldPC,publicPC,
                 commit,csent,cdue,crelay,heldCC,decided>>
CollectPC ==
  /\ psent=Good /\ ~heldPC /\ heldPC'=TRUE
  /\ UNCHANGED <<got,prep,psent,pdue,prelay,publicPC,
                 commit,csent,cdue,crelay,heldCC,decided>>
PublishPC ==
  /\ ~FaultyCollector /\ heldPC /\ ~publicPC /\ publicPC'=TRUE
  /\ UNCHANGED <<got,prep,psent,pdue,prelay,heldPC,
                 commit,csent,cdue,crelay,heldCC,decided>>
RecoverPC ==
  /\ prelay=Good /\ ~publicPC /\ publicPC'=TRUE
  /\ UNCHANGED <<got,prep,psent,pdue,prelay,heldPC,
                 commit,csent,cdue,crelay,heldCC,decided>>
Commit(u) ==
  /\ publicPC /\ u \in prep /\ u \notin commit
  /\ commit'=commit \cup {u}
  /\ UNCHANGED <<got,prep,psent,pdue,prelay,heldPC,publicPC,
                 csent,cdue,crelay,heldCC,decided>>
SendCommit(u) ==
  /\ u \in commit /\ u \notin csent /\ csent'=csent \cup {u}
  /\ UNCHANGED <<got,prep,psent,pdue,prelay,heldPC,publicPC,
                 commit,cdue,crelay,heldCC,decided>>
CommitDue(u) ==
  /\ u \in csent /\ u \notin cdue /\ ~decided /\ cdue'=cdue \cup {u}
  /\ UNCHANGED <<got,prep,psent,pdue,prelay,heldPC,publicPC,
                 commit,csent,crelay,heldCC,decided>>
RelayCommit(u) ==
  /\ ~DisableVoteFallback /\ u \in cdue /\ u \notin crelay
  /\ crelay'=crelay \cup {u}
  /\ UNCHANGED <<got,prep,psent,pdue,prelay,heldPC,publicPC,
                 commit,csent,cdue,heldCC,decided>>
CollectCC ==
  /\ csent=Good /\ ~heldCC /\ heldCC'=TRUE
  /\ UNCHANGED <<got,prep,psent,pdue,prelay,heldPC,publicPC,
                 commit,csent,cdue,crelay,decided>>
PublishCC ==
  /\ ~FaultyCollector /\ heldCC /\ ~decided /\ decided'=TRUE
  /\ UNCHANGED <<got,prep,psent,pdue,prelay,heldPC,publicPC,
                 commit,csent,cdue,crelay,heldCC>>
RecoverCC ==
  /\ crelay=Good /\ ~decided /\ decided'=TRUE
  /\ UNCHANGED <<got,prep,psent,pdue,prelay,heldPC,publicPC,
                 commit,csent,cdue,crelay,heldCC>>
Next == \/ \E u \in Good : RelayProposal(u) \/ Prepare(u) \/ SendPrepare(u)
                           \/ PrepareDue(u) \/ RelayPrepare(u) \/ Commit(u)
                           \/ SendCommit(u) \/ CommitDue(u) \/ RelayCommit(u)
        \/ CollectPC \/ PublishPC \/ RecoverPC
        \/ CollectCC \/ PublishCC \/ RecoverCC
Spec == Init /\ [][Next]_vars
FairSpec == Spec
  /\ (\A u \in Good :
       WF_vars(RelayProposal(u)) /\ WF_vars(Prepare(u))
       /\ WF_vars(SendPrepare(u)) /\ WF_vars(PrepareDue(u))
       /\ WF_vars(RelayPrepare(u)) /\ WF_vars(Commit(u))
       /\ WF_vars(SendCommit(u)) /\ WF_vars(CommitDue(u))
       /\ WF_vars(RelayCommit(u)))
  /\ WF_vars(CollectPC) /\ WF_vars(PublishPC) /\ WF_vars(RecoverPC)
  /\ WF_vars(CollectCC) /\ WF_vars(PublishCC) /\ WF_vars(RecoverCC)
Ordering == /\ prep \subseteq got /\ psent \subseteq prep
            /\ pdue \subseteq psent /\ prelay \subseteq pdue
            /\ commit \subseteq prep /\ csent \subseteq commit
            /\ cdue \subseteq csent /\ crelay \subseteq cdue
            /\ (commit # {} => publicPC)
            /\ (decided => csent=Good)
NoNextEntryNeeded == ~NextEntry
Completion == <>decided
NoRecoveryWitness == ~(decided /\ FaultyCollector /\ ~NextEntry)
=============================================================================
