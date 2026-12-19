------------------------- MODULE RecoveryIntents -------------------------
EXTENDS Naturals, FiniteSets
CONSTANT ForgetIntent, ForgetClosure
Vals == {"x","y"}
None == "none"
VARIABLES pPrep,pCommit,pPrepSig,pCommitSig,pClosed,firstPrep,firstCommit,
          vPrep,vCommit,vClosed,up,retry,closedFresh
vars == <<pPrep,pCommit,pPrepSig,pCommitSig,pClosed,firstPrep,firstCommit,
          vPrep,vCommit,vClosed,up,retry,closedFresh>>
Init == /\ pPrep=None /\ pCommit=None /\ pPrepSig=None /\ pCommitSig=None
        /\ pClosed=FALSE /\ firstPrep=None /\ firstCommit=None
        /\ vPrep=None /\ vCommit=None /\ vClosed=FALSE /\ up=TRUE
        /\ retry={} /\ closedFresh=FALSE
ReservePrepare(x) ==
  /\ up /\ ~vClosed /\ vPrep=None
  /\ pPrep'=x /\ vPrep'=x
  /\ firstPrep'=IF firstPrep=None THEN x ELSE firstPrep
  /\ UNCHANGED <<pCommit,pPrepSig,pCommitSig,pClosed,firstCommit,
                 vCommit,vClosed,up,retry,closedFresh>>
SignPrepare ==
  /\ up /\ ~vClosed /\ vPrep # None /\ pPrepSig=None
  /\ pPrepSig'=vPrep /\ closedFresh'=(closedFresh \/ pClosed)
  /\ UNCHANGED <<pPrep,pCommit,pCommitSig,pClosed,firstPrep,firstCommit,
                 vPrep,vCommit,vClosed,up,retry>>
ReserveCommit ==
  /\ up /\ ~vClosed /\ vCommit=None /\ pPrepSig # None
  \* A valid same-core current-round PreparedQC is an interface input.
  /\ pCommit'=pPrepSig /\ vCommit'=pPrepSig
  /\ firstCommit'=IF firstCommit=None THEN pPrepSig ELSE firstCommit
  /\ UNCHANGED <<pPrep,pPrepSig,pCommitSig,pClosed,firstPrep,
                 vPrep,vClosed,up,retry,closedFresh>>
SignCommit ==
  /\ up /\ ~vClosed /\ vCommit # None /\ pCommitSig=None
  /\ pCommitSig'=vCommit /\ closedFresh'=(closedFresh \/ pClosed)
  /\ UNCHANGED <<pPrep,pCommit,pPrepSig,pClosed,firstPrep,firstCommit,
                 vPrep,vCommit,vClosed,up,retry>>
Close ==
  /\ up /\ ~pClosed /\ pClosed'=TRUE /\ vClosed'=TRUE
  /\ UNCHANGED <<pPrep,pCommit,pPrepSig,pCommitSig,firstPrep,firstCommit,
                 vPrep,vCommit,up,retry,closedFresh>>
Crash ==
  /\ up /\ up'=FALSE /\ vPrep'=None /\ vCommit'=None /\ vClosed'=FALSE
  /\ UNCHANGED <<pPrep,pCommit,pPrepSig,pCommitSig,pClosed,firstPrep,
                 firstCommit,retry,closedFresh>>
Boot ==
  /\ ~up /\ up'=TRUE
  /\ vPrep'=IF ForgetIntent THEN None ELSE pPrep
  /\ vCommit'=IF ForgetIntent THEN None ELSE pCommit
  /\ vClosed'=IF ForgetClosure THEN FALSE ELSE pClosed
  /\ UNCHANGED <<pPrep,pCommit,pPrepSig,pCommitSig,pClosed,firstPrep,
                 firstCommit,retry,closedFresh>>
RetryPrepare ==
  /\ up /\ pPrepSig # None
  /\ retry'=retry \cup {<<"Prepare",pPrepSig>>}
  /\ UNCHANGED <<pPrep,pCommit,pPrepSig,pCommitSig,pClosed,firstPrep,
                 firstCommit,vPrep,vCommit,vClosed,up,closedFresh>>
RetryCommit ==
  /\ up /\ pCommitSig # None
  /\ retry'=retry \cup {<<"Commit",pCommitSig>>}
  /\ UNCHANGED <<pPrep,pCommit,pPrepSig,pCommitSig,pClosed,firstPrep,
                 firstCommit,vPrep,vCommit,vClosed,up,closedFresh>>
Next == \/ \E x \in Vals : ReservePrepare(x)
        \/ SignPrepare \/ ReserveCommit \/ SignCommit \/ Close
        \/ Crash \/ Boot \/ RetryPrepare \/ RetryCommit
Spec == Init /\ [][Next]_vars
IntentStable == /\ (firstPrep # None => pPrep=firstPrep)
                /\ (firstCommit # None => pCommit=firstCommit)
ClosureRestored == up => vClosed=pClosed
NoFreshAfterClose == ~closedFresh
MatchingCommit == pCommitSig # None => pCommitSig=pPrepSig
NoClosedRetryWitness == ~(pClosed /\ retry # {})
=============================================================================
