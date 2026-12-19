-------------------------- MODULE EntryRecovery --------------------------
EXTENDS Naturals, FiniteSets
CONSTANT PartialTargetEntry, DisableReportFallback
Good == {1,2,3}
VARIABLES source,entered,reported,due,full
vars == <<source,entered,reported,due,full>>
Init == /\ source={1}
        /\ entered=IF PartialTargetEntry THEN {1} ELSE {}
        /\ reported={} /\ due={} /\ full={}
\* An entered correct holder answers retained-evidence requests.
FetchSource(u) == /\ u \notin source /\ source # {}
                 /\ source'=source \cup {u}
                 /\ UNCHANGED <<entered,reported,due,full>>
FetchTarget(u) == /\ u \notin entered /\ entered # {}
                 /\ entered'=entered \cup {u}
                 /\ UNCHANGED <<source,reported,due,full>>
PublishReport(u) == /\ u \in source /\ u \notin reported
                    /\ reported'=reported \cup {u}
                    /\ UNCHANGED <<source,entered,due,full>>
ReportDue(u) == /\ u \in reported /\ u \notin due /\ u \notin entered
                /\ due'=due \cup {u}
                /\ UNCHANGED <<source,entered,reported,full>>
BroadcastFull(u) == /\ ~DisableReportFallback /\ u \in due /\ u \notin full
                    /\ full'=full \cup {u}
                    /\ UNCHANGED <<source,entered,reported,due>>
FullEntry == /\ full=Good /\ entered # Good /\ entered'=Good
             /\ UNCHANGED <<source,reported,due,full>>
Next == \/ \E u \in Good : FetchSource(u) \/ FetchTarget(u)
                           \/ PublishReport(u) \/ ReportDue(u) \/ BroadcastFull(u)
        \/ FullEntry
Spec == Init /\ [][Next]_vars
FairSpec == Spec
  /\ (\A u \in Good : WF_vars(FetchSource(u)) /\ WF_vars(FetchTarget(u))
      /\ WF_vars(PublishReport(u)) /\ WF_vars(ReportDue(u))
      /\ WF_vars(BroadcastFull(u)))
  /\ WF_vars(FullEntry)
TypeOK == /\ source \subseteq Good /\ entered \subseteq Good
          /\ reported \subseteq Good /\ due \subseteq reported /\ full \subseteq due
EntryHasWitness == PartialTargetEntry \/ (entered # {} => full=Good)
AllEnter == <>(entered=Good)
=============================================================================
