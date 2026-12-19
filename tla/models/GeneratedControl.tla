---------------------- MODULE GeneratedControl ----------------------
EXTENDS Integers, FiniteSets, TLC
CONSTANTS Nodes, Bad, DisableBarrier, DisableCoverage
Good == Nodes \ Bad
Rounds == 1..3
Targets == 2..3
Values == {1,2}
Q == 3
VARIABLES pv, cv, report, floor, selected, mode
vars == <<pv,cv,report,floor,selected,mode>>
Quorums == {s \in SUBSET Nodes : Cardinality(s)=Q}
QC(r,x) == pv[r]=x
CC(r,x) == Cardinality({u \in Nodes : x \in cv[r][u]})>=Q
FloorOK(u,r) == u \in Bad \/ DisableBarrier \/ floor[u]<=r
Dep(u,t) == {0} \cup {r \in 1..(t-1) : cv[r][u] # {}}
Max(s) == CHOOSE x \in s : \A y \in s : y<=x
Init == /\ pv=[r \in Rounds |->0]
        /\ cv=[r \in Rounds |-> [u \in Nodes |->{}]]
        /\ report=[t \in Targets |-> [u \in Nodes |->-1]]
        /\ floor=[u \in Nodes |->1]
        /\ selected=[t \in Targets |->0]
        /\ mode=[t \in Targets |->0]
\* A quorum macro generates q Prepare shares after checking every honest
\* participant. After generation, same-round uniqueness follows from
\* the separately checked unexposed-quorum intersection. The state retains
\* the certificate value, not its support. Partial Prepare publication is
\* abstracted; no QC is supplied as an input.
Prepare(r,x,s) ==
 /\ (IF r=1 THEN TRUE ELSE selected[r]=x)
 /\ pv[r]=0
 /\ \A u \in s : FloorOK(u,r)

 /\ pv'=[pv EXCEPT ![r]=x]
 /\ UNCHANGED <<cv,report,floor,selected,mode>>
Commit(u,r,x) ==
 /\ QC(r,x) /\ FloorOK(u,r)
 /\ x \notin cv[r][u] /\ (u \in Bad \/ cv[r][u]={})
 /\ cv'=[cv EXCEPT ![r][u]=@ \cup {x}]
 /\ UNCHANGED <<pv,report,floor,selected,mode>>
Report(u,t) ==
 /\ u \in Good /\ report[t][u]=-1 /\ selected[t]=0
 /\ floor[u]<=t /\ (IF t=2 THEN TRUE ELSE selected[t-1] # 0)
 /\ report'=[report EXCEPT ![t][u]=Max(Dep(u,t))]
 /\ floor'=[floor EXCEPT ![u]=IF @<t THEN t ELSE @]
 /\ UNCHANGED <<pv,cv,selected,mode>>
Select(t,j,x,s,k) ==
 /\ selected[t]=0 /\ j \in 0..(t-1) /\ (IF j=0 THEN TRUE ELSE QC(j,x))
 /\ \A u \in s \cap Good : report[t][u]>=0
                         /\ (DisableCoverage \/ report[t][u]<=j)
 /\ selected'=[selected EXCEPT ![t]=x]
 /\ report'=[report EXCEPT ![t]=[u \in Nodes |->0]]
 /\ mode'=[mode EXCEPT ![t]=k]
 /\ UNCHANGED <<pv,cv,floor>>
\* After selection, report contents have no successor guard and are
\* quotient-erased; floor remains durable. No new report is needed then.
\* Next projects to persistent control evidence; crash/closure/retry
\* invariants are checked separately in RecoveryIntents. Both selection
\* encodings map to the same covering quorum relation (mode=1).
Next == \/ \E r \in Rounds,x \in Values,s \in Quorums : Prepare(r,x,s)
        \/ \E u \in Nodes,r \in Rounds,x \in Values : Commit(u,r,x)
        \/ \E u \in Good,t \in Targets : Report(u,t)
        \/ \E t \in Targets : \E j \in 0..(t-1),x \in Values,s \in Quorums,k \in {1} : Select(t,j,x,s,k)

Spec == Init /\ [][Next]_vars
Agreement == Cardinality({x \in Values : \E r \in Rounds : CC(r,x)})<=1
PreparedCoverage == \A r \in Rounds,s \in Rounds,x \in Values,y \in Values : (r<s /\ CC(r,x) /\ QC(s,y)) => x=y
Authentic == \A r \in Rounds,u \in Nodes,x \in Values : x \in cv[r][u] => QC(r,x)
Symmetry == {p @@ [u \in Bad |->u] : p \in Permutations(Good)}
=============================================================================
