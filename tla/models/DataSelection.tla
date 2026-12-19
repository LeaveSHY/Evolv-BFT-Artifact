--------------------------- MODULE DataSelection ---------------------------
EXTENDS Integers, FiniteSets, TLC
CONSTANTS Honest, Compact, Barrier, KeepParent, CheckCover
VARIABLES vote, sent, cert, entry, floor, r1, report, high, durable,
          intents, selected, down, crashUsed
vars == <<vote,sent,cert,entry,floor,r1,report,high,durable,
          intents,selected,down,crashUsed>>
Values == {1,2}
Views == {0,1}
Cores == Views \X Values
None == -2
Anchor == -1
Max(a,b) == IF a>b THEN a ELSE b
Available(j) == j=Anchor \/ \E x\in Values: <<j,x>>\in cert
Quorum(S) == S\subseteq Honest /\ Cardinality(S)>=2
\* One Byzantine identity has arbitrary shares available.  Quorums map to
\* their two-or-three honest supporters; signatures cannot forge those.
Init == /\ vote=[u\in Honest |-> [v\in Views |-> 0]]
        /\ sent={} /\ cert={}
        /\ entry=[u\in Honest |-> 0] /\ floor=[u\in Honest |-> 0]
        /\ r1={} /\ report=[u\in Honest |-> None]
        /\ high=[u\in Honest |-> Anchor]
        /\ durable=[u\in Honest |-> Anchor]
        /\ intents=[u\in Honest |-> None] /\ selected={}
        /\ down={} /\ crashUsed=FALSE
Reserve(u,v,x) ==
 /\ u\notin down /\ entry[u]=v /\ vote[u][v]=0
 /\ (~Barrier \/ v>=floor[u])
 /\ (v=0 \/ <<0,x>>\in cert)
 /\ vote'=[vote EXCEPT ![u][v]=x]
 /\ high'=[high EXCEPT ![u]=Max(@,v-1)]
 /\ durable'=[durable EXCEPT ![u]=IF KeepParent THEN Max(@,v-1) ELSE @]
 /\ UNCHANGED <<sent,cert,entry,floor,r1,report,intents,selected,down,crashUsed>>
Publish(u,v) ==
 /\ u\notin down /\ vote[u][v]\in Values
 /\ <<u,v,vote[u][v]>>\notin sent
 /\ sent'=sent\cup{<<u,v,vote[u][v]>>}
 /\ UNCHANGED <<vote,cert,entry,floor,r1,report,high,durable,intents,selected,down,crashUsed>>
Aggregate(v,x) ==
 /\ <<v,x>>\notin cert
 /\ Quorum({u\in Honest: <<u,v,x>>\in sent})
 /\ cert'=cert\cup{<<v,x>>}
 /\ UNCHANGED <<vote,sent,entry,floor,r1,report,high,durable,intents,selected,down,crashUsed>>
Learn(u,j) ==
 /\ u\notin down /\ j\in Views /\ Available(j) /\ j>high[u]
 /\ high'=[high EXCEPT ![u]=j] /\ durable'=[durable EXCEPT ![u]=j]
 /\ UNCHANGED <<vote,sent,cert,entry,floor,r1,report,intents,selected,down,crashUsed>>
ReportOne(u) ==
 /\ u\notin down /\ entry[u]=0 /\ u\notin r1
 /\ r1'=r1\cup{u} /\ floor'=[floor EXCEPT ![u]=Max(@,1)]
 /\ UNCHANGED <<vote,sent,cert,entry,report,high,durable,intents,selected,down,crashUsed>>
EnterOne(u) ==
 /\ u\notin down /\ entry[u]=0 /\ Quorum(r1)
 /\ entry'=[entry EXCEPT ![u]=1]
 /\ UNCHANGED <<vote,sent,cert,floor,r1,report,high,durable,intents,selected,down,crashUsed>>
ReportTwo(u) ==
 /\ u\notin down /\ entry[u]=1 /\ report[u]=None
 /\ report'=[report EXCEPT ![u]=high[u]]
 /\ floor'=[floor EXCEPT ![u]=Max(@,2)]
 /\ durable'=[durable EXCEPT ![u]=high[u]]
 /\ UNCHANGED <<vote,sent,cert,entry,r1,high,intents,selected,down,crashUsed>>
Confirm(u,j) ==
 /\ Compact /\ u\notin down /\ report[u]#None /\ intents[u]=None
 /\ Available(j) /\ (~CheckCover \/ j>=report[u])
 /\ intents'=[intents EXCEPT ![u]=j]
 /\ UNCHANGED <<vote,sent,cert,entry,floor,r1,report,high,durable,selected,down,crashUsed>>
SelectCompact(j) ==
 /\ Compact /\ j\notin selected
 /\ Quorum({u\in Honest: intents[u]=j})
 /\ selected'=selected\cup{j}
 /\ UNCHANGED <<vote,sent,cert,entry,floor,r1,report,high,durable,intents,down,crashUsed>>
SelectFull(j,S) ==
 /\ ~Compact /\ j\notin selected /\ Available(j) /\ Quorum(S)
 /\ \A u\in S: report[u]#None /\ (~CheckCover \/ j>=report[u])
 /\ selected'=selected\cup{j}
 /\ UNCHANGED <<vote,sent,cert,entry,floor,r1,report,high,durable,intents,down,crashUsed>>
Crash(u) ==
 /\ ~crashUsed /\ down={} /\ u\in Honest
 /\ down'={u} /\ crashUsed'=TRUE
 /\ high'=[high EXCEPT ![u]=durable[u]]
 /\ UNCHANGED <<vote,sent,cert,entry,floor,r1,report,durable,intents,selected>>
Recover(u) ==
 /\ u\in down /\ down'=down\{u}
 /\ UNCHANGED <<vote,sent,cert,entry,floor,r1,report,high,durable,intents,selected,crashUsed>>
Next == (\E u\in Honest,v\in Views,x\in Values: Reserve(u,v,x))
 \/ (\E u\in Honest,v\in Views: Publish(u,v))
 \/ (\E v\in Views,x\in Values: Aggregate(v,x))
 \/ (\E u\in Honest,j\in Views: Learn(u,j))
 \/ (\E u\in Honest: ReportOne(u) \/ EnterOne(u) \/ ReportTwo(u) \/ Crash(u) \/ Recover(u))
 \/ (\E u\in Honest,j\in {Anchor,0,1}: Confirm(u,j))
 \/ (\E j\in {Anchor,0,1}: SelectCompact(j))
 \/ (\E j\in {Anchor,0,1},S\in SUBSET Honest: SelectFull(j,S))
Spec == Init /\ [][Next]_vars
ParentCoverage == \A j\in selected: \A c\in cert: j>=c[1]-1
IntentBinding == \A u\in Honest: \A v\in Views:
                  \A x\in Values: <<u,v,x>>\in sent => vote[u][v]=x
SameViewUnique == \A v\in Views: Cardinality({x\in Values: <<v,x>>\in cert})<=1
PersistedParent == \A u\in Honest: vote[u][1]#0 => durable[u]>=0
Symmetry == Permutations(Honest)
=============================================================================
