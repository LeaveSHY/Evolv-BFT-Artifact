-------------------------- MODULE CoreBinding --------------------------
EXTENDS Naturals, FiniteSets
CONSTANT OmitField
Fields == {"purpose","ctx","generation","slot","round","base","value"}
VARIABLES sent, attack, proof1, proof2
vars == <<sent,attack,proof1,proof2>>
Baseline(p) == [purpose |-> p, ctx |-> 0, generation |-> 0,
                slot |-> 0, round |-> 0, base |-> 0, value |-> 0]
Init == /\ sent \in {Baseline("Prepare"),Baseline("Commit")}
        /\ attack \in Fields \cup {"none"}
        /\ proof1 \in {0,1} /\ proof2 \in {0,1}
Next == UNCHANGED vars
Spec == Init /\ [][Next]_vars
Received == IF attack="none" THEN sent
            ELSE IF attack="purpose"
              THEN [sent EXCEPT !.purpose =
                    IF @="Prepare" THEN "Commit" ELSE "Prepare"]
              ELSE [sent EXCEPT ![attack] = 1-@]
Keep(m,f) == IF OmitField=f THEN "omitted" ELSE m[f]
DataCore(m) == <<Keep(m,"ctx"),Keep(m,"generation"),Keep(m,"slot"),
                Keep(m,"round"),Keep(m,"base"),Keep(m,"value")>>
PrepareCore(m) == <<"Prepare",DataCore(m)>>
\* Hash is an ideal injective constructor. Commit binds the canonical
\* PrepareCore, not a threshold-signature proof's variable bytes.
SignedCore(m) ==
  IF OmitField="purpose" THEN <<"bad-undomained",DataCore(m)>>
  ELSE IF m.purpose="Prepare" THEN PrepareCore(m)
       ELSE <<"Commit",<<"H",PrepareCore(m)>>>>
Accepted == SignedCore(sent)=SignedCore(Received)
CoreBound == Accepted => sent=Received
ProofIndependent == (attack="none") => Accepted
NoProofVariantWitness == ~(attack="none" /\ proof1 # proof2 /\ Accepted)
=============================================================================
