--------------------------- MODULE SnapshotCache ---------------------------
(* The /images/json response cache (images_json_bytes in
   crates/kiri/src/daemon/api.rs). The store hands out one Arc snapshot of
   images.json until the file changes (Store::images_arc); the cache keys on
   that snapshot by pointer. A pointer names a snapshot only while someone
   holds it: once freed, its address can come back for a different list (ABA).

   HoldArc = TRUE is the shipped code: the cache keeps its Arc and compares
   with Arc::ptr_eq, so the address stays taken. HoldArc = FALSE keys on
   Arc::as_ptr alone; TLC must find the stale body it serves (see check.sh).

   Property (Fresh): a body served from the cache is the list the request holds. *)
EXTENDS Naturals

CONSTANTS Readers, Addrs, MaxGen, HoldArc

VARIABLES cur, gen, cached, ckey, cbody, pc, held, ok, hit

vars == <<cur, gen, cached, ckey, cbody, pc, held, ok, hit>>

Init ==
  /\ cur = [addr |-> CHOOSE a \in Addrs : TRUE, list |-> 0]
  /\ gen = 0
  /\ cached = FALSE /\ ckey = cur.addr /\ cbody = 0
  /\ pc = [r \in Readers |-> "idle"]
  /\ held = [r \in Readers |-> cur]
  /\ ok = TRUE
  /\ hit = FALSE

(* Addresses something still points at: the store's current snapshot, the
   ones requests hold, and the cache's when it keeps the Arc. *)
Taken == {cur.addr}
         \cup {held[r].addr : r \in {q \in Readers : pc[q] # "idle"}}
         \cup (IF HoldArc /\ cached THEN {ckey} ELSE {})

(* images.json changes: a new snapshot, at any address the allocator has free. *)
Change ==
  /\ gen < MaxGen
  /\ \E a \in Addrs \ Taken :
       /\ cur' = [addr |-> a, list |-> gen + 1]
       /\ gen' = gen + 1
  /\ UNCHANGED <<cached, ckey, cbody, pc, held, ok, hit>>

(* engine.store.images_arc() *)
Take(r) ==
  /\ pc[r] = "idle"
  /\ held' = [held EXCEPT ![r] = cur]
  /\ pc' = [pc EXCEPT ![r] = "lookup"]
  /\ UNCHANGED <<cur, gen, cached, ckey, cbody, ok, hit>>

Hit(r) ==
  /\ pc[r] = "lookup"
  /\ cached /\ ckey = held[r].addr
  /\ ok' = (ok /\ cbody = held[r].list)
  /\ hit' = TRUE
  /\ pc' = [pc EXCEPT ![r] = "idle"]
  /\ UNCHANGED <<cur, gen, cached, ckey, cbody, held>>

Miss(r) ==
  /\ pc[r] = "lookup"
  /\ ~(cached /\ ckey = held[r].addr)
  /\ cached' = TRUE
  /\ ckey' = held[r].addr
  /\ cbody' = held[r].list
  /\ pc' = [pc EXCEPT ![r] = "idle"]
  /\ UNCHANGED <<cur, gen, held, ok, hit>>

Next == Change \/ \E r \in Readers : Take(r) \/ Hit(r) \/ Miss(r)

Spec == Init /\ [][Next]_vars

TypeOK ==
  /\ cur.addr \in Addrs /\ gen \in 0..MaxGen /\ cached \in BOOLEAN
  /\ pc \in [Readers -> {"idle", "lookup"}]

Fresh == ok

(* Refuted when the cache serves at all: the properties are not vacuous. *)
NeverHit == ~hit
=============================================================================
