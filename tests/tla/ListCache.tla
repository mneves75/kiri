----------------------------- MODULE ListCache -----------------------------
(* The /containers/json response cache (list_json_bytes in
   crates/kiri/src/daemon/api.rs). A request reads the unix second, then the
   state revision (Engine::state_and_net_rev), then looks the body up under
   <<rev, second>>. On a miss it builds the body under the shared lock, where
   the status text ("Up N seconds") reads the clock again, and stores it under
   <<rev at build, second at start>>. Engine::lock bumps the revision when a
   writer takes the lock, whether or not it changes anything.

   Property (Linearizable): a body served from the cache is the state the
   request saw when it read the revision, with a clock reading taken at some
   instant during the request.

   On a miss the body also carries health, which lives in the same state. With
   HealthInGuard it is read under the guard that builds the body; without it,
   it is read under a lock of its own first, as the first version did, and a
   probe that lands in between is cached under the newer revision.

   RevBumps = FALSE, KeyHasSecond = FALSE and HealthInGuard = FALSE are the
   ways to get it wrong; TLC must find a counterexample for each (check.sh). *)
EXTENDS Naturals

CONSTANTS Readers, MaxRev, MaxClock, RevBumps, KeyHasSecond, HealthInGuard

VARIABLES writer, rev, content, clock, hist,
          cached, ckey, cbody,
          pc, kclock, krev, khealth, ok, hit

vars == <<writer, rev, content, clock, hist, cached, ckey, cbody, pc, kclock, krev, khealth, ok, hit>>

Key(r, s) == IF KeyHasSecond THEN <<r, s>> ELSE <<r, 0>>

Init ==
  /\ writer = FALSE
  /\ rev = 0 /\ content = 0 /\ clock = 0
  /\ hist = [i \in 0..MaxRev |-> 0]
  /\ cached = FALSE /\ ckey = <<0, 0>> /\ cbody = <<0, 0>>
  /\ pc = [r \in Readers |-> "idle"]
  /\ kclock = [r \in Readers |-> 0]
  /\ krev = [r \in Readers |-> 0]
  /\ khealth = [r \in Readers |-> 0]
  /\ ok = TRUE
  /\ hit = FALSE

(* Engine::lock: the write lock, and the revision moves on taking it. *)
WLock ==
  /\ ~writer /\ rev < MaxRev
  /\ writer' = TRUE
  /\ rev' = IF RevBumps THEN rev + 1 ELSE rev
  /\ UNCHANGED <<content, clock, hist, cached, ckey, cbody, pc, kclock, krev, khealth, ok, hit>>

(* A writer may change the state, or only read it under the write lock. *)
WChange ==
  /\ writer /\ content < MaxRev
  /\ content' = content + 1
  /\ UNCHANGED <<writer, rev, clock, hist, cached, ckey, cbody, pc, kclock, krev, khealth, ok, hit>>

WUnlock ==
  /\ writer
  /\ writer' = FALSE
  /\ hist' = [hist EXCEPT ![rev] = content]
  /\ UNCHANGED <<rev, content, clock, cached, ckey, cbody, pc, kclock, krev, khealth, ok, hit>>

Tick ==
  /\ clock < MaxClock
  /\ clock' = clock + 1
  /\ UNCHANGED <<writer, rev, content, hist, cached, ckey, cbody, pc, kclock, krev, khealth, ok, hit>>

(* now_sec = time::unix(SystemTime::now()) *)
Start(r) ==
  /\ pc[r] = "idle"
  /\ kclock' = [kclock EXCEPT ![r] = clock]
  /\ pc' = [pc EXCEPT ![r] = "rev"]
  /\ UNCHANGED <<writer, rev, content, clock, hist, cached, ckey, cbody, krev, khealth, ok, hit>>

(* state_and_net_rev, under the shared lock. *)
ReadRev(r) ==
  /\ pc[r] = "rev" /\ ~writer
  /\ krev' = [krev EXCEPT ![r] = rev]
  /\ pc' = [pc EXCEPT ![r] = "lookup"]
  /\ UNCHANGED <<writer, rev, content, clock, hist, cached, ckey, cbody, kclock, khealth, ok, hit>>

(* The cache mutex, after the shared lock is released: writers may run in between. *)
Hit(r) ==
  /\ pc[r] = "lookup"
  /\ cached /\ ckey = Key(krev[r], kclock[r])
  /\ ok' = (ok /\ cbody[1] = hist[krev[r]] /\ cbody[2] \in kclock[r]..clock)
  /\ hit' = TRUE
  /\ pc' = [pc EXCEPT ![r] = "idle"]
  /\ UNCHANGED <<writer, rev, content, clock, hist, cached, ckey, cbody, kclock, krev, khealth>>

Miss(r) ==
  /\ pc[r] = "lookup"
  /\ ~(cached /\ ckey = Key(krev[r], kclock[r]))
  /\ pc' = [pc EXCEPT ![r] = "health"]
  /\ UNCHANGED <<writer, rev, content, clock, hist, cached, ckey, cbody, kclock, krev, khealth, ok, hit>>

(* Engine::health_statuses, under a shared lock of its own. *)
ReadHealth(r) ==
  /\ pc[r] = "health" /\ ~writer
  /\ khealth' = [khealth EXCEPT ![r] = content]
  /\ pc' = [pc EXCEPT ![r] = "build"]
  /\ UNCHANGED <<writer, rev, content, clock, hist, cached, ckey, cbody, kclock, krev, ok, hit>>

(* with_containers_and_networks_rev: build and store under the shared lock;
   the status text reads the clock now, not the request's second. *)
Build(r) ==
  /\ pc[r] = "build" /\ ~writer
  /\ cached' = TRUE
  /\ ckey' = Key(rev, kclock[r])
  /\ cbody' = <<IF HealthInGuard THEN content ELSE khealth[r], clock>>
  /\ pc' = [pc EXCEPT ![r] = "idle"]
  /\ UNCHANGED <<writer, rev, content, clock, hist, kclock, krev, khealth, ok, hit>>

Next ==
  \/ WLock \/ WChange \/ WUnlock \/ Tick
  \/ \E r \in Readers : Start(r) \/ ReadRev(r) \/ Hit(r) \/ Miss(r) \/ ReadHealth(r) \/ Build(r)

Spec == Init /\ [][Next]_vars

TypeOK ==
  /\ writer \in BOOLEAN /\ cached \in BOOLEAN /\ ok \in BOOLEAN
  /\ rev \in 0..MaxRev /\ content \in 0..MaxRev /\ clock \in 0..MaxClock
  /\ pc \in [Readers -> {"idle", "rev", "lookup", "health", "build"}]

(* Outside a writer, the state is what the last writer left under the revision. *)
Settled == ~writer => content = hist[rev]

Linearizable == ok

(* Refuted when the cache serves at all: the properties are not vacuous. *)
NeverHit == ~hit
=============================================================================
