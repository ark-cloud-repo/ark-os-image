---- MODULE BootstrapBringup ----
EXTENDS Naturals

VARIABLES
    stage0,
    stage1,
    stage2,
    stage3,
    storageReady,
    pvcState,
    coreReady,
    gitCaTrusted,
    gitRepoState,
    tenantsState,
    staticInfraState

vars == <<
    stage0,
    stage1,
    stage2,
    stage3,
    storageReady,
    pvcState,
    coreReady,
    gitCaTrusted,
    gitRepoState,
    tenantsState,
    staticInfraState
>>

StageStates == {"Pending", "Healthy"}
PVCStates == {"Unbound", "Bound"}
GitRepoStates == {"NotReady", "Ready"}
ChildStates == {"Pending", "Ready"}

Init ==
    /\ stage0 = "Pending"
    /\ stage1 = "Pending"
    /\ stage2 = "Pending"
    /\ stage3 = "Pending"
    /\ storageReady = FALSE
    /\ pvcState = "Unbound"
    /\ coreReady = FALSE
    /\ gitCaTrusted = FALSE
    /\ gitRepoState = "NotReady"
    /\ tenantsState = "Pending"
    /\ staticInfraState = "Pending"

PromoteStage0 ==
    /\ stage0 = "Pending"
    /\ stage0' = "Healthy"
    /\ UNCHANGED <<stage1, stage2, stage3, storageReady, pvcState, coreReady, gitCaTrusted, gitRepoState, tenantsState, staticInfraState>>

StorageProvisionerReady ==
    /\ stage0 = "Healthy"
    /\ storageReady = FALSE
    /\ storageReady' = TRUE
    /\ UNCHANGED <<stage0, stage1, stage2, stage3, pvcState, coreReady, gitCaTrusted, gitRepoState, tenantsState, staticInfraState>>

PromoteStage1 ==
    /\ stage0 = "Healthy"
    /\ storageReady = TRUE
    /\ stage1 = "Pending"
    /\ stage1' = "Healthy"
    /\ UNCHANGED <<stage0, stage2, stage3, storageReady, pvcState, coreReady, gitCaTrusted, gitRepoState, tenantsState, staticInfraState>>

PromoteStage2 ==
    /\ stage1 = "Healthy"
    /\ stage2 = "Pending"
    /\ stage2' = "Healthy"
    /\ UNCHANGED <<stage0, stage1, stage3, storageReady, pvcState, coreReady, gitCaTrusted, gitRepoState, tenantsState, staticInfraState>>

BindStatePVC ==
    /\ stage2 = "Healthy"
    /\ pvcState = "Unbound"
    /\ pvcState' = "Bound"
    /\ UNCHANGED <<stage0, stage1, stage2, stage3, storageReady, coreReady, gitCaTrusted, gitRepoState, tenantsState, staticInfraState>>

StartControlPlaneCore ==
    /\ pvcState = "Bound"
    /\ coreReady = FALSE
    /\ coreReady' = TRUE
    /\ UNCHANGED <<stage0, stage1, stage2, stage3, storageReady, pvcState, gitCaTrusted, gitRepoState, tenantsState, staticInfraState>>

TrustInternalGitCA ==
    /\ gitCaTrusted = FALSE
    /\ gitCaTrusted' = TRUE
    /\ UNCHANGED <<stage0, stage1, stage2, stage3, storageReady, pvcState, coreReady, gitRepoState, tenantsState, staticInfraState>>

PromoteStage3 ==
    /\ stage2 = "Healthy"
    /\ coreReady = TRUE
    /\ stage3 = "Pending"
    /\ stage3' = "Healthy"
    /\ UNCHANGED <<stage0, stage1, stage2, storageReady, pvcState, coreReady, gitCaTrusted, gitRepoState, tenantsState, staticInfraState>>

ReconcileStateGitRepo ==
    /\ coreReady = TRUE
    /\ gitCaTrusted = TRUE
    /\ gitRepoState = "NotReady"
    /\ gitRepoState' = "Ready"
    /\ UNCHANGED <<stage0, stage1, stage2, stage3, storageReady, pvcState, coreReady, gitCaTrusted, tenantsState, staticInfraState>>

ReconcileTenants ==
    /\ stage3 = "Healthy"
    /\ gitRepoState = "Ready"
    /\ tenantsState = "Pending"
    /\ tenantsState' = "Ready"
    /\ UNCHANGED <<stage0, stage1, stage2, stage3, storageReady, pvcState, coreReady, gitCaTrusted, gitRepoState, staticInfraState>>

ReconcileStaticInfra ==
    /\ stage3 = "Healthy"
    /\ gitRepoState = "Ready"
    /\ staticInfraState = "Pending"
    /\ staticInfraState' = "Ready"
    /\ UNCHANGED <<stage0, stage1, stage2, stage3, storageReady, pvcState, coreReady, gitCaTrusted, gitRepoState, tenantsState>>

TerminalStutter ==
    /\ tenantsState = "Ready"
    /\ staticInfraState = "Ready"
    /\ UNCHANGED vars

Next ==
    \/ PromoteStage0
    \/ StorageProvisionerReady
    \/ PromoteStage1
    \/ PromoteStage2
    \/ BindStatePVC
    \/ StartControlPlaneCore
    \/ TrustInternalGitCA
    \/ PromoteStage3
    \/ ReconcileStateGitRepo
    \/ ReconcileTenants
    \/ ReconcileStaticInfra
    \/ TerminalStutter

Spec == Init /\ [][Next]_vars

TypeOK ==
    /\ stage0 \in StageStates
    /\ stage1 \in StageStates
    /\ stage2 \in StageStates
    /\ stage3 \in StageStates
    /\ storageReady \in BOOLEAN
    /\ pvcState \in PVCStates
    /\ coreReady \in BOOLEAN
    /\ gitCaTrusted \in BOOLEAN
    /\ gitRepoState \in GitRepoStates
    /\ tenantsState \in ChildStates
    /\ staticInfraState \in ChildStates

StageOrderEnforced ==
    /\ (stage1 = "Healthy" => (stage0 = "Healthy" /\ storageReady))
    /\ (stage2 = "Healthy" => stage1 = "Healthy")
    /\ (stage3 = "Healthy" => (stage2 = "Healthy" /\ coreReady))

PVCBindsOnlyAfterStage2 ==
    /\ (pvcState = "Bound" => stage2 = "Healthy")
    /\ (coreReady => pvcState = "Bound")

GitRepoRequiresCoreAndCA ==
    gitRepoState = "Ready" => (coreReady /\ gitCaTrusted)

DownstreamRequiresStage3AndGitRepo ==
    (tenantsState = "Ready" \/ staticInfraState = "Ready") => (stage3 = "Healthy" /\ gitRepoState = "Ready")

====
