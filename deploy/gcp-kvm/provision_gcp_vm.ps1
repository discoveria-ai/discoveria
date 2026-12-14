<#
.SYNOPSIS
Provisionne la machine virtuelle Linux GCP avec virtualisation KVM imbriquee pour DiscoverIA (Decision D1).

.DESCRIPTION
Cree une instance Intel N2 (n2-standard-2, europe-west1-b, ~62-84 $/mois couverts par les 100 $/mois inclus)
sous Ubuntu 24.04 LTS avec --enable-nested-virtualization (requis pour Firecracker /dev/kvm).
Aucun port HTTP public n'est ouvert : tout le trafic API passe par un tunnel sortant cloudflared,
et SSH passe uniquement par Identity-Aware Proxy (35.235.240.0/20).

.EXAMPLE
.\provision_gcp_vm.ps1 -ProjectId "mon-projet-gcp" -DryRun
.\provision_gcp_vm.ps1 -ProjectId "mon-projet-gcp"
#>

param(
    [Parameter(Mandatory = $true)]
    [string]$ProjectId,

    [string]$InstanceName = "discoveria-pilot-kvm-1",
    [string]$Zone = "europe-west1-b",
    [string]$MachineType = "n2-standard-2",
    [string]$MinCpuPlatform = "Intel Cascade Lake",
    [int]$BootDiskGb = 50,
    [string]$NetworkTag = "discoveria-origin-closed",
    [switch]$DryRun
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

# Garde-fou materiel GCP : la virtualisation imbriquee exige Intel N2/N1/C2/C3, jamais AMD N2D/E2
if ($MachineType -match "^(e2|n2d|c2d|t2d|t2a)-") {
    throw "Type de machine incompatible avec KVM imbrique sur GCP : $MachineType. Utiliser n2-standard-2 (Intel)."
}

if (-not $DryRun) {
    $gcloud = $null
    try {
        $gcloud = Get-Command gcloud -ErrorAction SilentlyContinue
    } catch {
        $gcloud = $null
    }
    if (-not $gcloud) {
        throw "CLI gcloud introuvable dans PATH. Installer Google Cloud SDK puis lancer 'gcloud auth login'."
    }
}

$fwDenyArgs = @(
    "compute", "firewall-rules", "create", "discoveria-deny-all-ingress",
    "--project=$ProjectId",
    "--direction=INGRESS",
    "--priority=1000",
    "--network=default",
    "--action=DENY",
    "--rules=all",
    "--source-ranges=0.0.0.0/0",
    "--target-tags=$NetworkTag",
    "--description=DiscoverIA origin closed: zero public ingress (traffic via outbound cloudflared tunnel)"
)

$fwIapArgs = @(
    "compute", "firewall-rules", "create", "discoveria-allow-iap-ssh",
    "--project=$ProjectId",
    "--direction=INGRESS",
    "--priority=900",
    "--network=default",
    "--action=ALLOW",
    "--rules=tcp:22",
    "--source-ranges=35.235.240.0/20",
    "--target-tags=$NetworkTag",
    "--description=DiscoverIA operator SSH via GCP IAP only"
)

$vmCreateArgs = @(
    "compute", "instances", "create", $InstanceName,
    "--project=$ProjectId",
    "--zone=$Zone",
    "--machine-type=$MachineType",
    "--min-cpu-platform=$MinCpuPlatform",
    "--enable-nested-virtualization",
    "--image-family=ubuntu-2404-lts-amd64",
    "--image-project=ubuntu-os-cloud",
    "--boot-disk-size=${BootDiskGb}GB",
    "--boot-disk-type=pd-balanced",
    "--tags=$NetworkTag",
    "--metadata=enable-oslogin=TRUE,block-project-ssh-keys=TRUE",
    "--shielded-secure-boot",
    "--shielded-vtpm",
    "--shielded-integrity-monitoring",
    "--scopes=cloud-platform"
)

function Invoke-GcloudStep {
    param(
        [string]$Label,
        [string[]]$CmdArgs,
        [switch]$IgnoreExists
    )
    $rendered = "gcloud " + ($CmdArgs -join " ")
    if ($DryRun) {
        Write-Host "[DRY-RUN] $Label"
        Write-Host "  $rendered"
        return
    }
    Write-Host "[EXEC] $Label"
    $prevEap = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try {
        $out = & gcloud @CmdArgs 2>&1
        $rc = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $prevEap
    }
    if ($rc -ne 0) {
        $text = ($out | Out-String)
        if ($IgnoreExists -and $text -match "already exists") {
            Write-Host "  (deja present, ignore)"
            return
        }
        throw "Echec gcloud ($Label) : $text"
    }
    $out | ForEach-Object { Write-Host "  $_" }
}

Write-Host "=== Provisionnement DiscoverIA GCP KVM (D1) ==="
Write-Host "Projet : $ProjectId | Zone : $Zone | Machine : $MachineType ($MinCpuPlatform) | Disque : ${BootDiskGb} Go"

Invoke-GcloudStep -Label "Regle pare-feu deny-all ingress" -CmdArgs $fwDenyArgs -IgnoreExists
Invoke-GcloudStep -Label "Regle pare-feu SSH IAP seul" -CmdArgs $fwIapArgs -IgnoreExists
Invoke-GcloudStep -Label "Creation VM Ubuntu 24.04 KVM imbrique" -CmdArgs $vmCreateArgs

Write-Host ""
Write-Host "Prochaines etapes sur la VM (via IAP) :"
Write-Host "  gcloud compute ssh $InstanceName --project=$ProjectId --zone=$Zone --tunnel-through-iap"
Write-Host "  # Verifier la porte materielle KVM (doit renvoyer >= 2) :"
Write-Host "  grep -cw vmx /proc/cpuinfo ; ls -la /dev/kvm"
Write-Host "  # Puis executer deploy/gcp-kvm/bootstrap_vm.sh en root (sudo)."
