# Azure SOC Lab

## Overview

This project demonstrates the design and deployment of a Security Operations Center (SOC) in Microsoft Azure using Microsoft Sentinel. The lab simulates a small enterprise environment consisting of a Windows Server 2022 Domain Controller, a Windows 10 endpoint, and a Kali Linux attack machine.

Security telemetry is collected through Sysmon and Windows Event Logs, ingested into Azure Log Analytics, and analyzed by Microsoft Sentinel. Custom analytics rules were developed using Kusto Query Language (KQL) to detect common attacker techniques aligned with the MITRE ATT&CK framework. Infrastructure deployment and rule management are automated using Bicep to support repeatable deployments.

The goal of this project is to demonstrate practical experience with cloud SIEM engineering, threat detection, infrastructure as code, and incident generation in an Azure environment.

## Architecture

<img width="2839" height="776" alt="architecture" src="https://github.com/user-attachments/assets/69b02ddc-bf14-4748-9611-bd20dc54accb" />

| Component | Details |
|---|---|
| Domain controller | `SOC-WIN-VM1`, Windows Server 2022, static IP `10.0.0.4`, AD DS + DNS for `soc.lab.com` (set as the VNet's DNS server) |
| Endpoint | `SOC-WIN10-VM`, Windows 10 Enterprise LTSC, domain-joined, Sysmon |
| Attacker | `ATK-Kali-VM`, Kali Linux in a separate peered VNet (`Attack-VNET`), SSH key auth only |
| Telemetry | Azure Monitor Agent → Data Collection Rule → Log Analytics (`SecurityEvent`, `Event`); Azure activity log → `AzureActivity` |
| SIEM | Microsoft Sentinel with 13 custom scheduled analytics rules and Fusion multistage detection |
| Access | Azure Bastion only. No NSG allows inbound traffic from the internet |
| Cost controls | ~$21/month idle: Standard SSD (Windows) / HDD (Kali) disks, public IPs only while running, free Developer-tier Bastion, daily auto-shutdown, 1 GB/day ingestion cap, $25 budget alert |

### Data Flow

1. Activity occurs on the Windows endpoints.
2. Sysmon and Windows Event Logs generate telemetry.
3. The Azure Monitor Agent forwards logs through a Data Collection Rule to the Log Analytics Workspace:
   Security events land in `SecurityEvent`, Sysmon and System events land in `Event`.
4. Microsoft Sentinel analyzes the logs using custom KQL analytics rules.
5. Alerts are correlated into incidents for investigation.

## Repository Layout

```
.github/workflows/
  deploy-detections.yml  Validates and deploys detections/ to Sentinel (OIDC, no stored secrets)
infra/
  main.bicep          Full environment: VNets, peering, Bastion, NSGs, VMs, AMA, DCR, Log Analytics, Sentinel
  detections.bicep    Sentinel analytics rules, queries loaded from detections/
  playbook.bicep      SOAR playbook and hourly block expiry: Logic Apps, connections, least-privilege roles, automation rules
  activity-log.bicep  Sends the subscription's activity log to the workspace (subscription scope)
  workbook.bicep      SOC Lab Overview workbook, layout in workbooks/
  main.bicepparam     Parameters (secrets are supplied at deploy time, never stored)
detections/           One .kql file per analytics rule
docs/                 Incident investigations
scripts/
  Start-Lab.ps1       Recreates the egress public IPs, then starts the DC first
  Stop-Lab.ps1        Deallocates every VM and removes the egress public IPs
  Test-LabHealth.ps1  Checks Sysmon is running and each log table is receiving data
  Enable-DCAuditing.ps1  Enables the advanced audit policy the detections rely on
  Export-Detections.ps1  Pulls the live rules from Sentinel back into detections/
  Setup-Automation.ps1   One-time setup for the pipeline identity and the playbook
  Clear-AutoBlocks.ps1   Lists / removes IPs the playbook has blocked
  Install-Sysmon.ps1       Installs Sysmon with the lab's configuration
  Update-SysmonConfig.ps1  Makes Sysmon log process access to lsass.exe
  Invoke-DetectionTests.ps1  Harmless activity that should trigger four rules, then cleans up
  Invoke-CoverageTests.ps1   Harmless LSASS, firewall, Kerberos and outbound scan tests
  Invoke-KaliTests.sh        Password spraying and port scan tests from the Kali VM
```

## Automated Infrastructure Deployment

The core environment and analytics rules are provisioned as Infrastructure as Code (IaC) using Azure Bicep to ensure automated, repeatable deployments.

### Infrastructure Definition Example

Each KQL file in `detections/` is the source of truth for its rule. `infra/detections.bicep` loads them with
`loadTextContent` and deploys one Sentinel scheduled rule per entry:

```bicep
var rules = [
  {
    id: 'multiple-failed-logins'
    displayName: 'Multiple Failed Logins'
    severity: 'Medium'
    query: loadTextContent('../detections/multiple-failed-logins.kql')
    tactics: [ 'CredentialAccess' ]
    techniques: [ 'T1110' ]
  }
  // ...
]

resource alertRules 'Microsoft.SecurityInsights/alertRules@2024-03-01' = [for r in rules: {
  scope: workspace
  name: guid(workspace.id, r.id)
  kind: 'Scheduled'
  properties: {
    displayName: r.displayName
    enabled: true
    severity: r.severity
    query: r.query
    queryFrequency: 'PT5M'
    queryPeriod: 'PT2H'   // looks back 2 hours, but each query keeps only newly arrived events
    triggerOperator: 'GreaterThan'
    triggerThreshold: 0
    tactics: r.tactics
    techniques: r.techniques
    // ...
  }
}]
```

### Deployment Execution

To deploy the lab infrastructure and automated Sentinel detection rules via Azure CLI:

```powershell
# Authenticate to Azure
az login

# Kali is a Marketplace image: accept its terms once per subscription
az vm image terms accept --publisher kali-linux --offer kali --plan kali-2026-1

# Create the dedicated resource group
az group create --name SOC_LAB --location centralus

# Execute Bicep infrastructure deployment
az deployment group create `
  --resource-group SOC_LAB `
  --template-file infra/main.bicep `
  --parameters infra/main.bicepparam `
  --parameters adminPassword=<password> kaliSshPublicKey="$(Get-Content ~/.ssh/id_rsa.pub)"
```

Promoting the server to a domain controller, joining the endpoint to the domain and installing Sysmon are
done after deployment. `scripts/Enable-DCAuditing.ps1` then enables the audit subcategories the detections need.

The activity log feed and the workbook are separate deployments:

```powershell
$ws = az monitor log-analytics workspace show -g SOC_LAB -n SOC-Logs --query id -o tsv
az deployment sub create --location centralus --template-file infra/activity-log.bicep --parameters workspaceId=$ws
az deployment group create --resource-group SOC_LAB --template-file infra/workbook.bicep
```

**Tested from scratch.** `main.bicep` was deployed to an empty resource group, which was deleted afterwards. The first
attempt failed because a new workspace has no `SecurityEvent` table, so the template now creates it. The rebuild used
smaller VMs than the live lab because of a 10-core subscription limit.

Figure 1:

<img width="472" height="201" alt="01-bicep-deploy-terminal png" src="https://github.com/user-attachments/assets/537460c7-569a-4ba6-9541-7865f1465db0" />

### Post-Deployment Verification

Once the deployment job completes, navigate to Microsoft Sentinel > Configuration > Analytics in the Azure portal to verify that all custom KQL analytics rules were created and enabled automatically. `scripts/Test-LabHealth.ps1` confirms Sysmon is running on both Windows hosts and that each log table is receiving data.

Figure 2:

<img width="1917" height="867" alt="02-sentinel-active-rules png" src="https://github.com/user-attachments/assets/03504b90-bca9-46f4-a48c-36750ee577c5" />

## Automation

### Detection-as-code pipeline

[`.github/workflows/deploy-detections.yml`](.github/workflows/deploy-detections.yml) treats the `detections/`
folder as the source of truth for Sentinel:

| Event | What runs |
|---|---|
| Any pull request | Bicep build and lint, plus a check that every `.kql` file is wired into `infra/detections.bicep`. `main` is protected, so this must pass before merging |
| Push to `main` that changes the rules | The same checks, then every query is run against the live workspace, then `what-if` and deployment to Sentinel |

The deploy job authenticates with **OpenID Connect**: GitHub issues a short-lived token that Entra ID trusts
only for this repository's `sentinel` environment, so no Azure credential is stored in GitHub. The identity
holds **Microsoft Sentinel Contributor** on the lab resource group and nothing else.

### SOAR playbook

[`infra/playbook.bicep`](infra/playbook.bicep) deploys a Logic App that a Sentinel automation rule runs on
every new incident, and again when a new alert joins an open brute force, spraying or port scan incident:

```mermaid
flowchart LR
    I["New incident, or new alert<br/>on an open containment incident"] --> F["Extract IP entities<br/>(drop internal, loopback, IPv6)"]
    F --> C{"Brute force, spraying<br/>or port scan?"}
    C -- yes --> B["Add IPs to AutoBlock-Attackers<br/>deny rule on the Windows NSGs"]
    C -- no --> N["No containment"]
    B --> M["Comment on incident"]
    N --> M
    M --> E["Email summary"]
```

- **Least privilege:** the playbook's managed identity has *Microsoft Sentinel Responder* on the resource group
  (read incidents, add comments) and *Network Contributor* on the two NSGs only.
- **Guardrails:** addresses in the SOC subnet (`10.0.`), loopback and blank log values are never blocked, so a
  failed logon between the endpoint and the domain controller can't cut the domain off.
- **Matched by rule ID:** containment depends on which analytics rule fired, so renaming a rule doesn't turn it off.
- **Blocks expire:** each block lasts 24 hours. A second Logic App, `SOC-Block-Expiry`, checks hourly and removes
  expired ones.
- **Undo:** `scripts/Clear-AutoBlocks.ps1` lists and removes the block rule early.

### One-time setup

```powershell
./scripts/Setup-Automation.ps1 -Pipeline                                  # OIDC identity + GitHub variables
./scripts/Setup-Automation.ps1 -Playbook -NotificationEmail you@outlook.com
```

Then authorize the Outlook.com connection: *SOC_Lab > outlook-soc-response > Edit API connection > Authorize*.

## Operating the Lab

```powershell
./scripts/Start-Lab.ps1              # add egress IPs, DC first, then Win10 (add -IncludeKali for the attacker)
./scripts/Test-LabHealth.ps1         # Sysmon running? logs arriving in each table?
./scripts/Stop-Lab.ps1               # deallocate everything and remove the egress IPs
./scripts/Export-Detections.ps1      # refresh detections/ from the live Sentinel rules
```

Daily auto-shutdown deallocates the VMs but can't remove the public IPs, so finish a session with `Stop-Lab.ps1`.

## Cost

Almost all of the bill is for resources that exist while the lab is off, so the lab is tuned for its idle state:

| | Idle cost / month |
|---|---|
| Starting point (Premium SSD disks, 5 public IPs) | ~$60 |
| Standard SSD disks, unused IPs removed | ~$33 |
| All disks on Standard HDD, public IPs created only while running | ~$13 |
| **Now:** Windows disks back on Standard SSD (HDD made Windows unusable), Kali on HDD | **~$21** |

Running the lab adds about $0.53/hour with all three VMs on (D2s_v3). Sentinel, Log Analytics and Bastion
(Developer SKU) cost close to nothing at this lab's log volume, and Defender for Cloud runs on its free plans only.
A 1 GB/day ingestion cap and a $25/month budget alert guard against surprises.

## Features

- Azure-based SOC lab deployed in a dedicated resource group
- Microsoft Sentinel connected to a Log Analytics Workspace
- Windows Server 2022 Active Directory environment
- Windows 10 endpoint joined to the domain
- Kali Linux attack workstation in an isolated, peered virtual network
- Sysmon telemetry collection and ingestion into Sentinel through a Data Collection Rule
- Custom KQL analytics rules for threat detection
- Incident creation and alert correlation in Microsoft Sentinel
- Infrastructure as Code (IaC) deployment using Bicep, with detections stored as code
- MITRE ATT&CK mapped detections
- Attack simulation, detection testing and false positive tuning
- Automatic, time-limited blocking of attacking IPs
- Alerts on changes to the lab's own security controls
- Administrative access through Azure Bastion only, with no internet-facing RDP or SSH

## Technologies Used

| Category | Technologies |
| :--- | :--- |
| **Cloud & SIEM** | Microsoft Azure, Microsoft Sentinel, Logic Apps, Azure Workbooks, Log Analytics Workspace, Azure Monitor Agent, Data Collection Rules |
| **Host & Endpoint** | Active Directory DS (Windows Server 2022), Windows 10 Enterprise, Sysmon, Defender for Endpoint |
| **Detection & IaC** | Bicep (Infrastructure as Code), Kusto Query Language (KQL), GitHub Actions, PowerShell |
| **Offensive & Network** | Kali Linux (Hydra, Nmap), Azure Virtual Network, VNet Peering, Network Security Groups (NSGs), Azure Bastion |

## Detection Rules

| Rule | Event ID(s) | MITRE ATT&CK | Severity | Tested |
|------|------------:|--------------|----------|--------|
| [Multiple Failed Logins](detections/multiple-failed-logins.kql) | 4625 | T1110 Brute Force | Medium | Yes |
| [Potential Password Spraying](detections/potential-password-spraying.kql) | 4625 | T1110.003 Password Spraying | Medium | Yes |
| [Kerberoasting](detections/kerberoasting.kql) | 4769 | T1558.003 Kerberoasting | Medium | Yes |
| [LSASS Credential Access](detections/lsass-credential-access.kql) | Sysmon 10 | T1003.001 LSASS Memory | High | Yes |
| [Encoded PowerShell Execution](detections/encoded-powershell-execution.kql) | 4688 | T1059.001 PowerShell | High | Yes |
| [User Added to Administrators Group](detections/user-added-to-administrators-group.kql) | 4732 | T1098 Account Manipulation | High | Yes |
| [New Windows Service Installed](detections/new-windows-service-installed.kql) | 7045, 4697 | T1543.003 Windows Service | High | Yes |
| [Scheduled Task Persistence](detections/scheduled-task-persistence.kql) | 4698 | T1053.005 Scheduled Task | High | Yes |
| [Defender Firewall Manipulation](detections/defender-firewall-manipulation.kql) | 4950 | T1562.004 Disable or Modify Firewall | High | Yes |
| [Successful RDP Logon Detected](detections/successful-rdp-logon-detected.kql) | 4624 (type 10) | T1021.001 Remote Desktop | Low | **Partly** |
| [Inbound Port Scan](detections/inbound-port-scan.kql) | 5152, 5157 | T1046 Network Service Discovery | Medium | Yes |
| [Outbound Network Scan](detections/outbound-network-scan.kql) | 5156 | T1046 Network Service Discovery | Medium | Yes |
| [Security Control Tampering](detections/security-control-tampering.kql) | Azure activity log | T1562 Impair Defenses | High | Yes |

Sentinel's built-in **Fusion** rule (Advanced Multistage Attack Detection) is also enabled to correlate alerts
into multistage incidents.

### Detection Coverage

12 of the 13 rules have fired on harmless test activity, all of them in a single session on 2026-12-31, using `scripts/Invoke-DetectionTests.ps1`,
`scripts/Invoke-CoverageTests.ps1` and `scripts/Invoke-KaliTests.sh`. The first round of tests, in November,
found problems with five rules, and two of those had to be rewritten:

| Rule | Test | Incident | Time to incident | What testing found |
|---|---|---|---|---|
| Encoded PowerShell Execution | `powershell -EncodedCommand` | #96 | ~6 min | Worked as written |
| User Added to Administrators Group | Temporary local admin | #94 | ~6 min | Worked as written |
| New Windows Service Installed | Install and delete a service | #97 | ~6 min | Worked as written |
| Scheduled Task Persistence | Register and delete a task | #95 | ~6 min | Worked as written |
| Multiple Failed Logins | 6 failed SMB logons from Kali | #99, #100 | 7-9 min | Worked; see the [investigation](docs/incident-100-failed-logins.md) |
| Potential Password Spraying | 1 failed logon each for 12 made-up users | #106 | ~29 min | Worked; runs every 30 min |
| Kerberoasting | Repeated RC4 ticket requests for a temporary service account | #101 | ~15 min | No user account had a service name, so there was nothing to detect |
| LSASS Credential Access | Open and close a handle to `lsass.exe` | #102 | ~8 min | Sysmon logged no process access; Defender's current path would have caused false positives |
| Defender Firewall Manipulation | Turn an unused firewall profile off and on | #104 | ~9 min | Auditing was off on the Windows 10 VM |
| Inbound Port Scan | `nmap` top 1000 ports from Kali | #103 | ~10 min | **Rewritten:** a full scan left only 2 Sysmon events. Kali was blocked automatically and the email step passed |
| Outbound Network Scan | 150 connection attempts from PowerShell | #107 | ~10 min | **Rewritten:** Sysmon logged none of the attempts |
| Successful RDP Logon Detected | Bastion logon | None | - | **Not confirmed:** one real logon matched the rule but arrived 73 minutes late and raised no alert, and Bastion sessions failed during retesting |
| Security Control Tampering | Remove the playbook's block rule by hand | #141 | ~15 min | Added after the first round. Ignores the pipeline's and playbook's own changes |

**Late logs are now handled.** Logs can arrive 15 to 30 minutes late after the VMs have been off for a long
time, and the first version of these rules only looked back as far as they ran. Each rule now looks back two hours and picks out
events by when they *arrived*, so a late event is still checked, and only once.

**False positives found and tuned.** Normal Windows startup and a Defender update triggered the LSASS and new service
rules. The [multi-stage investigation](docs/multi-stage-attack.md#false-positives) covers the cause and the fix.

## Investigations

- [A simulated multi-stage attack (incidents #127-#141)](docs/multi-stage-attack.md): scanning and password attacks from
  Kali, then persistence, credential access and internal scanning from a workstation. Includes the attack timeline, the automatic block
  and re-block, the false positives it exposed, and exported evidence.
- [Failed logons from the attack VNet (incident #100)](docs/incident-100-failed-logins.md): an end-to-end test from
  simulated brute force to automatic NSG block, including the timeline, known gaps and next steps.

## Dashboard

[`infra/workbook.bicep`](infra/workbook.bicep) deploys the **SOC Lab Overview** workbook: incidents by severity and rule,
time from activity to incident, automatic containment changes, and how late logs arrive.

## Hardening and Troubleshooting

Issues found while reviewing the environment, and how they were resolved:

- **Sysmon logs were silently dropped.** The Data Collection Rule sent the Security, Sysmon and System channels
  to the `Microsoft-SecurityEvent` stream, which only accepts the Security channel, so Sysmon-based detections had
  no data. Fixed by splitting the rule into two data sources, with Sysmon and System routed through `Microsoft-Event`
  into the `Event` table.
- **RDP and SSH were exposed to the internet.** Every NSG allowed 3389/22 from any source, including on the domain
  controller. The rules were removed and administrative access moved to Azure Bastion.
- **Public IPs are used for egress only, and only while running.** The subnets have default outbound access
  disabled, so the public IPs are the VMs' only path to Log Analytics and Windows Update. They have no inbound
  rules, and the start/stop scripts create and delete them per session because they bill even while VMs are off.
  (A NAT gateway would avoid per-VM IPs but costs more than all three IPs combined.)
- **The DC's private IP was dynamic.** A deallocate/start cycle could have changed it and broken name resolution
  for the domain. It is now static, and the VNet's DNS setting points at it so every VM, including new ones,
  resolves `soc.lab.com` without per-machine configuration.
- **Detection logic bugs.** A review of the exported rules found three problems, all fixed:
  - *New Windows Service Installed* looked for event 7045 in `SecurityEvent`, but 7045 is a System-log event that
    lands in `Event`, so the rule could never fire. It now queries `Event` for 7045 and `SecurityEvent` for 4697,
    and removes duplicates when both fire for the same install.
  - *Potential Password Spraying* and *Kerberoasting* grouped events into 30- and 10-minute windows but only looked
    back 5 minutes, so most windows were cut short and the thresholds were rarely reachable. Every rule now
    looks back two hours.
  - Several rules had no MITRE ATT&CK tactic or technique set. All of them are now mapped.
- **Leftover resources from earlier builds** (unattached NICs, public IPs, NSGs and SSH keys) were identified and removed.
- **Disk tier: cheapest isn't always usable.** Disks bill even while VMs are deallocated, so all three moved from
  Premium SSD to Standard HDD (~$42 → ~$13 a month). On the next start, the domain controller booted but sat for
  over an hour with the Azure VM agent and Azure Monitor Agent unresponsive and Bastion sessions dropping: weeks of
  pending Windows updates saturated the HDD. The Windows disks went back to Standard SSD (~$21 a month total) and
  Kali stayed on HDD. Lesson: size storage for the worst-case boot, not the idle bill.
- **VM downsizing was attempted and blocked by capacity.** B-series sizes would cut running cost by about half, but
  B2s/B2ms had no capacity in the VMs' zones (and need accelerated networking turned off), and the Basv2 family needs
  a quota increase first. The VMs stay on D2s_v3 for now.

## Future Improvements

- Integrate Microsoft Defender for Endpoint to expand endpoint telemetry and improve detection coverage.
- Correlate alerts from the same host into one incident, and add rules for lateral movement.
- Add watchlists and threat intelligence feeds to enrich alerts with external indicators of compromise (IOCs).
- Deploy Microsoft Defender for Identity to monitor Active Directory authentication and identity-based attacks.
- Expand the environment with additional Windows and Linux endpoints to simulate a larger enterprise network.
- Implement Just-In-Time (JIT) VM access. *(Azure Bastion is now in place.)*
- Add scheduled threat hunting queries and hunting playbooks for proactive detection.
- Integrate Microsoft Entra ID logs to detect suspicious authentication and identity activity.
